package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/sync/errgroup"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/cirias/tcpproxy/config"
	"github.com/cirias/tcpproxy/transport"
)

const ExitSetupFailed = 1

const (
	ENV_TP_TUN_FD             = "TP_TUN_FD"
	ENV_TP_PROCESS_FOREGROUND = "TP_PROCESS_FOREGROUND"
)

// Configuration flags
var configFlag = flag.String("config", "", "path to config file (required)")
var foreground = flag.Bool("foreground", false, "Run process in foreground. Default false")

func main() {
	flag.Parse()

	if *configFlag == "" {
		fmt.Fprintln(os.Stderr, "Error: -config flag is required")
		flag.PrintDefaults()
		os.Exit(ExitSetupFailed)
	}

	cfg, err := config.LoadConfig(*configFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(ExitSetupFailed)
	}

	if err := initLogger(cfg.Logging); err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize logger: %v\n", err)
		os.Exit(ExitSetupFailed)
	}

	zap.S().Infof("Loaded config from %s: %+v", *configFlag, cfg)

	go func() {
		zap.S().Fatalf("failed to serve pprof: %s", http.ListenAndServe("localhost:6060", nil))
	}()

	var run func(*config.Config, wgtun.Device) error
	switch cfg.Mode {
	case "client":
		run = client
	case "server":
		run = server
	default:
		zap.S().Errorf("Invalid mode in config: %s", cfg.Mode)
		os.Exit(ExitSetupFailed)
	}

	if !*foreground {
		*foreground = os.Getenv(ENV_TP_PROCESS_FOREGROUND) == "1"
	}

	tun, err := createTUN(cfg.TUN)
	if err != nil {
		zap.S().Fatalf("could not create TUN device: %s", err)
	}

	if !*foreground {
		env := os.Environ()
		env = append(env, fmt.Sprintf("%s=3", ENV_TP_TUN_FD))
		env = append(env, fmt.Sprintf("%s=1", ENV_TP_PROCESS_FOREGROUND))
		files := [3]*os.File{}
		files[0], _ = os.Open(os.DevNull)
		files[1] = os.Stdout
		files[2] = os.Stderr

		attr := &os.ProcAttr{
			Files: []*os.File{
				files[0], // stdin
				files[1], // stdout
				files[2], // stderr
				tun.File(),
			},
			Dir: ".",
			Env: env,
		}

		path, err := os.Executable()
		if err != nil {
			zap.S().Errorf("Failed to determine executable: %v", err)
			os.Exit(ExitSetupFailed)
		}

		process, err := os.StartProcess(
			path,
			os.Args,
			attr,
		)
		if err != nil {
			zap.S().Errorf("Failed to daemonize: %v", err)
			os.Exit(ExitSetupFailed)
		}
		process.Release()
		return
	}

	for {
		event := <-tun.Events()
		if event&wgtun.EventMTUUpdate != 0 {
			break
		}
	}
	zap.S().Infof("TUN device up")

	if err := run(cfg, tun); err != nil {
		zap.S().Fatal(err)
	}
}

func initLogger(cfg config.LoggingConfig) error {
	var level zapcore.Level
	if err := level.UnmarshalText([]byte(cfg.Level)); err != nil {
		return fmt.Errorf("invalid log level: %w", err)
	}

	encoderConfig := zap.NewProductionEncoderConfig()
	encoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder

	var encoder zapcore.Encoder
	if cfg.Encoding == "json" {
		encoder = zapcore.NewJSONEncoder(encoderConfig)
	} else {
		encoder = zapcore.NewConsoleEncoder(encoderConfig)
	}

	core := zapcore.NewCore(encoder, zapcore.Lock(os.Stderr), level)
	logger := zap.New(core)

	zap.ReplaceGlobals(logger)
	return nil
}

func createTUN(tunConfig config.TUNConfig) (wgtun.Device, error) {
	tunFdStr := os.Getenv(ENV_TP_TUN_FD)
	if tunFdStr == "" {
		return wgtun.CreateTUN(tunConfig.Name, tunConfig.MTU)
	}

	fd, err := strconv.ParseUint(tunFdStr, 10, 32)
	if err != nil {
		return nil, err
	}

	err = syscall.SetNonblock(int(fd), true)
	if err != nil {
		return nil, err
	}

	file := os.NewFile(uintptr(fd), "")
	return wgtun.CreateTUNFromFile(file, tunConfig.MTU)
}

func client(cfg *config.Config, tun wgtun.Device) error {
	ipListener := transport.NewTUNIPListener(tun)

	var tunTCPListener *transport.TUNTCPListener
	if cfg.Client.TunProxyPort != 0 {
		var err error
		tunTCPListener, err = transport.NewTUNTCPListener(tun, cfg.TUN.IP, cfg.Client.TunVirtualIP, cfg.Client.TunProxyPort)
		if err != nil {
			return err
		}
	}

	var tcpListener transport.Listener = tunTCPListener
	var tlsListener *transport.TLSSNIListener
	if cfg.Client.SNIHosts != "" {
		var err error
		tlsListener, err = transport.NewTLSSNIListener(tunTCPListener, cfg.Client.SNIHosts)
		if err != nil {
			return err
		}

		tcpListener = tlsListener
	}

	if tlsListener != nil {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGHUP)
		go func() {
			for range c {
				zap.S().Info("Received SIGHUP, reloading host matcher rules")
				if err := tlsListener.Reload(); err != nil {
					zap.S().Errorf("Failed to reload host matcher: %v", err)
				}
			}
		}()
	}

	wg, ctx := errgroup.WithContext(context.Background())
	wg.Go(func() error {
		return transport.TUNReadPacketsRoutine(ctx, tun, tunTCPListener, ipListener)
	})
	wg.Go(func() error {
		dialer, err := transport.NewTLSTunnelDialerWithCertFile(cfg.Secret, "", cfg.Client.RemoteAddr, cfg.Client.ServerName, cfg.CACert)
		if err != nil {
			return err
		}

		listeners := []transport.Listener{ipListener, tcpListener}
		rt := &transport.RoundTripper{Listeners: listeners, Dialer: dialer, Timeout: cfg.GetTimeout()}

		return rt.RoundTrip(ctx)
	})
	return wg.Wait()
}

func server(cfg *config.Config, tun wgtun.Device) error {
	listener, err := transport.ListenTLSTunnelWithCert(cfg.Secret, cfg.Server.LocalAddr, cfg.Server.FallAddr, cfg.Server.Cert, cfg.Server.Key, cfg.CACert)
	if err != nil {
		return err
	}

	var tcpDialer transport.Dialer = &transport.TCPDialer{}
	var ipv6TCPDialer *transport.IPv6TCPDialer
	if cfg.Server.IPv6Hosts != "" {
		var err error
		ipv6TCPDialer, err = transport.NewIPv6TCPDialer(cfg.Server.IPv6Hosts)
		if err != nil {
			return err
		}
		tcpDialer = ipv6TCPDialer
	}

	if ipv6TCPDialer != nil {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGHUP)
		go func() {
			for range c {
				zap.S().Info("Received SIGHUP, reloading IPv6 host matcher rules")
				if err := ipv6TCPDialer.Reload(); err != nil {
					zap.S().Errorf("Failed to reload IPv6 host matcher: %v", err)
				}
			}
		}()
	}

	ipDialer := transport.NewTUNIPDialer(tun)

	wg, ctx := errgroup.WithContext(context.Background())
	wg.Go(func() error {
		return ipDialer.ReadPacketsRoutine(ctx)
	})
	wg.Go(func() error {
		dialer := &transport.TUNTCPDialer{
			TCP: tcpDialer,
			IP:  ipDialer,
		}

		rt := &transport.RoundTripper{Listeners: []transport.Listener{listener}, Dialer: dialer, Timeout: cfg.GetTimeout()}

		return rt.RoundTrip(ctx)
	})
	return wg.Wait()
}
