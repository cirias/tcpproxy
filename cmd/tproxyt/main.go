package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sync/errgroup"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/cirias/tcpproxy/transport"

	"net/http"
	_ "net/http/pprof"
)

const ExitSetupFailed = 1

const (
	ENV_TP_TUN_FD             = "TP_TUN_FD"
	ENV_TP_PROCESS_FOREGROUND = "TP_PROCESS_FOREGROUND"
)

const DefaultMTU = 1420

var foreground = flag.Bool("foreground", false, "Run process in foreground. Default false")
var debug = flag.Bool("debug", false, "enable debug logging")
var mode = flag.String("mode", "", "server or client")
var secret = flag.String("secret", "", "secret shared with client")
var cacert = flag.String("cacert", "", "path of the CA cert file for verify client/server cert (optional)")
var tname = flag.String("tun", "", "TUN device name")
var tunip = flag.String("tunip", "", "TUN device IP address in CIDR")
var timeout = flag.Duration("timeout", 0, "connection timeout (default 1h)")
var metricsaddr = flag.String("metricsaddr", "localhost:6060", "metrics and pprof listening address (empty to disable)")

// client
var raddr = flag.String("raddr", "", "remote connecting address")
var sname = flag.String("sname", "", "TLS server name")
var tunvirtualip = flag.String("tunvirtualip", "", "TUN device virtual client IP for TCP")
var tunproxyport = flag.Int("tunproxyport", 0, "TUN device proxy port that TCP server bind to")
var snihosts = flag.String("snihosts", "", "path of the sni hosts list file")

// server
var laddr = flag.String("laddr", "0.0.0.0:443", "local listening address")
var faddr = flag.String("faddr", "", "fallback http server address (optional)")
var cert = flag.String("cert", "", "path of the cert file")
var key = flag.String("key", "", "path of the cert key file")
var ipv6hosts = flag.String("ipv6hosts", "", "path of the ipv6 hosts list file")

func main() {
	flag.Parse()

	logLevel := slog.LevelInfo
	if *debug {
		logLevel = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: logLevel,
	})))

	slog.Info("Starting tproxyt", "args", os.Args)
	slog.Info("Config",
		"mode", *mode,
		"tun", *tname,
		"tunip", *tunip,
		"laddr", *laddr,
		"raddr", *raddr,
		"foreground", *foreground,
	)

	var run func(wgtun.Device) error
	switch *mode {
	case "client":
		run = client
	case "server":
		run = server
	default:
		flag.PrintDefaults()
		os.Exit(ExitSetupFailed)
	}

	if !*foreground {
		*foreground = os.Getenv(ENV_TP_PROCESS_FOREGROUND) == "1"
	}

	tun, err := createTUN()
	if err != nil {
		slog.Error("could not create TUN device", "err", err)
		os.Exit(ExitSetupFailed)
	}

	if !*foreground {
		env := os.Environ()
		env = append(env, fmt.Sprintf("%s=3", ENV_TP_TUN_FD))
		// env = append(env, fmt.Sprintf("%s=4", ENV_TP_UAPI_FD))
		env = append(env, fmt.Sprintf("%s=1", ENV_TP_PROCESS_FOREGROUND))
		files := [3]*os.File{}
		// if os.Getenv("LOG_LEVEL") != "" && logLevel != device.LogLevelSilent {
		files[0], _ = os.Open(os.DevNull)
		files[1] = os.Stdout
		files[2] = os.Stderr
		/*
		 * } else {
		 *   files[0], _ = os.Open(os.DevNull)
		 *   files[1], _ = os.Open(os.DevNull)
		 *   files[2], _ = os.Open(os.DevNull)
		 * }
		 */
		attr := &os.ProcAttr{
			Files: []*os.File{
				files[0], // stdin
				files[1], // stdout
				files[2], // stderr
				tun.File(),
				// fileUAPI,
			},
			Dir: ".",
			Env: env,
		}

		path, err := os.Executable()
		if err != nil {
			slog.Error("Failed to determine executable", "err", err)
			os.Exit(ExitSetupFailed)
		}

		process, err := os.StartProcess(
			path,
			os.Args,
			attr,
		)
		if err != nil {
			slog.Error("Failed to daemonize", "err", err)
			os.Exit(ExitSetupFailed)
		}
		process.Release()
		return
	}

	if *metricsaddr != "" {
		http.Handle("/metrics", transport.DefaultMetrics.Handler())
		go func(addr string) {
			slog.Info("serving metrics and pprof", "addr", addr)
			if err := http.ListenAndServe(addr, nil); err != nil {
				slog.Error("failed to serve metrics and pprof", "addr", addr, "err", err)
			}
		}(*metricsaddr)
	}

	for {
		event := <-tun.Events()
		// FIXME: somehow EventUP received when the device is not really up
		// use EventMTUUpdate instead
		if event&wgtun.EventMTUUpdate != 0 {
			break
		}
	}
	slog.Info("TUN device up")

	if err := run(tun); err != nil {
		slog.Error("tproxyt exited with error", "err", err)
		os.Exit(1)
	}
}

func createTUN() (wgtun.Device, error) {
	tunFdStr := os.Getenv(ENV_TP_TUN_FD)
	if tunFdStr == "" {
		return wgtun.CreateTUN(*tname, DefaultMTU)
	}

	// construct tun device from supplied fd

	fd, err := strconv.ParseUint(tunFdStr, 10, 32)
	if err != nil {
		return nil, err
	}

	err = syscall.SetNonblock(int(fd), true)
	if err != nil {
		return nil, err
	}

	file := os.NewFile(uintptr(fd), "")
	return wgtun.CreateTUNFromFile(file, DefaultMTU)
}

func client(tun wgtun.Device) error {
	ipListener := transport.NewTUNIPListener(tun)

	var tunTCPListener *transport.TUNTCPListener
	if *tunproxyport != 0 {
		var err error
		tunTCPListener, err = transport.NewTUNTCPListener(tun, *tunip, *tunvirtualip, *tunproxyport)
		if err != nil {
			return err
		}
	}

	var tcpListener transport.Listener = tunTCPListener
	if snihosts != nil && *snihosts != "" {
		listener, err := transport.NewTLSSNIListener(tunTCPListener, *snihosts)
		if err != nil {
			return err
		}
		tcpListener = listener
	}

	wg, ctx := errgroup.WithContext(context.Background())
	wg.Go(func() error {
		return transport.TUNReadPacketsRoutine(ctx, tun, tunTCPListener, ipListener)
	})
	wg.Go(func() error {
		dialer, err := transport.NewTLSTunnelDialerWithCertFile(*secret, "", *raddr, *sname, *cacert)
		// dialer, err := transport.NewTCPDialer(*secret, "", *raddr)
		if err != nil {
			return err
		}

		listeners := []transport.Listener{ipListener, tcpListener}
		rt := &transport.RoundTripper{Listeners: listeners, Dialer: dialer, Timeout: *timeout}

		return rt.RoundTrip(ctx)
	})
	return wg.Wait()
}

func server(tun wgtun.Device) error {
	listener, err := transport.ListenTLSTunnelWithCert(*secret, *laddr, *faddr, *cert, *key, *cacert)
	// listener, err := transport.ListenTCPTunnel(*secret, *laddr, *faddr)
	if err != nil {
		return err
	}

	var tcpDialer transport.Dialer = &transport.TCPDialer{}
	if ipv6hosts != nil && *ipv6hosts != "" {
		ipv6TCPDialer, err := transport.NewIPv6TCPDialer(*ipv6hosts)
		if err != nil {
			return err
		}
		tcpDialer = ipv6TCPDialer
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

		rt := &transport.RoundTripper{Listeners: []transport.Listener{listener}, Dialer: dialer, Timeout: *timeout}

		return rt.RoundTrip(ctx)
	})
	return wg.Wait()
}
