package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

var copyBufPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 8*1024)
	},
}

type NetDialer interface {
	Dial(network, addr string) (net.Conn, error)
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

type Listener interface {
	Accept() (Handshaker, error)
	Addr() net.Addr
	Close() error
}

type Handshaker interface {
	Close() error
	Handshake() (net.Conn, net.Addr, error)
	RemoteAddr() net.Addr
}

type Dialer interface {
	Dial(raddr net.Addr) (net.Conn, error)
}

type RoundTripper struct {
	Listeners []Listener
	Dialer    Dialer
	Timeout   time.Duration
	Metrics   *Metrics
}

func (rt *RoundTripper) metrics() *Metrics {
	if rt.Metrics != nil {
		return rt.Metrics
	}
	return DefaultMetrics
}

func (rt *RoundTripper) RoundTrip(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)

	for _, listener := range rt.Listeners {
		l := listener
		g.Go(func() error {
			go func() {
				// ctx will be canceled on the first not nil error returned from the Go func
				<-ctx.Done()
				l.Close()
			}()

			for {
				h, err := l.Accept()
				if err != nil {
					return fmt.Errorf("could not accept connection from listener %s: %w", l.Addr(), err)
				}

				g.Go(func() error {
					defer h.Close()
					if err := rt.handle(h); err != nil && !errors.Is(err, io.EOF) {
						slog.Error("connection handling failed", "err", err)
					}
					return nil
				})
			}
		})
	}
	return g.Wait()
}

func (rt *RoundTripper) handle(handshaker Handshaker) error {
	m := rt.metrics()
	m.IncConnections()

	slog.Info("handle handshaker", "src", handshaker.RemoteAddr())
	inConn, raddr, err := handshaker.Handshake()
	if err != nil {
		m.IncHandshakeErrors()
		return fmt.Errorf("could not handshake [from %s]: %w", handshaker.RemoteAddr(), err)
	}

	outConn, err := rt.Dialer.Dial(raddr)
	if err != nil {
		m.IncDialErrors()
		return fmt.Errorf("could not dial: %w", err)
	}

	start := time.Now()
	slog.Info("connected through proxy", "src", handshaker.RemoteAddr(), "dst", raddr)

	liveConn := m.TrackConnection(handshaker.RemoteAddr(), raddr)
	defer func() {
		liveConn.Close()
		slog.Info("connection closed",
			"src", handshaker.RemoteAddr(),
			"dst", raddr,
			"duration", time.Since(start),
			"tx", liveConn.TxBytes(),
			"rx", liveConn.RxBytes(),
		)
	}()

	errOnce := sync.Once{}
	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer inConn.Close()
		defer outConn.Close()
		_, e := copyConn("->", inConn, outConn, rt.Timeout, liveConn.AddTx)
		errOnce.Do(func() {
			err = e
		})
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer inConn.Close()
		defer outConn.Close()
		_, e := copyConn("<-", outConn, inConn, rt.Timeout, liveConn.AddRx)
		errOnce.Do(func() {
			err = e
		})
	}()

	wg.Wait()

	return err
}

func copyConn(prefix string, i, o net.Conn, timeout time.Duration, onWrite func(int64)) (int64, error) {
	if timeout == 0 {
		timeout = time.Hour
	}
	var total int64
	b := copyBufPool.Get().([]byte)
	defer copyBufPool.Put(b)

	for {
		if err := i.SetDeadline(time.Now().Add(timeout)); err != nil {
			return total, fmt.Errorf("%s could not set deadline when read from %s: %w", prefix, i.RemoteAddr(), err)
		}
		n, err := i.Read(b)
		if err != nil {
			return total, fmt.Errorf("%s could not read from %s: %w", prefix, i.RemoteAddr(), err)
		}

		if err := o.SetDeadline(time.Now().Add(timeout)); err != nil {
			return total, fmt.Errorf("%s could not set deadline when write to %s: %w", prefix, o.RemoteAddr(), err)
		}
		m, err := o.Write(b[:n])
		if m > 0 && onWrite != nil {
			onWrite(int64(m))
		}
		if err != nil {
			return total, fmt.Errorf("%s could not write to %s: %w", prefix, o.RemoteAddr(), err)
		}
		total += int64(m)
	}
}
