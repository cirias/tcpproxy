package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type customTestAddr struct {
	net  string
	addr string
}

func (a customTestAddr) Network() string { return a.net }
func (a customTestAddr) String() string  { return a.addr }

func TestMetrics_BasicAndLiveConnections(t *testing.T) {
	m := NewMetrics()
	m.IncConnections()
	m.IncHandshakeErrors()
	m.IncDialErrors()
	m.IncFallbackConnections()
	m.IncTUNDroppedPackets()
	m.IncTUNUnknownDestPackets()

	src := customTestAddr{net: "tcp", addr: "192.168.1.10:54321"}
	dst := customTestAddr{net: "tcp", addr: "1.1.1.1:443"}
	lc := m.TrackConnection(src, dst)
	lc.AddTx(128)
	lc.AddRx(256)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("unexpected Content-Type: %s", ct)
	}

	body := rec.Body.String()
	expectedSubstrings := []string{
		"tcpproxy_connections_total 1\n",
		"tcpproxy_active_connections 1\n",
		"tcpproxy_handshake_errors_total 1\n",
		"tcpproxy_dial_errors_total 1\n",
		"tcpproxy_fallback_connections_total 1\n",
		"tcpproxy_tx_bytes_total 128\n",
		"tcpproxy_rx_bytes_total 256\n",
		"tcpproxy_tun_dropped_packets_total 1\n",
		"tcpproxy_tun_unknown_dest_packets_total 1\n",
		`tcpproxy_live_connection_tx_bytes{id="1",src="192.168.1.10:54321",dst="1.1.1.1:443",network="tcp"} 128`,
		`tcpproxy_live_connection_rx_bytes{id="1",src="192.168.1.10:54321",dst="1.1.1.1:443",network="tcp"} 256`,
		`tcpproxy_live_connection_duration_seconds{id="1",src="192.168.1.10:54321",dst="1.1.1.1:443",network="tcp"} `,
	}

	for _, exp := range expectedSubstrings {
		if !strings.Contains(body, exp) {
			t.Errorf("expected metrics output to contain %q, got:\n%s", exp, body)
		}
	}

	// Close the live connection and verify it disappears from live gauges while totals remain.
	lc.Close()
	lc.Close() // idempotent

	rec2 := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec2, req)
	body2 := rec2.Body.String()

	if !strings.Contains(body2, "tcpproxy_active_connections 0\n") {
		t.Errorf("expected active connections to be 0 after close, got:\n%s", body2)
	}
	if strings.Contains(body2, `id="1"`) {
		t.Errorf("expected closed connection to be removed from live metrics, got:\n%s", body2)
	}
	if !strings.Contains(body2, "tcpproxy_tx_bytes_total 128\n") || !strings.Contains(body2, "tcpproxy_rx_bytes_total 256\n") {
		t.Errorf("expected total tx/rx bytes to persist after connection close, got:\n%s", body2)
	}
}

func TestRoundTripper_MetricsIntegration(t *testing.T) {
	m := NewMetrics()
	l := newMockListener()

	inClient, inServer := net.Pipe()
	defer inClient.Close()
	outClient, outServer := net.Pipe()
	defer outServer.Close()

	srcAddr := customTestAddr{net: "tcp", addr: "10.0.0.2:12345"}
	dstAddr := customTestAddr{net: "tcp", addr: "93.184.216.34:443"}

	h := &mockHandshaker{
		remoteAddr: srcAddr,
		handshakeFunc: func() (net.Conn, net.Addr, error) {
			return inServer, dstAddr, nil
		},
	}

	rt := &RoundTripper{
		Listeners: []Listener{l},
		Dialer: &mockDialer{
			dialFunc: func(raddr net.Addr) (net.Conn, error) {
				return outClient, nil
			},
		},
		Timeout: time.Second,
		Metrics: m,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- rt.RoundTrip(ctx)
	}()

	l.acceptCh <- h

	// Send 5 bytes in -> out
	go func() {
		_, _ = inClient.Write([]byte("hello"))
	}()
	buf := make([]byte, 5)
	if _, err := outServer.Read(buf); err != nil {
		t.Fatalf("failed reading from outServer: %v", err)
	}

	// Send 5 bytes out -> in
	go func() {
		_, _ = outServer.Write([]byte("world"))
	}()
	if _, err := inClient.Read(buf); err != nil {
		t.Fatalf("failed reading from inClient: %v", err)
	}

	// Allow copyConn onWrite callbacks to complete
	time.Sleep(20 * time.Millisecond)

	// Check live connection metrics while connection is still open
	var sb strings.Builder
	m.WritePrometheus(&sb)
	liveOutput := sb.String()

	if !strings.Contains(liveOutput, "tcpproxy_active_connections 1\n") {
		t.Errorf("expected 1 active connection, got:\n%s", liveOutput)
	}
	if !strings.Contains(liveOutput, `tcpproxy_live_connection_tx_bytes{id="1",src="10.0.0.2:12345",dst="93.184.216.34:443",network="tcp"} 5`) {
		t.Errorf("expected live tx_bytes=5, got:\n%s", liveOutput)
	}
	if !strings.Contains(liveOutput, `tcpproxy_live_connection_rx_bytes{id="1",src="10.0.0.2:12345",dst="93.184.216.34:443",network="tcp"} 5`) {
		t.Errorf("expected live rx_bytes=5, got:\n%s", liveOutput)
	}

	// Close the connection and verify active_connections returns to 0
	_ = inClient.Close()
	_ = outServer.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if m.activeConnections.Load() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := m.activeConnections.Load(); got != 0 {
		t.Fatalf("expected activeConnections=0 after close, got %d", got)
	}

	// Also verify handshake error and dial error increments
	hErr := &mockHandshaker{
		handshakeFunc: func() (net.Conn, net.Addr, error) {
			return nil, nil, errors.New("handshake failed")
		},
	}
	l.acceptCh <- hErr
	time.Sleep(20 * time.Millisecond)
	if got := m.handshakeErrorsTotal.Load(); got != 1 {
		t.Errorf("expected handshakeErrorsTotal=1, got %d", got)
	}
}
