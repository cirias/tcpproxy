package transport

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultMetrics is the package-level metrics collector used when RoundTripper.Metrics is nil.
var DefaultMetrics = NewMetrics()

// Metrics collects proxy and TUN metrics and tracks live connections.
type Metrics struct {
	connectionsTotal         atomic.Uint64
	activeConnections        atomic.Int64
	handshakeErrorsTotal     atomic.Uint64
	dialErrorsTotal          atomic.Uint64
	fallbackConnectionsTotal atomic.Uint64
	txBytesTotal             atomic.Uint64
	rxBytesTotal             atomic.Uint64
	tunDroppedPacketsTotal   atomic.Uint64
	tunUnknownDestTotal      atomic.Uint64

	nextConnID atomic.Uint64
	mu         sync.RWMutex
	liveConns  map[uint64]*LiveConn
}

// LiveConn represents an active proxied connection.
type LiveConn struct {
	ID        uint64
	Src       string
	Dst       string
	Network   string
	StartTime time.Time

	txBytes   atomic.Int64
	rxBytes   atomic.Int64
	metrics   *Metrics
	closeOnce sync.Once
}

// NewMetrics creates a new Metrics collector.
func NewMetrics() *Metrics {
	return &Metrics{
		liveConns: make(map[uint64]*LiveConn),
	}
}

func (m *Metrics) IncConnections() {
	m.connectionsTotal.Add(1)
}

func (m *Metrics) IncHandshakeErrors() {
	m.handshakeErrorsTotal.Add(1)
}

func (m *Metrics) IncDialErrors() {
	m.dialErrorsTotal.Add(1)
}

func (m *Metrics) IncFallbackConnections() {
	m.fallbackConnectionsTotal.Add(1)
}

func (m *Metrics) IncTUNDroppedPackets() {
	m.tunDroppedPacketsTotal.Add(1)
}

func (m *Metrics) IncTUNUnknownDestPackets() {
	m.tunUnknownDestTotal.Add(1)
}

// TrackConnection registers a new active connection and returns its LiveConn handle.
func (m *Metrics) TrackConnection(src, dst net.Addr) *LiveConn {
	id := m.nextConnID.Add(1)
	var srcStr, dstStr, netStr string
	if src != nil {
		srcStr = src.String()
	}
	if dst != nil {
		dstStr = dst.String()
		netStr = dst.Network()
	}

	lc := &LiveConn{
		ID:        id,
		Src:       srcStr,
		Dst:       dstStr,
		Network:   netStr,
		StartTime: time.Now(),
		metrics:   m,
	}

	m.mu.Lock()
	m.liveConns[id] = lc
	m.mu.Unlock()
	m.activeConnections.Add(1)

	return lc
}

// AddTx records n transmitted bytes (in -> out) for this connection and the global counter.
func (lc *LiveConn) AddTx(n int64) {
	if n <= 0 {
		return
	}
	lc.txBytes.Add(n)
	if lc.metrics != nil {
		lc.metrics.txBytesTotal.Add(uint64(n))
	}
}

// AddRx records n received bytes (out -> in) for this connection and the global counter.
func (lc *LiveConn) AddRx(n int64) {
	if n <= 0 {
		return
	}
	lc.rxBytes.Add(n)
	if lc.metrics != nil {
		lc.metrics.rxBytesTotal.Add(uint64(n))
	}
}

// TxBytes returns the total transmitted bytes for this connection.
func (lc *LiveConn) TxBytes() int64 {
	return lc.txBytes.Load()
}

// RxBytes returns the total received bytes for this connection.
func (lc *LiveConn) RxBytes() int64 {
	return lc.rxBytes.Load()
}

// Close removes the connection from the live connections registry.
func (lc *LiveConn) Close() {
	lc.closeOnce.Do(func() {
		if lc.metrics == nil {
			return
		}
		lc.metrics.mu.Lock()
		delete(lc.metrics.liveConns, lc.ID)
		lc.metrics.mu.Unlock()
		lc.metrics.activeConnections.Add(-1)
	})
}

// Handler returns an http.Handler that writes metrics in Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		m.WritePrometheus(w)
	})
}

// WritePrometheus writes all current metrics in Prometheus text exposition format to w.
func (m *Metrics) WritePrometheus(w io.Writer) {
	var b strings.Builder

	writeMetricHeader(&b, "tcpproxy_connections_total", "Total number of accepted connections.", "counter")
	fmt.Fprintf(&b, "tcpproxy_connections_total %d\n", m.connectionsTotal.Load())

	writeMetricHeader(&b, "tcpproxy_active_connections", "Current number of active proxied connections.", "gauge")
	fmt.Fprintf(&b, "tcpproxy_active_connections %d\n", m.activeConnections.Load())

	writeMetricHeader(&b, "tcpproxy_handshake_errors_total", "Total number of connection handshake errors.", "counter")
	fmt.Fprintf(&b, "tcpproxy_handshake_errors_total %d\n", m.handshakeErrorsTotal.Load())

	writeMetricHeader(&b, "tcpproxy_dial_errors_total", "Total number of outbound dial errors.", "counter")
	fmt.Fprintf(&b, "tcpproxy_dial_errors_total %d\n", m.dialErrorsTotal.Load())

	writeMetricHeader(&b, "tcpproxy_fallback_connections_total", "Total number of connections routed to fallback server.", "counter")
	fmt.Fprintf(&b, "tcpproxy_fallback_connections_total %d\n", m.fallbackConnectionsTotal.Load())

	writeMetricHeader(&b, "tcpproxy_tx_bytes_total", "Total bytes transmitted from inbound to outbound connections.", "counter")
	fmt.Fprintf(&b, "tcpproxy_tx_bytes_total %d\n", m.txBytesTotal.Load())

	writeMetricHeader(&b, "tcpproxy_rx_bytes_total", "Total bytes received from outbound to inbound connections.", "counter")
	fmt.Fprintf(&b, "tcpproxy_rx_bytes_total %d\n", m.rxBytesTotal.Load())

	writeMetricHeader(&b, "tcpproxy_tun_dropped_packets_total", "Total TUN packets dropped due to full buffer.", "counter")
	fmt.Fprintf(&b, "tcpproxy_tun_dropped_packets_total %d\n", m.tunDroppedPacketsTotal.Load())

	writeMetricHeader(&b, "tcpproxy_tun_unknown_dest_packets_total", "Total TUN packets dropped due to unknown destination.", "counter")
	fmt.Fprintf(&b, "tcpproxy_tun_unknown_dest_packets_total %d\n", m.tunUnknownDestTotal.Load())

	conns := m.snapshotLiveConns()
	now := time.Now()

	writeMetricHeader(&b, "tcpproxy_live_connection_tx_bytes", "Transmitted bytes for a currently active connection.", "gauge")
	for _, c := range conns {
		fmt.Fprintf(&b, "tcpproxy_live_connection_tx_bytes{%s} %d\n", formatConnLabels(c), c.TxBytes())
	}

	writeMetricHeader(&b, "tcpproxy_live_connection_rx_bytes", "Received bytes for a currently active connection.", "gauge")
	for _, c := range conns {
		fmt.Fprintf(&b, "tcpproxy_live_connection_rx_bytes{%s} %d\n", formatConnLabels(c), c.RxBytes())
	}

	writeMetricHeader(&b, "tcpproxy_live_connection_duration_seconds", "Duration in seconds of a currently active connection.", "gauge")
	for _, c := range conns {
		dur := now.Sub(c.StartTime).Seconds()
		if dur < 0 {
			dur = 0
		}
		fmt.Fprintf(&b, "tcpproxy_live_connection_duration_seconds{%s} %.3f\n", formatConnLabels(c), dur)
	}

	_, _ = io.WriteString(w, b.String())
}

func (m *Metrics) snapshotLiveConns() []*LiveConn {
	m.mu.RLock()
	conns := make([]*LiveConn, 0, len(m.liveConns))
	for _, c := range m.liveConns {
		conns = append(conns, c)
	}
	m.mu.RUnlock()

	sort.Slice(conns, func(i, j int) bool {
		return conns[i].ID < conns[j].ID
	})
	return conns
}

func writeMetricHeader(b *strings.Builder, name, help, metricType string) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s %s\n", name, metricType)
}

func formatConnLabels(c *LiveConn) string {
	return fmt.Sprintf(
		`id="%s",src="%s",dst="%s",network="%s"`,
		strconv.FormatUint(c.ID, 10),
		escapeLabelValue(c.Src),
		escapeLabelValue(c.Dst),
		escapeLabelValue(c.Network),
	)
}

var labelEscaper = strings.NewReplacer(
	`\`, `\\`,
	`"`, `\"`,
	"\n", `\n`,
)

func escapeLabelValue(s string) string {
	return labelEscaper.Replace(s)
}
