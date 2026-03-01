package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"go.uber.org/zap"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/cirias/tcpproxy/tcpip"
)

func TUNReadPacketsRoutine(ctx context.Context, tun tun.Device, tcpl *TUNTCPListener, ipl *TUNIPListener) error {
	go func() {
		<-ctx.Done()
		// unblock this read routine when things are dying
		tun.Close()
	}()

	defer func() {
		if tcpl != nil {
			close(tcpl.pktCh)
		}
		if ipl != nil {
			close(ipl.pktCh)
		}
	}()

	for {
		buf := allocateBuffer()
		if _, err := buf.ReadFrom(tun); err != nil {
			return fmt.Errorf("could not read from TUN device: %w", err)
		}

		ip := tcpip.IPPacket(buf.PacketBytes())
		ipv4 := ip.IPv4Packet()
		if ipv4 == nil {
			releaseBuffer(buf)
			continue
		}

		dumpDNSMessage(ipv4)

		if tcpl != nil {
			if ipv4.Protocol() == tcpip.ProtocolTCP {
				tcpl.pktCh <- buf
				continue
			}
		}

		if ipl != nil {
			ipl.pktCh <- buf
		}
	}
}

func NewTUNTCPListener(tun tun.Device, tunAddr, virtualClientIPAddr string, lport int) (*TUNTCPListener, error) {
	tunIP, tunIPNet, err := net.ParseCIDR(tunAddr)
	if err != nil {
		return nil, fmt.Errorf("could not parse tunAddr: %w", err)
	}

	virtualClientIP := net.ParseIP(virtualClientIPAddr)
	if virtualClientIP == nil {
		return nil, fmt.Errorf("could not parse virtualClientIPAddr: %w", err)
	}
	if !tunIPNet.Contains(virtualClientIP) {
		return nil, fmt.Errorf("virtualClientIPAddr is not within range of tunAddr")
	}

	laddr := &net.TCPAddr{
		IP:   tunIP,
		Port: lport,
	}
	listener, err := net.ListenTCP("tcp", laddr)
	if err != nil {
		return nil, fmt.Errorf("could not create TCP listener: %w", err)
	}
	zap.S().Infof("created TUN TCP listener, virtualClientIP=%s laddr=%s", virtualClientIP, listener.Addr())

	l := &TUNTCPListener{
		listener: listener,
		tun:      tun,
		tunIP:    tunIP,

		virtualClientIP: virtualClientIP,

		pktCh: make(chan *PacketBuf, 0),
	}
	zap.S().Infof("sizeof l.clientPortToDstAddr=%d", unsafe.Sizeof(l.clientPortToDstAddr))

	go func() {
		if err := l.mapTCPPackets(); err != nil {
			zap.S().Fatal(err)
		}
	}()

	return l, nil
}

type TUNTCPListener struct {
	tun   tun.Device
	tunIP net.IP

	listener net.Listener

	virtualClientIP net.IP

	clientPortToDstAddr      [1 << 16]netip.AddrPort // 2M bytes on 64bit, 1536K bytes on 32bit
	clientPortToDstAddrMutex sync.RWMutex

	pktCh chan *PacketBuf
}

func advanceIP(ip net.IP, ipnet *net.IPNet) {
	if x := ip.To4(); x != nil {
		ip = x
	}
	for {
		for i := len(ip) - 1; i >= 0; i-- {
			ip[i]++
			if ip[i] != 0 && ip[i] != 0xff {
				break
			}
			ip[i] = 1
		}
		if ipnet.Contains(ip) {
			break
		}

		netip := ipnet.IP
		if x := netip.To4(); x != nil {
			netip = x
		}
		copy(ip, netip)
	}
}

func (l *TUNTCPListener) Accept() (Handshaker, error) {
	conn, err := l.listener.Accept()
	if err != nil {
		return nil, fmt.Errorf("could not accept TCP connection: %w", err)
	}

	return &TUNTCPHandshaker{conn, l}, nil
}

func (l *TUNTCPListener) Close() error {
	return l.listener.Close()
}

func (l *TUNTCPListener) Addr() net.Addr {
	return l.listener.Addr()
}

func (l *TUNTCPListener) tcpDaddr(clientPort int) netip.AddrPort {
	l.clientPortToDstAddrMutex.RLock()
	defer l.clientPortToDstAddrMutex.RUnlock()

	return l.clientPortToDstAddr[clientPort]
}

func (l *TUNTCPListener) mapTCPPackets() error {
	for buf := range l.pktCh {
		if err := l.mapOneTCPPacket(buf); err != nil {
			return err
		}
	}
	return nil
}

/*
 * Tun Device Address: 192.168.200.1/24
 * TCP Server Address: 192.168.200.1:12345
 *
 * |--------| 192.168.200.1:56789 -> 1.1.1.1:443 |-----| 192.168.200.2:56789 -> 192.168.200.1:12345 |------------|
 * | Client |                                    | Tun |                                            | TCP Server |
 * |--------| 192.168.200.1:56789 <- 1.1.1.1:443 |-----| 192.168.200.2:56789 <- 192.168.200.1:12345 |------------|
 */
func (l *TUNTCPListener) mapOneTCPPacket(buf *PacketBuf) error {
	defer releaseBuffer(buf)

	ip := tcpip.IPPacket(buf.PacketBytes())
	ip4 := ip.IPv4Packet()
	if ip4 == nil {
		return nil
	}

	tcp := ip4.TransportPacket().(tcpip.TCPPacket)
	if tcp == nil {
		return nil
	}

	laddr := l.listener.Addr().(*net.TCPAddr)

	srcIP := ip4.SrcIP()
	dstIP := ip4.DstIP()
	srcPort := tcp.SrcPort()
	dstPort := tcp.DstPort()

	if dstIP.Equal(l.virtualClientIP) && srcIP.Equal(laddr.IP) && int(srcPort) == laddr.Port {
		// translate packets came from TCP server
		// NOTE: l.tunIP and laddr.IP are the same

		var oaddr netip.AddrPort
		{
			l.clientPortToDstAddrMutex.RLock()
			oaddr = l.clientPortToDstAddr[dstPort]
			l.clientPortToDstAddrMutex.RUnlock()
		}

		ip4.SetSrcIP(oaddr.Addr().AsSlice())
		tcp.SetSrcPort(oaddr.Port())
		ip4.SetDstIP(l.tunIP)
	} else if srcIP.Equal(l.tunIP) {
		// translate packets came from kernel TCP stack

		if tcp.SYN() && !tcp.ACK() {
			zap.S().Infof("initialize connection state for %s:%d to %s:%d", l.tunIP, srcPort, dstIP, dstPort)

			dst, ok := netip.AddrFromSlice(dstIP)
			if !ok {
				zap.S().Errorf("could not convert net.IP to netip.Addr: %s", dstIP)
			}

			{
				l.clientPortToDstAddrMutex.Lock()
				l.clientPortToDstAddr[srcPort] = netip.AddrPortFrom(dst, dstPort)
				l.clientPortToDstAddrMutex.Unlock()
			}
		}

		ip4.SetSrcIP(l.virtualClientIP)
		ip4.SetDstIP(laddr.IP)
		tcp.SetDstPort(uint16(laddr.Port))
	}

	ip4.UpdateChecksum()
	tcp.UpdateChecksum(ip4)

	_, err := buf.WriteTo(l.tun)
	return err
}

type TUNTCPHandshaker struct {
	net.Conn
	listener *TUNTCPListener
}

func (h *TUNTCPHandshaker) Handshake() (conn net.Conn, raddr net.Addr, err error) {
	clientAddr := h.Conn.RemoteAddr().(*net.TCPAddr)

	addr := net.TCPAddrFromAddrPort(h.listener.tcpDaddr(clientAddr.Port))
	if addr == nil {
		h.Conn.Close()
		return nil, nil, fmt.Errorf("no original address found for port %d", clientAddr.Port)
	}

	return h.Conn, addr, nil
}

func NewTUNIPListener(tun tun.Device) *TUNIPListener {
	return &TUNIPListener{
		tun:    tun,
		pktCh:  make(chan *PacketBuf, 0),
		mutex:  &sync.Mutex{},
		closed: make(chan struct{}),
	}
}

type TUNIPListener struct {
	tun    tun.Device
	pktCh  chan *PacketBuf
	mutex  *sync.Mutex
	closed chan struct{}
}

func (l *TUNIPListener) Addr() net.Addr {
	return &TUNAddr{}
}

func (l *TUNIPListener) Accept() (Handshaker, error) {
	ifname, err := l.tun.Name()
	if err != nil {
		return nil, fmt.Errorf("could not get name of TUN device: %w", err)
	}

	l.mutex.Lock()

	var buf *PacketBuf
	var ok bool
	select {
	case <-l.closed:
		zap.S().Infof("TUNIPListener is closed")
		return nil, io.EOF
	case buf, ok = <-l.pktCh:
		if !ok {
			zap.S().Infof("TUNIPListener input packet channel is closed")
			return nil, io.EOF
		}
	}

	once := new(sync.Once)

	reader := &PacketReader{
		closedCh: make(chan struct{}),
		pktCh:    l.pktCh,
		firstPkt: buf,
	}

	return &TUNIPHandshaker{
		Conn: &TUNIPConn{
			ifname: ifname,
			closeFunc: func() error {
				once.Do(func() {
					reader.Close()
					l.mutex.Unlock()
				})
				return nil
			},
			r: reader,
			w: l.tun,
		},
	}, nil
}

func (l *TUNIPListener) Close() error {
	close(l.closed)
	return nil
}

type TUNIPHandshaker struct {
	Conn *TUNIPConn
}

func (h *TUNIPHandshaker) Close() error {
	return h.Conn.Close()
}

func (h *TUNIPHandshaker) RemoteAddr() net.Addr {
	return h.Conn.RemoteAddr()
}

func (h *TUNIPHandshaker) Handshake() (conn net.Conn, raddr net.Addr, err error) {
	raddr = &TUNAddr{}
	return h.Conn, raddr, nil
}

type PacketReader struct {
	closedCh         chan struct{}
	pktCh            <-chan *PacketBuf
	firstPkt         *PacketBuf
	readFirstPktOnce sync.Once
}

func (r *PacketReader) Close() {
	close(r.closedCh)
}

func (r *PacketReader) Read(p []byte, offset int) (int, error) {
	n := 0
	r.readFirstPktOnce.Do(func() {
		n = copy(p[offset:], r.firstPkt.PacketBytes())
		releaseBuffer(r.firstPkt)
		r.firstPkt = nil
	})
	if n > 0 {
		return n, nil
	}

	select {
	case <-r.closedCh:
		return 0, io.EOF
	case buf, ok := <-r.pktCh:
		if !ok {
			return 0, io.EOF
		}
		defer releaseBuffer(buf)

		n = copy(p[offset:], buf.PacketBytes())
		return n, nil
	}
}

func NewTUNIPDialer(tun tun.Device) *TUNIPDialer {
	// glog.Infof("created TUN IP dialer on %s", t.name)
	return &TUNIPDialer{
		tun:       tun,
		ipToGroup: make(map[netip.Addr]*TUNIPDailerConnGroup),
	}
}

type TUNIPDialer struct {
	tun tun.Device

	mutex     sync.RWMutex
	ipToGroup map[netip.Addr]*TUNIPDailerConnGroup

	addr net.Addr
}

func (d *TUNIPDialer) ReadPacketsRoutine(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		// unblock this read routine when things are dying
		d.tun.Close()
	}()

	for {
		buf := allocateBuffer()
		n, err := buf.ReadFrom(d.tun)
		if err != nil {
			releaseBuffer(buf)
			return fmt.Errorf("could not read from TUN device: %w", err)
		}
		if n == 0 {
			releaseBuffer(buf)
			continue
		}

		ip := tcpip.IPPacket(buf.PacketBytes())
		ip4 := ip.IPv4Packet()
		if ip4 == nil {
			releaseBuffer(buf)
			zap.S().Warnf("received IPv6 packet from TUN device")
			continue
		}

		dstip, _ := netip.AddrFromSlice(ip4.DstIP())

		d.mutex.Lock()
		group, ok := d.ipToGroup[dstip]
		if !ok {
			d.mutex.Unlock()
			releaseBuffer(buf)
			zap.S().Warnf("Unknown destination of packet: %s", dstip)
			continue
		}

		if group.size() == 0 {
			delete(d.ipToGroup, dstip)
			close(group.ch)
			d.mutex.Unlock()
			releaseBuffer(buf)
			zap.S().Infof("closed TUNDialerConnGroup for client %s", dstip)
			continue
		}
		d.mutex.Unlock()

		select {
		case group.ch <- buf:
		default:
			releaseBuffer(buf)
			zap.S().Warnf("Dropped packet for %s (buffer full)", dstip)
		}
	}
}

func (d *TUNIPDialer) Dial(raddr net.Addr) (net.Conn, error) {
	ifname, err := d.tun.Name()
	if err != nil {
		return nil, fmt.Errorf("could not get name of TUN device: %w", err)
	}

	conn := &TUNIPDialerConn{
		dialer: d,
		done:   make(chan struct{}),
		readCh: make(chan *PacketBuf),
	}

	return &TUNIPConn{
		ifname:    ifname,
		closeFunc: func() error { return conn.Close() },
		r:         conn,
		w:         conn,
	}, nil
}

func (d *TUNIPDialer) delConn(c *TUNIPDialerConn) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if !c.closed {
		close(c.done)
		c.closed = true
	}

	if c.clientIP == nil {
		// conn has not been added to the dialer group yet
		return
	}

	group, ok := d.ipToGroup[*c.clientIP]
	if ok {
		delete(group.conns, c)
	}
}

func (d *TUNIPDialer) addConn(clientIP netip.Addr, c *TUNIPDialerConn) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if c.closed {
		return
	}

	c.clientIP = &clientIP

	group, ok := d.ipToGroup[clientIP]
	if !ok {
		group = &TUNIPDailerConnGroup{
			ch:    make(chan *PacketBuf, 1024), // whole_buffer_size = packet_buf_size * chan_size = 2048 * 1024 = 2MB
			conns: make(map[*TUNIPDialerConn]struct{}),
		}
		d.ipToGroup[clientIP] = group
	}
	go func() {
		var buf *PacketBuf
		var ok bool

		for {
			select {
			case <-c.done:
				return
			case buf, ok = <-group.ch:
				if !ok {
					return
				}
			}
			select {
			case <-c.done:
				releaseBuffer(buf)
				return
			case c.readCh <- buf:
			}
		}
	}()
	group.conns[c] = struct{}{}
}

type TUNIPDailerConnGroup struct {
	ch    chan *PacketBuf
	conns map[*TUNIPDialerConn]struct{}
}

func (g *TUNIPDailerConnGroup) size() int {
	return len(g.conns)
}

type TUNIPDialerConn struct {
	dialer    *TUNIPDialer
	writeOnce sync.Once
	done      chan struct{}
	readCh    chan *PacketBuf
	closed    bool
	clientIP  *netip.Addr
}

func (c *TUNIPDialerConn) Close() error {

	c.dialer.delConn(c)

	return nil
}

func (c *TUNIPDialerConn) Read(p []byte, offset int) (int, error) {
	select {
	case <-c.done:
		return 0, io.EOF
	case buf, ok := <-c.readCh:
		if !ok {
			return 0, io.EOF
		}
		defer releaseBuffer(buf)
		n := copy(p[offset:], buf.PacketBytes())
		return n, nil
	}
}

// Write send an IP packet to the local tun interface.
// The method is usually called at the server side.
// The written packet is usually read from the tunnel sent by the client.
func (c *TUNIPDialerConn) Write(b []byte, offset int) (int, error) {
	var err error
	c.writeOnce.Do(func() {
		ip := tcpip.IPPacket(b[offset:])
		ip4 := ip.IPv4Packet()
		if ip4 == nil {
			err = fmt.Errorf("IPv6 packet is not supported")
			return
		}

		// client ip address of the virtual network
		srcIP, _ := netip.AddrFromSlice(ip4.SrcIP())

		c.dialer.addConn(srcIP, c)
	})
	if err != nil {
		return 0, err
	}

	return c.dialer.tun.Write(b, offset)
}

type TUNIPConn struct {
	ifname string

	once      sync.Once
	closeFunc func() error

	r    OffsetReader
	w    OffsetWriter
	wbuf bytes.Buffer
}

func (c *TUNIPConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p, 4)
	p[2] = 0
	p[3] = 0
	binary.BigEndian.PutUint16(p[:2], uint16(n))
	return 4 + n, err
}

func (c *TUNIPConn) Write(b []byte) (int, error) {
	headerLength := 4
	c.wbuf.Write(b)
	for {
		if c.wbuf.Len() < headerLength {
			return len(b), nil
		}

		n := int(binary.BigEndian.Uint16(c.wbuf.Bytes()[:2]))
		// FIXME how could n be zero?
		if c.wbuf.Len() < headerLength+n {
			return len(b), nil
		}

		ipPacketBytes := c.wbuf.Next(headerLength + n)

		ip := tcpip.IPPacket(ipPacketBytes[headerLength:])
		if ip.Version() == 4 {
			dumpDNSMessage(ip.IPv4Packet())
		}

		if _, err := c.w.Write(ipPacketBytes, headerLength); err != nil {
			return len(b), err
		}
	}
}

func (c *TUNIPConn) Close() error {
	return c.closeFunc()
}

func (c *TUNIPConn) LocalAddr() net.Addr {
	return &TUNAddr{c.ifname}
}

func (c *TUNIPConn) RemoteAddr() net.Addr {
	return &TUNAddr{c.ifname}
}

func (c *TUNIPConn) SetDeadline(t time.Time) error {
	// panic("not implemented")
	return nil
}

func (c *TUNIPConn) SetReadDeadline(t time.Time) error {
	panic("not implemented")
}

func (c *TUNIPConn) SetWriteDeadline(t time.Time) error {
	panic("not implemented")
}

type TUNAddr struct {
	ifname string
}

func (a *TUNAddr) Network() string {
	return "tun_if"
}

func (a *TUNAddr) String() string {
	if a.ifname == "" {
		return a.Network()
	}
	return a.Network() + ":" + a.ifname
}

type OffsetReader interface {
	Read([]byte, int) (int, error)
}

type OffsetWriter interface {
	Write([]byte, int) (int, error)
}

func dumpDNSMessage(ipv4 tcpip.IPv4Packet) {
	if ipv4.Protocol() != tcpip.ProtocolUDP {
		return
	}

	udp := ipv4.TransportPacket().(tcpip.UDPPacket)
	var parser dnsmessage.Parser
	if _, err := parser.Start(udp.Payload()); err != nil {
		zap.S().Debugf("could not parse dns message: %s", err)
		return
	}

	// zap.S().Debugf("DNS Packet: %s:%d -> %s:%d", ipv4.SrcIP(), udp.SrcPort(), ipv4.DstIP(), udp.DstPort())

	s := zap.S().With(
		"src", fmt.Sprintf("%s:%d", ipv4.SrcIP(), udp.SrcPort()),
		"dst", fmt.Sprintf("%s:%d", ipv4.DstIP(), udp.DstPort()),
	)

	questions, err := parser.AllQuestions()
	if err != nil {
		s.Debugf("could not parse dns questions: %s", err)
	} else {
		for _, question := range questions {
			s.Debugf("%s", question.GoString())
		}
	}

	answers, err := parser.AllAnswers()
	if err != nil {
		s.Debugf("could not parse dns answers: %s", err)
	} else {
		for _, answer := range answers {
			s.Debugf("%s", answer.GoString())
		}
	}
}
