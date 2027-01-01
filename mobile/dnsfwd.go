package mobile

// Local DNS forwarder for Xray profiles (dnsMode=proxy, the
// default). TUN DNS arrives as SOCKS UDP to :53; a WS/gRPC/XHTTP
// outbound cannot carry UDP, and Xray's own dns outbound answers
// A/AAAA from its built-in client over the direct dialer (queries
// would leave the tunnel). So the generated config routes inbound
// UDP :53 to a socks outbound pointing here, and this forwarder
// turns each query into DNS-over-TCP through the app SOCKS inbound
// (127.0.0.1:1080 CONNECT resolver:53), which rides the proxy
// outbound over any TCP transport. Queries stay inside the tunnel.
//
// It is a minimal SOCKS5 server: no-auth greeting, UDP ASSOCIATE,
// then UDP packets with a SOCKS header. The queried resolver is
// ignored and rewritten to the profile resolver (default
// 8.8.8.8:53); the reply keeps the original header so the source
// looks like the resolver the app asked. TCP :53 needs no
// forwarder: routing sends it straight to the proxy outbound.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

type dnsForwarder struct {
	tcpLn     net.Listener
	socksAddr string // app SOCKS inbound to CONNECT through
	resolver  string // host:port DNS-over-TCP target
	sem       chan struct{}
	mu        sync.Mutex
	udpConns  map[*net.UDPConn]struct{}
	closed    bool
}

var (
	dnsFwdMu sync.Mutex
	dnsFwd   *dnsForwarder
)

// startDnsForwarder (re)starts the forwarder on DnsFwdAddr.
// socksPort is the generated Xray SOCKS inbound port; resolverIP/
// resolverPort are the DNS-over-TCP target (profile dnsServer/
// dnsPort, defaults applied by the caller).
func startDnsForwarder(socksPort int, resolverIP string, resolverPort int) error {
	stopDnsForwarder()
	ln, err := net.Listen("tcp", DnsFwdAddr)
	if err != nil {
		return fmt.Errorf("dns forwarder listen %s: %w", DnsFwdAddr, err)
	}
	f := &dnsForwarder{
		tcpLn:     ln,
		socksAddr: fmt.Sprintf("127.0.0.1:%d", socksPort),
		resolver:  net.JoinHostPort(resolverIP, fmt.Sprint(resolverPort)),
		sem:       make(chan struct{}, 64),
		udpConns:  make(map[*net.UDPConn]struct{}),
	}
	dnsFwdMu.Lock()
	dnsFwd = f
	dnsFwdMu.Unlock()
	go f.acceptLoop()
	return nil
}

func stopDnsForwarder() {
	dnsFwdMu.Lock()
	f := dnsFwd
	dnsFwd = nil
	dnsFwdMu.Unlock()
	if f == nil {
		return
	}
	f.mu.Lock()
	f.closed = true
	for c := range f.udpConns {
		_ = c.Close()
	}
	f.mu.Unlock()
	_ = f.tcpLn.Close()
}

func (f *dnsForwarder) acceptLoop() {
	for {
		c, err := f.tcpLn.Accept()
		if err != nil {
			return
		}
		go f.handleAssoc(c)
	}
}

// handleAssoc speaks just enough SOCKS5 for Xray's socks outbound
// UDP associate, then relays packets until the control TCP closes.
func (f *dnsForwarder) handleAssoc(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 || req[1] != 3 {
		return
	}
	if err := skipSocksAddr(c, req[3]); err != nil {
		return
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = udp.Close()
		return
	}
	f.udpConns[udp] = struct{}{}
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.udpConns, udp)
		f.mu.Unlock()
		_ = udp.Close()
	}()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := c.Write(reply); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	go f.udpLoop(udp)
	// Association lives as long as the control connection.
	_, _ = io.Copy(io.Discard, c)
}

func skipSocksAddr(c net.Conn, atyp byte) error {
	var n int
	switch atyp {
	case 1:
		n = 4
	case 3:
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		n = int(b[0])
	case 4:
		n = 16
	default:
		return errors.New("bad atyp")
	}
	_, err := io.ReadFull(c, make([]byte, n+2))
	return err
}

func (f *dnsForwarder) udpLoop(udp *net.UDPConn) {
	buf := make([]byte, 4096)
	connected := false
	for {
		n, src, err := udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !connected {
			// Upgrade to a connected socket on the same
			// local port: unconnected sendto is EPERM on
			// some kernels/sandboxes, and connected also
			// pins replies to this association's peer.
			local := udp.LocalAddr().(*net.UDPAddr)
			_ = udp.Close()
			network := "udp6"
			if src.IP.To4() != nil {
				network = "udp4"
			}
			conn, err := net.DialUDP(network, local, src)
			if err != nil {
				return
			}
			f.mu.Lock()
			delete(f.udpConns, udp)
			if f.closed {
				f.mu.Unlock()
				_ = conn.Close()
				return
			}
			f.udpConns[conn] = struct{}{}
			f.mu.Unlock()
			udp = conn
			connected = true
		}
		pkt := append([]byte(nil), buf[:n]...)
		var token struct{}
		select {
		case f.sem <- token:
			go func(conn *net.UDPConn) {
				defer func() { <-f.sem }()
				f.answer(conn, pkt)
			}(udp)
		default:
			// Saturated: drop; the app resolver retries.
		}
	}
}

// answer forwards one DNS query as DNS-over-TCP through the app
// SOCKS inbound (and thus the proxy outbound) and relays the
// reply with the original SOCKS UDP header.
func (f *dnsForwarder) answer(udp *net.UDPConn, pkt []byte) {
	headerLen, ok := socksUdpHeaderLen(pkt)
	if !ok || headerLen >= len(pkt) {
		return
	}
	query := pkt[headerLen:]
	resp, err := f.queryTcp(query)
	if err != nil || len(resp) == 0 {
		return
	}
	out := append(append([]byte(nil), pkt[:headerLen]...), resp...)
	_, _ = udp.Write(out)
}

func socksUdpHeaderLen(pkt []byte) (int, bool) {
	if len(pkt) < 4 || pkt[2] != 0 { // RSV + FRAG must be 0
		return 0, false
	}
	switch pkt[3] {
	case 1:
		return 10, len(pkt) >= 10
	case 3:
		if len(pkt) < 5 {
			return 0, false
		}
		n := 4 + 1 + int(pkt[4]) + 2
		return n, len(pkt) >= n
	case 4:
		return 22, len(pkt) >= 22
	}
	return 0, false
}

func (f *dnsForwarder) queryTcp(query []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", f.socksAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[1] != 0 {
		return nil, errors.New("dns fwd socks greeting")
	}
	host, portStr, err := net.SplitHostPort(f.resolver)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, errors.New("dns fwd resolver not an IP")
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return nil, err
	}
	var req []byte
	if ip4 := ip.To4(); ip4 != nil {
		req = []byte{5, 1, 0, 1}
		req = append(req, ip4...)
	} else {
		req = []byte{5, 1, 0, 4}
		req = append(req, ip.To16()...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	// CONNECT reply: ver rep rsv atyp addr port. The reply is
	// written before the outbound dials (Xray socks inbound), so
	// only the DNS response below proves the path.
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
		return nil, errors.New("dns fwd socks connect")
	}
	if err := skipSocksAddr(c, head[3]); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := c.Write(append(lenBuf[:], query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > 65535 {
		return nil, errors.New("dns fwd bad response length")
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
