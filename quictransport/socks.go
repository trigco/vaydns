package quictransport

import (
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// SOCKS5 client listener -> QUIC streams -> exit dial.
// TCP CONNECT per stream. UDP ASSOCIATE: DNS (port 53) rides a
// QUIC stream as DNS-over-TCP to the resolver (reliable, proven
// Smart/legacy policy); other UDP rides QUIC datagrams through a
// single dispatcher that echoes the original SOCKS UDP header.
//
// v0.8.45 device bug: every UDP ASSOCIATE spawned its own
// ReceiveDatagram goroutine on the shared QUIC conn (replies raced
// to a random associate) and replies carried a fake 0.0.0.0:53
// source header, so Android's resolver dropped every DNS answer —
// Connected, ~700 poll qps, nothing loaded. TCP worked in harness
// but apps resolve first, so no traffic flowed.

type SocksStats struct {
	BytesUp       atomic.Int64
	BytesDown     atomic.Int64
	Streams       atomic.Int64
	ActiveStreams atomic.Int64
	DNSQueries    atomic.Int64
	DatagramsUp   atomic.Int64
	DatagramsDown atomic.Int64
	Errors        atomic.Int64
}

type udpAssoc struct {
	udp    *net.UDPConn
	mu     sync.Mutex
	client *net.UDPAddr
	header []byte       // last SOCKS UDP header seen for its target
	reply  func([]byte) // test hook (sandbox blocks UDP loopback)
}

type socksServer struct {
	conn    *quic.Conn
	stats   *SocksStats
	dnsPort int
	mu      sync.Mutex
	byTgt   map[string]*udpAssoc
	once    sync.Once
}

func ServeSOCKS(ln net.Listener, conn *quic.Conn) error {
	return ServeSOCKSWithStats(ln, conn, &SocksStats{})
}

func ServeSOCKSWithStats(ln net.Listener, conn *quic.Conn, stats *SocksStats) error {
	s := &socksServer{conn: conn, stats: stats, dnsPort: 53, byTgt: map[string]*udpAssoc{}}
	return s.serve(ln)
}

func (s *socksServer) serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

// readSocksAddr parses ATYP+addr+port from the head of buf,
// returning host, port and bytes consumed.
func readSocksAddr(buf []byte) (host string, port int, used int, ok bool) {
	if len(buf) < 1 {
		return "", 0, 0, false
	}
	switch buf[0] {
	case 1:
		if len(buf) < 7 {
			return "", 0, 0, false
		}
		return net.IP(buf[1:5]).String(), int(binary.BigEndian.Uint16(buf[5:7])), 7, true
	case 3:
		if len(buf) < 2 {
			return "", 0, 0, false
		}
		l := int(buf[1])
		if len(buf) < 2+l+2 {
			return "", 0, 0, false
		}
		return string(buf[2 : 2+l]), int(binary.BigEndian.Uint16(buf[2+l : 4+l])), 4 + l, true
	case 4:
		if len(buf) < 19 {
			return "", 0, 0, false
		}
		return net.IP(buf[1:17]).String(), int(binary.BigEndian.Uint16(buf[17:19])), 19, true
	}
	return "", 0, 0, false
}

// readRequest reads exactly one SOCKS5 request (VER CMD RSV ATYP
// addr port). Exact reads matter: a single big Read can swallow a
// pipelined greeting+request or request+payload (TLS ClientHello)
// and silently discard the extra bytes — stream then hangs.
func readRequest(c net.Conn) (cmd byte, host string, port int, err error) {
	head := make([]byte, 4)
	if _, err = io.ReadFull(c, head); err != nil {
		return 0, "", 0, err
	}
	if head[0] != 5 {
		return 0, "", 0, fmt.Errorf("bad socks version %d", head[0])
	}
	var addr []byte
	switch head[3] {
	case 1:
		addr = make([]byte, 6)
	case 3:
		lb := make([]byte, 1)
		if _, err = io.ReadFull(c, lb); err != nil {
			return 0, "", 0, err
		}
		// Wire after length byte: domain + port. Reading the
		// length byte again here would swallow one payload byte
		// or block forever waiting for it (curl domain CONNECT
		// hung 30s on the VPS verify).
		rest := make([]byte, int(lb[0])+2)
		if _, err = io.ReadFull(c, rest); err != nil {
			return 0, "", 0, err
		}
		addr = append(lb, rest...)
	case 4:
		addr = make([]byte, 18)
	default:
		return 0, "", 0, fmt.Errorf("bad atyp %d", head[3])
	}
	if head[3] != 3 {
		if _, err = io.ReadFull(c, addr); err != nil {
			return 0, "", 0, err
		}
	}
	full := append([]byte{head[3]}, addr...)
	host, port, _, ok := readSocksAddr(full)
	if !ok {
		return 0, "", 0, fmt.Errorf("bad socks addr")
	}
	return head[1], host, port, nil
}

func (s *socksServer) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(greet[1]))); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	cmd, host, port, err := readRequest(c)
	if err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	switch cmd {
	case 1: // CONNECT
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		stream, err := s.conn.OpenStreamSync(ctx)
		cancel()
		if err != nil {
			s.stats.Errors.Add(1)
			c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer stream.Close()
		s.stats.Streams.Add(1)
		s.stats.ActiveStreams.Add(1)
		defer s.stats.ActiveStreams.Add(-1)
		if _, err := fmt.Fprintf(stream, "%s\n", target); err != nil {
			s.stats.Errors.Add(1)
			return
		}
		c.SetDeadline(time.Time{})
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		go func() {
			n, _ := io.Copy(stream, c)
			s.stats.BytesUp.Add(n)
			stream.Close() // send FIN, receive side stays open
		}()
		n, _ := io.Copy(c, stream)
		s.stats.BytesDown.Add(n)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	case 3: // UDP ASSOCIATE
		s.udpAssociate(c)
	default:
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func (s *socksServer) udpAssociate(ctrl net.Conn) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		s.stats.Errors.Add(1)
		ctrl.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udp.Close()
	la := udp.LocalAddr().(*net.UDPAddr)
	ctrl.SetDeadline(time.Time{})
	if _, err := ctrl.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(la.Port >> 8), byte(la.Port)}); err != nil {
		return
	}
	// Association dies with its TCP control conn (RFC1928);
	// tun2socks closes it when the UDP session ends.
	go func() {
		io.Copy(io.Discard, ctrl)
		udp.Close()
	}()
	assoc := &udpAssoc{udp: udp}
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		assoc.mu.Lock()
		assoc.client = clientAddr
		assoc.mu.Unlock()
		go s.handleUDPPacket(assoc, pkt)
	}
}

func (s *socksServer) handleUDPPacket(assoc *udpAssoc, pkt []byte) {
	// SOCKS UDP header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA
	if len(pkt) < 4 || pkt[2] != 0 {
		return
	}
	host, port, used, ok := readSocksAddr(pkt[3:])
	if !ok {
		return
	}
	header := append([]byte(nil), pkt[:3+used]...)
	payload := pkt[3+used:]
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if port == s.dnsPort {
		s.dnsViaStream(assoc, header, target, payload)
		return
	}
	// General UDP via datagrams; dispatcher routes the reply back
	// to this associate with the original header echoed, so the
	// app sees the real source address, not 0.0.0.0.
	s.once.Do(func() { go s.datagramLoop() })
	assoc.mu.Lock()
	assoc.header = header
	assoc.mu.Unlock()
	s.mu.Lock()
	s.byTgt[target] = assoc
	s.mu.Unlock()
	s.stats.DatagramsUp.Add(1)
	s.stats.BytesUp.Add(int64(len(payload)))
	if err := s.conn.SendDatagram(append([]byte(target+"\n"), payload...)); err != nil {
		s.stats.Errors.Add(1)
	}
}

func (s *socksServer) datagramLoop() {
	for {
		d, err := s.conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		i := strings.IndexByte(string(d), '\n')
		if i < 0 {
			continue
		}
		target := string(d[:i])
		s.mu.Lock()
		assoc := s.byTgt[target]
		s.mu.Unlock()
		if assoc == nil {
			continue
		}
		assoc.mu.Lock()
		client, header := assoc.client, assoc.header
		assoc.mu.Unlock()
		if client == nil || header == nil {
			continue
		}
		s.stats.DatagramsDown.Add(1)
		s.stats.BytesDown.Add(int64(len(d) - i - 1))
		pkt := append(append([]byte(nil), header...), d[i+1:]...)
		if assoc.reply != nil {
			assoc.reply(pkt)
		} else {
			assoc.udp.WriteToUDP(pkt, client)
		}
	}
}

// dnsViaStream carries one DNS query as DNS-over-TCP over a QUIC
// stream to the resolver. Reliable delivery and the echoed SOCKS
// header (real resolver source) are what Android's resolver needs;
// datagrams gave it neither on device.
func (s *socksServer) dnsViaStream(assoc *udpAssoc, header []byte, target string, query []byte) {
	if len(query) < 12 {
		return
	}
	s.stats.DNSQueries.Add(1)
	if cached := dnsCacheGet(query); cached != nil {
		s.writeUDPReply(assoc, header, cached)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	stream, err := s.conn.OpenStreamSync(ctx)
	cancel()
	if err != nil {
		s.stats.Errors.Add(1)
		return
	}
	defer stream.Close()
	s.stats.Streams.Add(1)
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	if _, err := fmt.Fprintf(stream, "%s\n", target); err != nil {
		s.stats.Errors.Add(1)
		return
	}
	if _, err := stream.Write(append(lb[:], query...)); err != nil {
		s.stats.Errors.Add(1)
		return
	}
	s.stats.BytesUp.Add(int64(len(query)))
	if _, err := io.ReadFull(stream, lb[:]); err != nil {
		s.stats.Errors.Add(1)
		return
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
	if _, err := io.ReadFull(stream, resp); err != nil {
		s.stats.Errors.Add(1)
		return
	}
	s.stats.BytesDown.Add(int64(len(resp)))
	dnsCachePut(query, resp)
	s.writeUDPReply(assoc, header, resp)
}

func (s *socksServer) writeUDPReply(assoc *udpAssoc, header, payload []byte) {
	pkt := append(append([]byte(nil), header...), payload...)
	if assoc.reply != nil {
		assoc.reply(pkt)
		return
	}
	assoc.mu.Lock()
	client := assoc.client
	assoc.mu.Unlock()
	if client == nil {
		return
	}
	assoc.udp.WriteToUDP(pkt, client)
}

// --- small DNS response cache (60s, question-keyed, ID rewritten;
// same policy as Smart/legacy) ---

type dnsCacheEntry struct {
	resp    []byte
	expires time.Time
}

var (
	dnsCacheMu sync.Mutex
	dnsCache   = make(map[string]dnsCacheEntry)
)

func dnsQuestionKey(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	i := 12
	for i < len(msg) && msg[i] != 0 {
		i += int(msg[i]) + 1
	}
	if i+5 > len(msg) {
		return "", false
	}
	return string(msg[12 : i+5]), true
}

func dnsCacheGet(query []byte) []byte {
	key, ok := dnsQuestionKey(query)
	if !ok {
		return nil
	}
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()
	e, ok := dnsCache[key]
	if !ok || time.Now().After(e.expires) {
		return nil
	}
	out := append([]byte(nil), e.resp...)
	out[0], out[1] = query[0], query[1]
	return out
}

func dnsCachePut(query, resp []byte) {
	key, ok := dnsQuestionKey(query)
	if !ok || len(resp) < 12 {
		return
	}
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()
	if len(dnsCache) > 512 {
		dnsCache = make(map[string]dnsCacheEntry)
	}
	dnsCache[key] = dnsCacheEntry{resp: append([]byte(nil), resp...), expires: time.Now().Add(60 * time.Second)}
}

// --- exit side ---

// ExitStats is read by the server cmd for journal telemetry; the
// v0.8.45 journal had no connection/stream lines at all, which made
// device diagnosis blind.
type ExitStats struct {
	Conns      atomic.Int64
	AuthFails  atomic.Int64
	Streams    atomic.Int64
	DialErrors atomic.Int64
	Datagrams  atomic.Int64
	BytesUp    atomic.Int64 // exit -> client
	BytesDown  atomic.Int64 // client -> exit
}

var Exit = &ExitStats{}

// ServeExitListener accepts QUIC connections on one session
// PacketConn, requires profile-key auth, then serves streams and
// UDP datagrams. serverPriv nil = no auth (harness only).
func ServeExitListener(ln *quic.Listener, serverPriv *ecdh.PrivateKey) error {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		go serveExitConn(conn, serverPriv)
	}
}

func serveExitConn(conn *quic.Conn, serverPriv *ecdh.PrivateKey) {
	if serverPriv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		stream, err := conn.AcceptStream(ctx)
		cancel()
		if err != nil || !verifyAuth(stream, serverPriv) {
			Exit.AuthFails.Add(1)
			log.Printf("quic exit: auth failed")
			conn.CloseWithError(1, "auth")
			return
		}
	}
	Exit.Conns.Add(1)
	log.Printf("quic exit: client connected (total %d)", Exit.Conns.Load())
	go func() { // UDP datagram exit
		for {
			d, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			go func(d []byte) {
				i := strings.IndexByte(string(d), '\n')
				if i < 0 {
					return
				}
				target := string(d[:i])
				up, err := net.DialTimeout("udp", target, 5*time.Second)
				if err != nil {
					Exit.DialErrors.Add(1)
					return
				}
				defer up.Close()
				Exit.Datagrams.Add(1)
				up.SetDeadline(time.Now().Add(10 * time.Second))
				up.Write(d[i+1:])
				rbuf := make([]byte, 4096)
				n, err := up.Read(rbuf)
				if err != nil {
					return
				}
				conn.SendDatagram(append([]byte(target+"\n"), rbuf[:n]...))
			}(d)
		}
	}()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			log.Printf("quic exit: client gone: %v", err)
			return
		}
		go handleExit(stream)
	}
}

func handleExit(stream *quic.Stream) {
	defer stream.Close()
	Exit.Streams.Add(1)
	// Target line, byte-exact so pipelined payload stays in stream.
	var line []byte
	one := make([]byte, 1)
	stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	for len(line) < 512 {
		n, err := stream.Read(one)
		if err != nil || n == 0 {
			return
		}
		if one[0] == '\n' {
			break
		}
		line = append(line, one[0])
	}
	stream.SetReadDeadline(time.Time{})
	target := string(line)
	up, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		Exit.DialErrors.Add(1)
		log.Printf("quic exit: dial failed: %v", err)
		return
	}
	defer up.Close()
	go func() {
		n, _ := io.Copy(up, stream)
		Exit.BytesDown.Add(n)
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	n, _ := io.Copy(stream, up)
	Exit.BytesUp.Add(n)
	stream.Close() // send FIN, receive side stays open
}
