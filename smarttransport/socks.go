package smarttransport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// ServeSocks is the client-side SOCKS5 listener (same addr the legacy
// engine exposes, so TUN/app wiring is unchanged when smart is on).
func ServeSocks(ctx context.Context, addr string, ep *Endpoint) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return ServeSocksListener(ctx, ln, ep)
}

// ServeSocksListener serves on an already-bound listener so callers
// can fail (and fall back to legacy) if the SOCKS port is taken,
// instead of reporting Connected with no listener behind the TUN.
func ServeSocksListener(ctx context.Context, ln net.Listener, ep *Endpoint) error {
	return ServeSocksListenerDynamic(ctx, ln, func() *Endpoint { return ep })
}

// ServeSocksListenerDynamic resolves the endpoint per connection so
// a watchdog session reconnect (new endpoint) does not need the
// SOCKS listener rebound behind the TUN.
func ServeSocksListenerDynamic(ctx context.Context, ln net.Listener, get func() *Endpoint) error {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		ep := get()
		if ep == nil {
			conn.Close()
			continue
		}
		go handleSocksConn(conn, ep)
	}
}

func handleSocksConn(conn net.Conn, ep *Endpoint) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 5 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	conn.Write([]byte{5, 0})
	req, err := readSocksRequest(conn)
	if err != nil {
		return
	}
	if len(req) >= 2 && req[1] == 3 { // UDP ASSOCIATE
		udpAssociate(conn, ep)
		return
	}
	if len(req) < 2 || req[1] != 1 { // only CONNECT otherwise
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	st, err := ep.OpenStream()
	if err != nil {
		return
	}
	defer st.Close()
	st.WriteChunked(req, 100)
	// First downstream payload = SOCKS reply (may merge with data).
	// Timed: an unbounded Read leaked streams forever when the
	// server never replied, and tun2socks retries piled up behind
	// them (50+ active streams on a dead session).
	buf := make([]byte, 4096)
	n, err := readStreamTimeout(st, buf, 20*time.Second)
	if err != nil || n < 2 {
		return
	}
	replyLen := socksReplyLen(buf[:n])
	if replyLen <= 0 || replyLen > n {
		replyLen = n
	}
	conn.Write(buf[:replyLen])
	conn.SetDeadline(time.Time{})
	if replyLen < n {
		conn.Write(buf[replyLen:n])
	}
	go func() {
		io.Copy(conn, st.Conn())
		conn.Close()
	}()
	io.Copy(st.Conn(), conn)
}

func readSocksRequest(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != 5 {
		return nil, errors.New("smarttransport: bad socks version")
	}
	var addrLen int
	switch head[3] {
	case 1:
		addrLen = 4
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		head = append(head, lb...)
		addrLen = int(lb[0])
	case 4:
		addrLen = 16
	default:
		return nil, fmt.Errorf("smarttransport: socks atyp %d", head[3])
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(head, rest...), nil
}

func socksReplyLen(p []byte) int {
	if len(p) < 4 {
		return len(p)
	}
	switch p[3] {
	case 1:
		return 10
	case 3:
		if len(p) < 5 {
			return len(p)
		}
		return 5 + int(p[4]) + 2
	case 4:
		return 22
	}
	return len(p)
}

// dialFromSocksRequest is the direct-exit path (no upstream SOCKS):
// parse CONNECT, dial, synthesize success reply into the stream.
func dialFromSocksRequest(req []byte, st *Stream) (net.Conn, error) {
	if len(req) < 4 || req[1] != 1 {
		return nil, errors.New("smarttransport: only CONNECT")
	}
	var host string
	off := 4
	switch req[3] {
	case 1:
		if len(req) < 10 {
			return nil, errors.New("short request")
		}
		host = net.IP(req[4:8]).String()
		off = 8
	case 3:
		if len(req) < 5 || len(req) < 5+int(req[4])+2 {
			return nil, errors.New("short request")
		}
		host = string(req[5 : 5+int(req[4])])
		off = 5 + int(req[4])
	case 4:
		if len(req) < 22 {
			return nil, errors.New("short request")
		}
		host = net.IP(req[4:20]).String()
		off = 20
	default:
		return nil, errors.New("bad atyp")
	}
	port := int(req[off])<<8 | int(req[off+1])
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		st.WriteChunked([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}, 100)
		return nil, err
	}
	st.WriteChunked([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 100)
	return conn, nil
}

// udpAssociate handles SOCKS5 UDP ASSOCIATE for DNS (port 53) only,
// mirroring the legacy balancer: Android sends app DNS as UDP into
// the TUN, tun2socks turns it into UDP ASSOCIATE, and without this
// handler every lookup died — Connected, but nothing loaded, even
// though TCP streams worked. Each query rides a smart stream as a
// TCP CONNECT to the resolver's :53 with length-prefixed DNS
// (DNS-over-TCP), exactly like the legacy path.
func udpAssociate(ctrl net.Conn, ep *Endpoint) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		ctrl.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udp.Close()
	la := udp.LocalAddr().(*net.UDPAddr)
	ctrl.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(la.Port >> 8), byte(la.Port)})
	ctrl.SetDeadline(time.Time{})
	go func() {
		io.Copy(io.Discard, ctrl)
		udp.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go handleUDPPacket(udp, clientAddr, pkt, ep)
	}
}

func handleUDPPacket(udp *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte, ep *Endpoint) {
	// SOCKS UDP header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA
	if len(pkt) < 4 || pkt[2] != 0 {
		return
	}
	// Reuse request parsing: synthesize VER CMD RSV + ATYP...
	req, err := parseSocksAddr(pkt[3:])
	if err != nil {
		return
	}
	headerLen := 3 + len(req)
	query := pkt[headerLen:]
	if len(query) < 12 {
		return
	}
	port := int(req[len(req)-2])<<8 | int(req[len(req)-1])
	if port != 53 {
		return // DNS only, same as legacy
	}
	if cached := dnsCacheGet(query); cached != nil {
		out := append(append([]byte(nil), pkt[:headerLen]...), cached...)
		udp.WriteToUDP(out, clientAddr)
		return
	}
	st, err := ep.OpenStream()
	if err != nil {
		return
	}
	defer st.Close()
	st.SetPriority(PriorityHigh) // DNS must not queue behind bulk
	connect := append([]byte{5, 1, 0}, req...)
	st.WriteChunked(connect, 100)
	// SOCKS reply first (may merge with the DNS response).
	buf := make([]byte, 4096)
	n, err := readStreamTimeout(st, buf, 15*time.Second)
	if err != nil || n < 2 {
		return
	}
	replyLen := socksReplyLen(buf[:n])
	if replyLen <= 0 || replyLen > n || buf[1] != 0 {
		return
	}
	rest := append([]byte(nil), buf[replyLen:n]...)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	st.Write(append(lb[:], query...))
	// Read length-prefixed DNS response, seeded with merged bytes.
	for len(rest) < 2 {
		m, err := readStreamTimeout(st, buf, 15*time.Second)
		if err != nil {
			return
		}
		rest = append(rest, buf[:m]...)
	}
	respLen := int(binary.BigEndian.Uint16(rest[:2]))
	for len(rest) < 2+respLen {
		m, err := readStreamTimeout(st, buf, 15*time.Second)
		if err != nil {
			return
		}
		rest = append(rest, buf[:m]...)
	}
	resp := rest[2 : 2+respLen]
	dnsCachePut(query, resp)
	out := append(append([]byte(nil), pkt[:headerLen]...), resp...)
	udp.WriteToUDP(out, clientAddr)
}

// parseSocksAddr returns ATYP+addr+port from the head of p.
func parseSocksAddr(p []byte) ([]byte, error) {
	if len(p) < 1 {
		return nil, errors.New("short socks addr")
	}
	var n int
	switch p[0] {
	case 1:
		n = 1 + 4 + 2
	case 3:
		if len(p) < 2 {
			return nil, errors.New("short socks addr")
		}
		n = 1 + 1 + int(p[1]) + 2
	case 4:
		n = 1 + 16 + 2
	default:
		return nil, fmt.Errorf("socks atyp %d", p[0])
	}
	if len(p) < n {
		return nil, errors.New("short socks addr")
	}
	return append([]byte(nil), p[:n]...), nil
}

func readStreamTimeout(st *Stream, buf []byte, timeout time.Duration) (int, error) {
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, err := st.Read(buf)
		ch <- res{n, err}
	}()
	select {
	case r := <-ch:
		return r.n, r.err
	case <-time.After(timeout):
		st.Close()
		return 0, errors.New("smarttransport: stream read timeout")
	}
}

// --- small DNS response cache (same policy as legacy: question-keyed,
// 60s TTL, transaction ID rewritten) ---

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
	dnsCache[key] = dnsCacheEntry{
		resp:    append([]byte(nil), resp...),
		expires: time.Now().Add(60 * time.Second),
	}
}
