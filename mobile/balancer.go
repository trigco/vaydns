package mobile

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Multi-session pool: several record-type x resolver combinations run as
// simultaneous tunnel sessions, each with its own local SOCKS endpoint on
// an ephemeral port. A small SOCKS5 balancer on the public socksAddr
// distributes connections round-robin across the live sessions, so
// selecting 2 records x 2 resolvers really uses all four at once instead
// of racing to a single winner.
//
// The balancer also answers UDP ASSOCIATE for DNS (port 53) by relaying
// the query over TCP through a tunnel session. The tunnel itself is
// TCP-only, so without this, device DNS (and therefore browsing in VPN
// mode) fails even though TCP apps work.

const maxSessions = 4

type sessionInfo struct {
	combo combo
	addr  string
	mtu   int // working MTU level for this pipe (512/1000/1232/1400)
}

type sessionPool struct {
	mu       sync.Mutex
	sessions map[combo]sessionInfo
	counter  atomic.Uint64
	onChange func([]sessionInfo)
}

func newSessionPool(onChange func([]sessionInfo)) *sessionPool {
	return &sessionPool{sessions: make(map[combo]sessionInfo), onChange: onChange}
}

func (p *sessionPool) add(c combo, addr string, mtu int) {
	p.mu.Lock()
	p.sessions[c] = sessionInfo{combo: c, addr: addr, mtu: mtu}
	list := p.listLocked()
	p.mu.Unlock()
	if p.onChange != nil {
		p.onChange(list)
	}
}

func (p *sessionPool) remove(c combo) {
	p.mu.Lock()
	if _, ok := p.sessions[c]; !ok {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, c)
	list := p.listLocked()
	p.mu.Unlock()
	if p.onChange != nil {
		p.onChange(list)
	}
}

func (p *sessionPool) listLocked() []sessionInfo {
	list := make([]sessionInfo, 0, len(p.sessions))
	for _, info := range p.sessions {
		list = append(list, info)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].combo.String() < list[j].combo.String() })
	return list
}

func (p *sessionPool) all() []sessionInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.listLocked()
}

func (p *sessionPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sessions)
}

// pick returns a live session SOCKS address, round-robin.
func (p *sessionPool) pick() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sessions) == 0 {
		return "", false
	}
	addrs := make([]string, 0, len(p.sessions))
	for _, info := range p.sessions {
		addrs = append(addrs, info.addr)
	}
	sort.Strings(addrs)
	n := p.counter.Add(1)
	return addrs[int(n)%len(addrs)], true
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

// sessionWorker keeps one combination connected, retrying with backoff
// until ctx is cancelled. It registers in the pool while its session is up.
// mtuLevels are tried in order in adaptive mode: some resolvers pass
// 1400-byte DNS responses, others only 1000 or 512.
var mtuLevels = []int{1400, 1232, 1000, 512}

func sessionWorker(ctx context.Context, cfg config, c combo, pool *sessionPool) {
	delay := time.Second
	level := 0
	levels := mtuLevels
	if cfg.mtu > 0 {
		levels = []int{cfg.mtu}
	}
	for ctx.Err() == nil {
		mtu := levels[level%len(levels)]
		port, err := freePort()
		if err != nil {
			if !sleepCtx(ctx, delay) {
				return
			}
			continue
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		connected, _ := attempt(ctx, cfg, c, addr, mtu, nil, false, func() {
			pool.add(c, addr, mtu)
		})
		pool.remove(c)
		if ctx.Err() != nil {
			return
		}
		if connected {
			delay = time.Second
		} else {
			// Adaptive MTU: this resolver may cap DNS response size;
			// step down and retry sooner.
			level++
			if delay < 15*time.Second {
				delay *= 2
			}
		}
		if !sleepCtx(ctx, delay) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// --- SOCKS5 balancer ---

type balancer struct {
	pool *sessionPool
	ln   net.Listener
}

func startBalancer(addr string, pool *sessionPool) (*balancer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	b := &balancer{pool: pool, ln: ln}
	go b.acceptLoop()
	return b, nil
}

func (b *balancer) close() { b.ln.Close() }

func (b *balancer) acceptLoop() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		go b.handle(conn)
	}
}

func readSocksTarget(r io.Reader) (string, int, []byte, error) {
	// Returns host, port, and the raw address bytes (ATYP+addr+port) so the
	// request can be forwarded verbatim to a session endpoint.
	var head [1]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", 0, nil, err
	}
	atyp := head[0]
	raw := []byte{atyp}
	var host string
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, nil, err
		}
		raw = append(raw, buf...)
		host = net.IP(buf).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", 0, nil, err
		}
		buf := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, nil, err
		}
		raw = append(raw, lb[0])
		raw = append(raw, buf...)
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, nil, err
		}
		raw = append(raw, buf...)
		host = net.IP(buf).String()
	default:
		return "", 0, nil, fmt.Errorf("unsupported ATYP %d", atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, nil, err
	}
	raw = append(raw, pb[:]...)
	return host, int(binary.BigEndian.Uint16(pb[:])), raw, nil
}

func socksReply(conn net.Conn, rep byte, addr net.Addr) {
	ip := net.IPv4(127, 0, 0, 1)
	port := 0
	if a, ok := addr.(*net.TCPAddr); ok {
		ip = a.IP.To4()
		port = a.Port
	}
	if a, ok := addr.(*net.UDPAddr); ok {
		ip = a.IP.To4()
		port = a.Port
	}
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	buf := []byte{0x05, rep, 0x00, 0x01}
	buf = append(buf, ip...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	buf = append(buf, pb[:]...)
	conn.Write(buf)
}

func (b *balancer) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	conn.Write([]byte{0x05, 0x00}) // no auth
	var req [3]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	host, port, raw, err := readSocksTarget(conn)
	if err != nil {
		return
	}
	switch cmd {
	case 0x01: // CONNECT
		upstream, err := b.dialViaSession(raw)
		if err != nil {
			socksReply(conn, 0x05, nil)
			return
		}
		defer upstream.Close()
		socksReply(conn, 0x00, upstream.LocalAddr())
		conn.SetDeadline(time.Time{})
		relay(conn, upstream)
	case 0x03: // UDP ASSOCIATE
		b.udpAssociate(conn)
	default:
		socksReply(conn, 0x07, nil)
	}
	_ = host
	_ = port
}

// dialViaSession opens a SOCKS CONNECT through a pooled session endpoint.
// raw is ATYP+addr+port as received from the client.
func (b *balancer) dialViaSession(raw []byte) (net.Conn, error) {
	var lastErr error
	for i := 0; i < 3; i++ {
		addr, ok := b.pool.pick()
		if !ok {
			return nil, errors.New("no live tunnel session")
		}
		conn, err := socksDial(addr, raw)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func socksDial(socksAddr string, rawTarget []byte) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socksAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks greeting failed")
	}
	req := []byte{0x05, 0x01, 0x00}
	req = append(req, rawTarget...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks connect failed")
	}
	if _, _, _, err := readSocksTarget(conn); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}

// udpAssociate relays DNS queries (dst port 53) over TCP through a tunnel
// session. Other UDP is dropped (the tunnel is TCP-only); browsers and
// apps fall back to TCP when UDP gets no answer.
func (b *balancer) udpAssociate(ctrl net.Conn) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		socksReply(ctrl, 0x01, nil)
		return
	}
	defer udp.Close()
	socksReply(ctrl, 0x00, udp.LocalAddr())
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
		go b.handleUDPPacket(udp, clientAddr, pkt)
	}
}

func (b *balancer) handleUDPPacket(udp *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	// SOCKS UDP header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA
	if len(pkt) < 4 || pkt[2] != 0 {
		return
	}
	r := strings.NewReader(string(pkt[3:]))
	host, port, _, err := readSocksTarget(r)
	if err != nil || port != 53 {
		return
	}
	headerLen := len(pkt) - r.Len()
	query := pkt[headerLen:]
	if len(query) < 12 {
		return
	}
	dst := host
	ip := net.ParseIP(dst)
	if ip == nil {
		dst = "8.8.8.8"
		ip = net.ParseIP(dst)
	}
	var raw []byte
	if ip4 := ip.To4(); ip4 != nil {
		raw = []byte{0x01}
		raw = append(raw, ip4...)
	} else {
		raw = []byte{0x04}
		raw = append(raw, ip.To16()...)
	}
	raw = append(raw, 0, 53)

	// DNS cache: webpage loads repeat the same lookups; answering from
	// cache avoids a full tunnel round trip per query. Key = question
	// section (name+type+class), TTL 60s, transaction ID rewritten.
	if cached := dnsCacheGet(query); cached != nil {
		out := append([]byte(nil), pkt[:headerLen]...)
		out = append(out, cached...)
		udp.WriteToUDP(out, clientAddr)
		return
	}
	upstream, err := b.dialViaSession(raw)
	if err != nil {
		return
	}
	defer upstream.Close()
	upstream.SetDeadline(time.Now().Add(10 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	if _, err := upstream.Write(append(lb[:], query...)); err != nil {
		return
	}
	if _, err := io.ReadFull(upstream, lb[:]); err != nil {
		return
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
	if _, err := io.ReadFull(upstream, resp); err != nil {
		return
	}
	dnsCachePut(query, resp)
	out := append([]byte(nil), pkt[:headerLen]...)
	out = append(out, resp...)
	udp.WriteToUDP(out, clientAddr)
}

// --- small DNS response cache ---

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
	// Question section starts at 12, ends after QTYPE+QCLASS.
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
	entry, ok := dnsCache[key]
	if !ok || time.Now().After(entry.expires) {
		return nil
	}
	resp := append([]byte(nil), entry.resp...)
	copy(resp[0:2], query[0:2]) // transaction ID
	return resp
}

func dnsCachePut(query, resp []byte) {
	key, ok := dnsQuestionKey(query)
	if !ok || len(resp) < 12 {
		return
	}
	dnsCacheMu.Lock()
	if len(dnsCache) > 2048 {
		dnsCache = make(map[string]dnsCacheEntry)
	}
	dnsCache[key] = dnsCacheEntry{resp: append([]byte(nil), resp...), expires: time.Now().Add(60 * time.Second)}
	dnsCacheMu.Unlock()
}
