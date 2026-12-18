package quictransport

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Real DNS wire layer.
// Upstream: base32(sessionID u32 | nonce 3B | fragment) in QNAME
// labels under the QUIC subdomain. Nonce makes every query unique
// (retransmits included) so resolvers cannot answer from cache.
// Downstream: TXT (raw strings) or NULL (raw binary) answer packing
// length-prefixed fragments up to the answer budget. The server
// cannot push: the client polls, every query (data, NACK or poll)
// returns the next downstream fragments, held briefly to fill.

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const (
	QTypeTXT  = 16
	QTypeNULL = 10
)

func RecordType(name string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "", "TXT":
		return QTypeTXT, nil
	case "NULL":
		return QTypeNULL, nil
	}
	return 0, fmt.Errorf("quic record %q unsupported (TXT/NULL)", name)
}

func encodeName(payload []byte, domain string) []byte {
	s := strings.ToLower(b32.EncodeToString(payload))
	var out []byte
	for len(s) > 0 {
		n := 63
		if len(s) < n {
			n = len(s)
		}
		out = append(out, byte(n))
		out = append(out, s[:n]...)
		s = s[n:]
	}
	for _, label := range strings.Split(domain, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func decodeName(msg []byte, off int) (labels []string, next int, err error) {
	for {
		if off >= len(msg) {
			return nil, 0, errors.New("name overflow")
		}
		n := int(msg[off])
		off++
		if n == 0 {
			return labels, off, nil
		}
		if n > 63 || off+n > len(msg) {
			return nil, 0, errors.New("bad label")
		}
		labels = append(labels, string(msg[off:off+n]))
		off += n
	}
}

// BuildQuery builds one DNS query carrying one fragment.
func BuildQuery(id uint16, sessionID uint32, frag []byte, domain string, qtype uint16) []byte {
	var nonce [3]byte
	rand.Read(nonce[:])
	payload := make([]byte, 0, 7+len(frag))
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], sessionID)
	payload = append(payload, sid[:]...)
	payload = append(payload, nonce[:]...)
	payload = append(payload, frag...)
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(msg[10:], 1)     // ARCOUNT (OPT)
	msg = append(msg, encodeName(payload, domain)...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:], qtype)
	binary.BigEndian.PutUint16(tail[2:], 1) // IN
	msg = append(msg, tail[:]...)
	// EDNS OPT: root name, type 41, UDP size 1400, TTL 0, RDLEN 0.
	msg = append(msg, 0, 0, 41, 0x05, 0x78, 0, 0, 0, 0, 0, 0)
	return msg
}

// ParseQuery extracts session + fragment from a query for domain.
func ParseQuery(msg []byte, domain string) (id uint16, sessionID uint32, frag []byte, qtype uint16, qname []byte, err error) {
	if len(msg) < 12 {
		return 0, 0, nil, 0, nil, errors.New("short query")
	}
	id = binary.BigEndian.Uint16(msg[0:])
	labels, next, err := decodeName(msg, 12)
	if err != nil {
		return
	}
	if next+4 > len(msg) {
		return 0, 0, nil, 0, nil, errors.New("short question")
	}
	qtype = binary.BigEndian.Uint16(msg[next:])
	qname = msg[12 : next+4]
	domLabels := strings.Split(domain, ".")
	if len(labels) <= len(domLabels) {
		return 0, 0, nil, 0, nil, errors.New("not quic domain")
	}
	for i, dl := range domLabels {
		if !strings.EqualFold(labels[len(labels)-len(domLabels)+i], dl) {
			return 0, 0, nil, 0, nil, errors.New("not quic domain")
		}
	}
	enc := strings.ToUpper(strings.Join(labels[:len(labels)-len(domLabels)], ""))
	raw, derr := b32.DecodeString(enc)
	if derr != nil || len(raw) < 7 {
		return 0, 0, nil, 0, nil, errors.New("bad payload")
	}
	sessionID = binary.BigEndian.Uint32(raw)
	frag = raw[7:]
	return
}

// BuildAnswer packs length-prefixed fragments into one TXT/NULL RR.
func BuildAnswer(id uint16, qname []byte, qtype uint16, frags [][]byte) []byte {
	var payload []byte
	for _, f := range frags {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(f)))
		payload = append(payload, l[:]...)
		payload = append(payload, f...)
	}
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x8400) // QR + AA
	binary.BigEndian.PutUint16(msg[4:], 1)
	binary.BigEndian.PutUint16(msg[6:], 1)
	msg = append(msg, qname...)
	msg = append(msg, 0xc0, 0x0c) // name pointer
	var rr [10]byte
	binary.BigEndian.PutUint16(rr[0:], qtype)
	binary.BigEndian.PutUint16(rr[2:], 1)
	// TTL 0: never cache tunnel answers.
	var rdata []byte
	if qtype == QTypeTXT {
		for len(payload) > 0 {
			n := 255
			if len(payload) < n {
				n = len(payload)
			}
			rdata = append(rdata, byte(n))
			rdata = append(rdata, payload[:n]...)
			payload = payload[n:]
		}
		if len(rdata) == 0 {
			rdata = []byte{0}
		}
	} else {
		rdata = payload
	}
	binary.BigEndian.PutUint16(rr[8:], uint16(len(rdata)))
	msg = append(msg, rr[:]...)
	return append(msg, rdata...)
}

// ParseAnswer extracts fragments from a TXT/NULL answer.
func ParseAnswer(msg []byte) ([][]byte, error) {
	if len(msg) < 12 {
		return nil, errors.New("short answer")
	}
	ancount := int(binary.BigEndian.Uint16(msg[6:]))
	_, next, err := decodeName(msg, 12)
	if err != nil {
		return nil, err
	}
	off := next + 4
	var out [][]byte
	for i := 0; i < ancount; i++ {
		// name (pointer or labels)
		if off < len(msg) && msg[off]&0xc0 == 0xc0 {
			off += 2
		} else {
			_, n, err := decodeName(msg, off)
			if err != nil {
				return out, err
			}
			off = n
		}
		if off+10 > len(msg) {
			return out, errors.New("short rr")
		}
		qtype := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return out, errors.New("short rdata")
		}
		rdata := msg[off : off+rdlen]
		off += rdlen
		var payload []byte
		if qtype == QTypeTXT {
			for len(rdata) > 0 {
				n := int(rdata[0])
				rdata = rdata[1:]
				if n > len(rdata) {
					break
				}
				payload = append(payload, rdata[:n]...)
				rdata = rdata[n:]
			}
		} else if qtype == QTypeNULL {
			payload = rdata
		} else {
			continue
		}
		for len(payload) >= 2 {
			n := int(binary.BigEndian.Uint16(payload))
			payload = payload[2:]
			if n > len(payload) {
				break
			}
			out = append(out, append([]byte(nil), payload[:n]...))
			payload = payload[n:]
		}
	}
	return out, nil
}

// --- Client ---

type ClientConfig struct {
	Domain    string
	Record    string // TXT or NULL
	Resolvers []string
	QPS       int // total across resolvers, default 1000
	Workers   int // default 128
	// QueryFunc overrides UDP resolver transport (tests / in-process).
	QueryFunc func(resolver string, query []byte) ([]byte, error)
}

type Client struct {
	PC        *PacketConn
	cfg       ClientConfig
	sessionID uint32
	qtype     uint16
	out       chan []byte
	closed    chan struct{}
	once      sync.Once
	sent      atomic.Int64
	recv      atomic.Int64
	errs      atomic.Int64
	polls     atomic.Int64
	payload   atomic.Int64 // downstream fragment bytes received
	lastData  atomic.Int64 // unixnano of last answer carrying fragments
	nextPoll  atomic.Int64 // unixnano poll gate
}

func NewClient(cfg ClientConfig) (*Client, error) {
	qt, err := RecordType(cfg.Record)
	if err != nil {
		return nil, err
	}
	if len(cfg.Resolvers) == 0 {
		return nil, errors.New("no resolvers")
	}
	if cfg.QPS <= 0 {
		cfg.QPS = 1000
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 128
	}
	var sid [4]byte
	rand.Read(sid[:])
	c := &Client{cfg: cfg, qtype: qt, sessionID: binary.BigEndian.Uint32(sid[:]),
		out: make(chan []byte, 8192), closed: make(chan struct{})}
	c.PC = NewPacketConn("client", "server", func(f []byte) error {
		select {
		case c.out <- f:
			return nil
		case <-c.closed:
			return errors.New("closed")
		default:
			return nil // drop; NACK/QUIC recovery covers it
		}
	}, UpstreamPayload)
	// Token pacer shared by all workers/resolvers.
	tokens := make(chan struct{}, cfg.QPS/10+1)
	go func() {
		t := time.NewTicker(10 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-c.closed:
				return
			case <-t.C:
				for i := 0; i < cfg.QPS/100+1; i++ {
					select {
					case tokens <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	for i := 0; i < cfg.Workers; i++ {
		go c.worker(i, tokens)
	}
	return c, nil
}

func (c *Client) worker(idx int, tokens chan struct{}) {
	resolver := c.cfg.Resolvers[idx%len(c.cfg.Resolvers)]
	var conn net.Conn
	if c.cfg.QueryFunc == nil {
		var err error
		conn, err = net.Dial("udp", resolver)
		if err != nil {
			return
		}
		defer conn.Close()
	}
	buf := make([]byte, 4096)
	var idc uint32
	for {
		var frag []byte
		select {
		case <-c.closed:
			return
		case frag = <-c.out:
		case <-time.After(25 * time.Millisecond):
			// Poll gate: v0.8.45 polled ~700 qps even idle
			// (128 workers x 25ms), burning the carrier query
			// budget data needs. Poll fast only while downstream
			// data is actually flowing; back off hard when idle.
			// Data fragments are never gated, and every data
			// query also carries downstream fragments back.
			if !c.tryPoll() {
				continue
			}
			frag = PollFragment()
			c.polls.Add(1)
		}
		select {
		case <-tokens:
		case <-c.closed:
			return
		}
		idc++
		q := BuildQuery(uint16(idc), c.sessionID, frag, c.cfg.Domain, c.qtype)
		c.sent.Add(1)
		var resp []byte
		if c.cfg.QueryFunc != nil {
			var err error
			resp, err = c.cfg.QueryFunc(resolver, q)
			if err != nil {
				c.errs.Add(1)
				continue
			}
		} else {
			if _, err := conn.Write(q); err != nil {
				c.errs.Add(1)
				continue
			}
			conn.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				c.errs.Add(1)
				continue
			}
			resp = buf[:n]
		}
		frags, err := ParseAnswer(resp)
		if err != nil {
			c.errs.Add(1)
			continue
		}
		c.recv.Add(1)
		if len(frags) > 0 {
			c.lastData.Store(time.Now().UnixNano())
			for _, f := range frags {
				c.payload.Add(int64(len(f)))
				c.PC.Deliver(f)
			}
		}
	}
}

func (c *Client) Close() {
	c.once.Do(func() { close(c.closed); c.PC.Close() })
}

func (c *Client) Stats() (sent, recv, errs int64) {
	return c.sent.Load(), c.recv.Load(), c.errs.Load()
}

// PayloadStats: downstream fragment bytes + poll share, for
// avgPayload telemetry (payload per response received).
func (c *Client) PayloadStats() (payloadBytes, polls int64) {
	return c.payload.Load(), c.polls.Load()
}

// tryPoll claims the next poll slot. Interval by downstream
// recency: flowing 2ms, recently active 15ms, idle 80ms
// (~12 qps idle instead of ~700).
func (c *Client) tryPoll() bool {
	now := time.Now()
	var interval time.Duration
	switch age := now.Sub(time.Unix(0, c.lastData.Load())); {
	case c.lastData.Load() == 0:
		interval = 15 * time.Millisecond // handshake phase
	case age < 1500*time.Millisecond:
		interval = 2 * time.Millisecond
	case age < 6*time.Second:
		interval = 15 * time.Millisecond
	default:
		interval = 80 * time.Millisecond
	}
	next := c.nextPoll.Load()
	if now.UnixNano() < next {
		return false
	}
	return c.nextPoll.CompareAndSwap(next, now.Add(interval).UnixNano())
}

// --- Server ---

type ServerConfig struct {
	Domain     string
	AnswerSize int                  // packed fragment budget, default 900
	HoldMs     int                  // hold-to-fill, default 40
	OnSession  func(pc *PacketConn) // called once per new session
}

type serverSession struct {
	pc    *PacketConn
	queue chan []byte
	last  atomic.Int64
}

type Server struct {
	cfg      ServerConfig
	mu       sync.Mutex
	sessions map[uint32]*serverSession
	closed   chan struct{}
	queries  atomic.Int64
	answers  atomic.Int64
	payload  atomic.Int64 // downstream fragment bytes packed
}

// Stats for journal telemetry (queries in, answers out, payload).
func (s *Server) Stats() (queries, answers, payload int64, sessions int) {
	s.mu.Lock()
	sessions = len(s.sessions)
	s.mu.Unlock()
	return s.queries.Load(), s.answers.Load(), s.payload.Load(), sessions
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.AnswerSize <= 0 {
		cfg.AnswerSize = 900
	}
	if cfg.HoldMs <= 0 {
		cfg.HoldMs = 40
	}
	return &Server{cfg: cfg, sessions: map[uint32]*serverSession{}, closed: make(chan struct{})}
}

func (s *Server) session(id uint32) *serverSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[id]; ok {
		return sess
	}
	// Prune stale sessions so reconnects don't leak PacketConns.
	now := time.Now().Unix()
	for id, sess := range s.sessions {
		if now-sess.last.Load() > 600 {
			sess.pc.Close()
			delete(s.sessions, id)
		}
	}
	sess := &serverSession{queue: make(chan []byte, 8192)}
	sess.pc = NewPacketConn("server", "client", func(f []byte) error {
		select {
		case sess.queue <- f:
		default:
		}
		return nil
	}, DownstreamPayload)
	sess.pc.Parity = 1 // downstream 2 data + 1 parity; polls carry it
	s.sessions[id] = sess
	if s.cfg.OnSession != nil {
		go s.cfg.OnSession(sess.pc)
	}
	return sess
}

// ServeUDP answers tunnel queries until conn closes.
func (s *Server) ServeUDP(conn *net.UDPConn) error {
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		msg := append([]byte(nil), buf[:n]...)
		go s.handle(conn, addr, msg)
	}
}

func (s *Server) handle(conn *net.UDPConn, addr *net.UDPAddr, msg []byte) {
	if ans := s.HandleBytes(msg); ans != nil {
		conn.WriteToUDP(ans, addr)
	}
}

// HandleBytes processes one tunnel query and returns the answer
// (nil for non-tunnel queries). ServeUDP wraps it; tests call it
// directly because sandbox UDP reply is blocked.
func (s *Server) HandleBytes(msg []byte) []byte {
	id, sid, frag, qtype, qname, err := ParseQuery(msg, s.cfg.Domain)
	if err != nil {
		return nil
	}
	s.queries.Add(1)
	sess := s.session(sid)
	sess.last.Store(time.Now().Unix())
	sess.pc.Deliver(frag)
	// Hold briefly to fill the answer; return early when full.
	var frags [][]byte
	size := 0
	deadline := time.Now().Add(time.Duration(s.cfg.HoldMs) * time.Millisecond)
	for {
		select {
		case f := <-sess.queue:
			frags = append(frags, f)
			size += len(f) + 2
			if size >= s.cfg.AnswerSize {
				goto send
			}
		case <-time.After(time.Until(deadline)):
			goto send
		}
	}
send:
	s.answers.Add(1)
	s.payload.Add(int64(size))
	return BuildAnswer(id, qname, qtype, frags)
}
