package smarttransport

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/net2share/vaydns/dns"
)

// DNS wire integration. Upstream: one sealed frame per query,
// base32(clientID || frame) in labels under the smart subdomain
// (e.g. st.nitrogen.bond), TXT question, EDNS 1400. Downstream:
// TXT answer carrying length-prefixed sealed frames (2-byte BE each),
// as many as fit ~1100B. Handshake hello travels as frame payload
// with clientID prefix and no session yet; server hello returns in
// the TXT answer.

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const MaxDownstreamPayload = 1000

func encodeQueryName(clientID, frame []byte, domain dns.Name) (dns.Name, error) {
	raw := append(append([]byte{}, clientID...), frame...)
	enc := strings.ToLower(b32.EncodeToString(raw))
	var labels [][]byte
	for len(enc) > 63 {
		labels = append(labels, []byte(enc[:63]))
		enc = enc[63:]
	}
	if len(enc) > 0 {
		labels = append(labels, []byte(enc))
	}
	labels = append(labels, domain...)
	return dns.NewName(labels)
}

func decodeQueryName(name, domain dns.Name) (clientID, frame []byte, err error) {
	trimmed, ok := name.TrimSuffix(domain)
	if !ok {
		return nil, nil, errors.New("smarttransport: name outside domain")
	}
	var enc []byte
	for _, l := range trimmed {
		enc = append(enc, l...)
	}
	raw, err := b32.DecodeString(strings.ToUpper(string(enc)))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) < ClientIDSize {
		return nil, nil, errors.New("smarttransport: short query payload")
	}
	return raw[:ClientIDSize], raw[ClientIDSize:], nil
}

func packFrames(frames [][]byte, budget int) []byte {
	var out []byte
	for _, f := range frames {
		if len(out)+2+len(f) > budget {
			break
		}
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(f)))
		out = append(out, hdr[:]...)
		out = append(out, f...)
	}
	return out
}

func unpackFrames(p []byte) [][]byte {
	var out [][]byte
	for len(p) >= 2 {
		n := int(binary.BigEndian.Uint16(p[:2]))
		p = p[2:]
		if n > len(p) {
			break
		}
		out = append(out, append([]byte{}, p[:n]...))
		p = p[n:]
	}
	return out
}

// DNSClient drives one session over UDP DNS to a resolver.
type DNSClient struct {
	ep        *Endpoint
	hello     *ClientHello
	domain    dns.Name
	resolver  string
	conn      *net.UDPConn
	roundTrip func(wire []byte) []byte // test/in-memory transport
	mu        sync.Mutex
}

// NewDNSClientWithRoundTrip is NewDNSClient over an in-memory DNS
// round-trip (tests, embedded dispatcher).
func NewDNSClientWithRoundTrip(domain string, serverPub []byte, qps float64, rt func(wire []byte) []byte) (*DNSClient, error) {
	dn, err := dns.ParseName(domain)
	if err != nil {
		return nil, err
	}
	hello, err := NewClientHello()
	if err != nil {
		return nil, err
	}
	key, err := hello.ClientSessionKey(serverPub)
	if err != nil {
		return nil, err
	}
	ep, err := NewEndpoint(key, false, qps)
	if err != nil {
		return nil, err
	}
	c := &DNSClient{ep: ep, hello: hello, domain: dn, roundTrip: rt}
	resp, err := c.query(hello.Marshal())
	if err != nil {
		return nil, err
	}
	frames := unpackFrames(resp)
	if len(frames) == 0 {
		return nil, errors.New("smarttransport handshake: empty response")
	}
	if err := VerifyServerHello(key, frames[0]); err != nil {
		return nil, err
	}
	return c, nil
}

func NewDNSClient(domain, resolver string, serverPub []byte, qps float64) (*DNSClient, error) {
	dn, err := dns.ParseName(domain)
	if err != nil {
		return nil, err
	}
	hello, err := NewClientHello()
	if err != nil {
		return nil, err
	}
	key, err := hello.ClientSessionKey(serverPub)
	if err != nil {
		return nil, err
	}
	ep, err := NewEndpoint(key, false, qps)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", resolver)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	c := &DNSClient{ep: ep, hello: hello, domain: dn, resolver: resolver, conn: conn}
	// Handshake: hello frame, verify sealed server hello.
	resp, err := c.query(hello.Marshal())
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("smarttransport handshake: %w", err)
	}
	frames := unpackFrames(resp)
	if len(frames) == 0 {
		conn.Close()
		return nil, errors.New("smarttransport handshake: empty response (server not reachable / subdomain not routed)")
	}
	if err := VerifyServerHello(key, frames[0]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("smarttransport handshake verify: %w", err)
	}
	return c, nil
}

func (c *DNSClient) Endpoint() *Endpoint { return c.ep }

// query sends one frame, returns downstream payload bytes.
func (c *DNSClient) query(frame []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	name, err := encodeQueryName(c.hello.ClientID[:], frame, c.domain)
	if err != nil {
		return nil, err
	}
	var idb [2]byte
	rand.Read(idb[:])
	msg := &dns.Message{
		ID:    binary.BigEndian.Uint16(idb[:]),
		Flags: 0x0100,
		Question: []dns.Question{
			{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN},
		},
	}
	wire, err := msg.WireFormat()
	if err != nil {
		return nil, err
	}
	var respWire []byte
	if c.roundTrip != nil {
		respWire = c.roundTrip(wire)
		if respWire == nil {
			return nil, errors.New("smarttransport: no response")
		}
	} else {
		c.conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := c.conn.Write(wire); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := c.conn.Read(buf)
		if err != nil {
			return nil, err
		}
		respWire = buf[:n]
	}
	resp, err := dns.MessageFromWireFormat(respWire)
	if err != nil {
		return nil, err
	}
	if len(resp.Answer) == 0 {
		return nil, nil
	}
	return dns.DecodeRDataTXT(resp.Answer[0].Data)
}

// Run is the query pump: send queued frames, poll when downstream is
// expected (unacked/queued/recent), feed responses to the endpoint.
func (c *DNSClient) Run(ctx context.Context) {
	lastActivity := time.Now()
	for {
		select {
		case <-ctx.Done():
			if c.conn != nil {
				c.conn.Close()
			}
			return
		default:
		}
		frame := c.ep.NextOutbound()
		if frame == nil {
			if c.ep.Unacked() == 0 && time.Since(lastActivity) > 3*time.Second {
				time.Sleep(150 * time.Millisecond)
				// keepalive poll at low rate
				if time.Since(lastActivity) < 5*time.Second {
					continue
				}
			}
			frame = c.ep.PollFrame()
		}
		resp, err := c.query(frame)
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		frames := unpackFrames(resp)
		if len(frames) > 0 {
			lastActivity = time.Now()
		}
		for _, f := range frames {
			c.ep.HandleWire(f)
		}
		if len(frames) == 0 && c.ep.Queued() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// DNSServer is the separate-subdomain endpoint. Sessions keyed by
// clientID; handshake creates session (seen-ephemeral replay cache).
type DNSServer struct {
	domain     dns.Name
	serverPriv []byte
	upstream   string // SOCKS5 exit, e.g. 127.0.0.1:1080; "" = direct dial
	mu         sync.Mutex
	sessions   map[string]*Endpoint
	seenEph    map[string]time.Time
}

func NewDNSServer(domain string, serverPriv []byte, upstream string) (*DNSServer, error) {
	dn, err := dns.ParseName(domain)
	if err != nil {
		return nil, err
	}
	return &DNSServer{
		domain: dn, serverPriv: serverPriv, upstream: upstream,
		sessions: map[string]*Endpoint{}, seenEph: map[string]time.Time{},
	}, nil
}

// HandleQuery takes a wire DNS query, returns wire response (or nil).
func (s *DNSServer) HandleQuery(wire []byte) []byte {
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil || len(msg.Question) == 0 {
		return nil
	}
	q := msg.Question[0]
	clientID, frame, err := decodeQueryName(q.Name, s.domain)
	if err != nil {
		return nil
	}
	var downstream [][]byte
	if cid, eph, herr := ParseClientHello(frame); herr == nil {
		downstream = s.handleHello(cid, eph)
	} else {
		s.mu.Lock()
		ep := s.sessions[string(clientID)]
		s.mu.Unlock()
		if ep == nil {
			return s.respond(&msg, q, nil)
		}
		ep.HandleWire(frame)
		// Drain downstream frames fitting the response budget.
		budget := MaxDownstreamPayload
		for budget > 64 {
			next := ep.NextOutbound()
			if next == nil {
				break
			}
			downstream = append(downstream, next)
			budget -= len(next) + 2
		}
	}
	return s.respond(&msg, q, packFrames(downstream, MaxDownstreamPayload))
}

func (s *DNSServer) handleHello(clientID [ClientIDSize]byte, eph [32]byte) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, seen := s.seenEph[string(eph[:])]; seen && time.Since(t) < 10*time.Minute {
		// replayed hello: still answer hello for existing session
	} else {
		s.seenEph[string(eph[:])] = time.Now()
		key, err := ServerSessionKey(s.serverPriv, clientID[:], eph[:])
		if err != nil {
			return nil
		}
		ep, err := NewEndpoint(key, true, 0)
		if err != nil {
			return nil
		}
		ep.OnNewStream = func(st *Stream) { s.serveStream(st) }
		s.sessions[string(clientID[:])] = ep
		hello, err := SealServerHello(key)
		if err != nil {
			return nil
		}
		return [][]byte{hello}
	}
	// Existing session: re-seal hello with its key is not stored;
	// return empty — client retries with fresh ephemeral on failure.
	return nil
}

func (s *DNSServer) respond(req *dns.Message, q dns.Question, payload []byte) []byte {
	resp := &dns.Message{
		ID: req.ID, Flags: 0x8180,
		Question: []dns.Question{q},
	}
	if payload != nil {
		resp.Answer = []dns.RR{{
			Name: q.Name, Type: dns.RRTypeTXT, Class: dns.ClassIN, TTL: 0,
			Data: dns.EncodeRDataTXT(payload),
		}}
	}
	wire, err := resp.WireFormat()
	if err != nil {
		return nil
	}
	return wire
}

// ServeUDP runs the DNS server socket (dispatcher forwards the smart
// subdomain's TXT queries here; existing routes untouched).
func (s *DNSServer) ServeUDP(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 4096)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if resp := s.HandleQuery(append([]byte{}, buf[:n]...)); resp != nil {
			pc.WriteTo(resp, peer)
		}
	}
}

// serveStream: first payload = SOCKS5 request; forward to upstream
// SOCKS exit (or direct), then raw copy both ways. Downstream chunk
// 900B fits one TXT response frame.
func (s *DNSServer) serveStream(st *Stream) {
	head := make([]byte, 512)
	n, err := st.Read(head)
	if err != nil {
		st.Close()
		return
	}
	var exit net.Conn
	if s.upstream != "" {
		exit, err = net.DialTimeout("tcp", s.upstream, 10*time.Second)
		if err == nil {
			// SOCKS5 greeting to upstream, then client's request.
			exit.Write([]byte{5, 1, 0})
			greet := make([]byte, 2)
			io.ReadFull(exit, greet)
			exit.Write(head[:n])
		}
	} else {
		exit, err = dialFromSocksRequest(head[:n], st)
	}
	if err != nil || exit == nil {
		st.Close()
		return
	}
	defer exit.Close()
	go func() {
		buf := make([]byte, 900)
		for {
			m, err := exit.Read(buf)
			if m > 0 {
				st.WriteChunked(buf[:m], 900)
			}
			if err != nil {
				st.Close()
				return
			}
		}
	}()
	io.Copy(exit, st.Conn())
}
