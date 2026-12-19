package smarttransport

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/dns"
)

// DNS wire integration. Upstream: one sealed frame per query,
// base32(clientID || frame) in labels under the smart subdomain
// (e.g. st.nitrogen.bond), TXT or CAA question, EDNS 1400.
// Downstream: answer of the same type carrying length-prefixed
// sealed frames (2-byte BE each). TXT carries them raw (~1000B);
// CAA carries them base64 in the value (~700B payload) because the
// CAA value is text and some resolvers mangle raw binary there.
// Handshake hello travels as frame payload with clientID prefix
// and no session yet; server hello returns in the answer.

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

const MaxDownstreamPayload = 1100 // legacy MTU 1400 answers pass Md carrier at 3Mbps; 950/opt1232 cap left bytes/query on table

// MaxDownstreamPayloadCAA is the pre-base64 payload budget for CAA
// answers (base64 inflates by 4/3, plus CAA tag overhead).
const MaxDownstreamPayloadCAA = 700

// SmartRecords lists every record type Smart can carry downstream:
// all 34 single-RR types from the legacy catalogue (A/AAAA are
// multi-RR and deferred). Owner request 2026-12-17: record choice
// lives on the main Records page, so Smart must accept whatever
// the user picks there.
var SmartRecords = []string{
	"TXT", "NULL", "CNAME", "MX", "NS", "SRV", "CAA", "PTR",
	"DNAME", "KX", "AFSDB", "RT", "NAPTR", "RP", "MINFO", "SOA",
	"NSEC", "RRSIG", "TLSA", "SMIMEA", "SSHFP", "CERT", "DS",
	"DNSKEY", "OPENPGPKEY", "DHCID", "IPSECKEY", "CSYNC", "ZONEMD",
	"SVCB", "HTTPS", "URI", "HINFO", "SPF",
}

// RecordType resolves a smart-transport record name (any of
// SmartRecords, case-insensitive; "" = TXT).
func RecordType(record string) (uint16, error) {
	name := strings.ToUpper(strings.TrimSpace(record))
	if name == "" {
		name = "TXT"
	}
	for _, r := range SmartRecords {
		if r == name {
			return dns.ParseRecordType(strings.ToLower(name))
		}
	}
	return 0, fmt.Errorf("smarttransport: unsupported record %q", record)
}

// carrier classes for downstream budgeting.
func isNameBased(qtype uint16) bool {
	_, _, ok := dns.NameBasedHeader(qtype)
	return ok
}

// isBase64Text: CAA/URI values are text; raw binary gets mangled by
// some resolvers, so payload travels base64 (4/3 inflation).
func isBase64Text(qtype uint16) bool {
	return qtype == dns.RRTypeCAA || qtype == dns.RRTypeURI
}

func downstreamBudget(qtype uint16) int {
	switch {
	case isNameBased(qtype):
		// Payload is base32 in an RDATA name capped at 255 wire
		// bytes incl. the smart-domain suffix: ~145B packed.
		// Stealth/slow carrier (~7% of TXT per query).
		return 140 // packed cap: base32 name + suffix stays <255 wire
	case isBase64Text(qtype):
		return MaxDownstreamPayloadCAA
	case qtype == dns.RRTypeHINFO:
		return 510 // two character-strings, hard cap
	case qtype == dns.RRTypeSVCB || qtype == dns.RRTypeHTTPS:
		return MaxDownstreamPayload - 24 // SvcParam overhead
	default: // TXT/SPF + header+raw binary types
		return MaxDownstreamPayload
	}
}

// downstreamChunk is the largest stream payload whose sealed frame
// (and its FEC parity frame, which adds 6+3*groupSize bytes) still
// fits one answer of this record type. The old fixed 900B chunk made
// every CAA downstream frame 924B against a 700B budget: packFrames
// dropped it, retransmits dropped it again, and CAA sessions showed
// Connected with zero traffic. TXT keeps 900B; CAA gets ~636B.
func downstreamChunk(qtype uint16) int {
	return downstreamChunkFor(downstreamBudget(qtype))
}

func downstreamChunkFor(budget int) int {
	chunk := budget - Overhead - 2 - (6 + 3*DefaultGroupSize) - 8
	if chunk > 1024 {
		chunk = 1024
	}
	if chunk < 24 {
		// Name-based carriers budget ~110-128B: chunk ~34-52B.
		// A higher floor seals parity frames that never fit.
		chunk = 24
	}
	return chunk
}

// effectiveBudget caps the answer payload so the whole wire
// response fits the requester's EDNS UDP size. Some resolvers
// (e.g. Quad9) advertise only 512 despite the client asking 1400;
// a larger answer is truncated away and the session shows
// Connected with zero traffic. The resolver's own OPT size in the
// query it forwards to us is the authoritative cap.
// effectiveBudget is the pack budget for THIS query's answer.
// Poll names are ~110 chars shorter than data names, and most
// downstream answers ride poll queries: forcing the long-name
// assumption here (the old code) threw away ~110B of every poll
// answer. Chunk sizing still assumes the long name via
// chunkBudget, so frames sealed for data-query answers also fit
// poll answers; packing just fits more of them per answer.
func effectiveBudget(msg *dns.Message, q dns.Question) int {
	return budgetFor(msg, q, false)
}

func chunkBudget(msg *dns.Message, q dns.Question) int {
	return budgetFor(msg, q, true)
}

func budgetFor(msg *dns.Message, q dns.Question, longName bool) int {
	budget := downstreamBudget(q.Type)
	optSize := 512
	for _, rr := range msg.Additional {
		if rr.Type == dns.RRTypeOPT && int(rr.Class) > optSize {
			optSize = int(rr.Class)
		}
	}
	if optSize > 1400 {
		optSize = 1400 // client asks 1400; legacy 1400-MTU answers proven on carrier
	}
	// Wire overhead: DNS header, question (name+type+class), answer
	// RR header + record header, OPT echo, safety margin.
	overhead := 12 + 4 + 12 + 11 + 16
	nameLen := 0
	for _, label := range q.Name {
		nameLen += len(label) + 1
	}
	if longName && nameLen < 240 {
		nameLen = 240 // chunk must fit data-query answers too
	}
	overhead += nameLen
	avail := optSize - overhead
	if isBase64Text(q.Type) {
		avail = avail * 3 / 4 // base64 inflation in the text value
	}
	if isNameBased(q.Type) {
		// Wire answer is bigger than packed payload (base32 name
		// + suffix); EDNS cap must cover the encoded form.
		if enc := avail * 5 / 8; enc < budget {
			budget = enc
		}
	}
	if avail < budget {
		budget = avail
	}
	if budget < 160 && !isNameBased(q.Type) {
		budget = 160
	}
	if budget < 96 && !isNameBased(q.Type) {
		budget = 96 // one small frame + poll must always fit
	}
	return budget
}

func encodeAnswerData(qtype uint16, payload []byte, domain dns.Name) []byte {
	if isBase64Text(qtype) {
		payload = []byte(base64.StdEncoding.EncodeToString(payload))
	}
	data, err := dns.EncodeRDataForType(qtype, payload, domain)
	if err != nil {
		return dns.EncodeRDataTXT(payload)
	}
	return data
}

func decodeAnswerData(qtype uint16, data []byte, domain dns.Name) ([]byte, error) {
	v, err := dns.DecodeRDataForType(qtype, data, domain)
	if err != nil {
		return nil, err
	}
	if isBase64Text(qtype) {
		return base64.StdEncoding.DecodeString(strings.TrimSpace(string(v)))
	}
	return v, nil
}

// nonceLabelLen: per-query random label so every QNAME is unique.
// Retransmits resend identical frame bytes; without this the name
// repeats and a resolver with a minimum-TTL cache can answer from
// cache instead of forwarding to the server. A 6-char first label
// never occurs naturally (smallest frame name is ~52 chars), so
// the server can strip it unambiguously; old clients without it
// still decode.
const nonceLabelLen = 6

func encodeQueryName(clientID, frame []byte, domain dns.Name) (dns.Name, error) {
	raw := append(append([]byte{}, clientID...), frame...)
	enc := strings.ToLower(b32.EncodeToString(raw))
	var nonce [4]byte
	rand.Read(nonce[:])
	labels := [][]byte{[]byte(strings.ToLower(b32.EncodeToString(nonce[:]))[:nonceLabelLen])}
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
	if len(trimmed) > 1 && len(trimmed[0]) == nonceLabelLen {
		trimmed = trimmed[1:] // anti-cache nonce label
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

// upstreamChunk is the largest stream payload that fits one query
// name for this domain: QNAME text budget 253, minus domain and label
// dots, base32 5/8 density, minus clientID and frame overhead.
// st.nitrogen.bond -> ~109B after the anti-cache nonce label.
func upstreamChunk(domain string) int {
	enc := 253 - len(domain) - 1 - (nonceLabelLen + 1) // nonce label
	enc -= enc / 63                                    // label dots
	raw := enc * 5 / 8
	payload := raw - ClientIDSize - Overhead
	if payload > 160 {
		payload = 160
	}
	if payload < 64 {
		payload = 64
	}
	return payload
}

// DNSClient drives one session over UDP DNS to a resolver.
type DNSClient struct {
	// Workers overrides the in-flight query worker count
	// (0 = proven default 256). Pacing still caps total qps.
	Workers      int
	ep           *Endpoint
	hello        *ClientHello
	domain       dns.Name
	qtype        uint16
	resolver     string   // first reachable resolver (handshake conn)
	resolvers    []string // all reachable; workers stripe across them
	conn         *net.UDPConn
	roundTrip    func(wire []byte) []byte // test/in-memory transport
	rtConcurrent bool                     // roundTrip safe for concurrent workers (harness)
	mu           sync.Mutex
	tele         teleCounters
}

// resolverPacer is one resolver's AIMD query budget. A fixed
// 1000 qps split blindly across 2 Google resolvers hit their
// per-IP rate limit (device telemetry: errors 56 -> 6456 in 28s,
// recvQps 1000 -> ~730). Each resolver now finds its own safe
// rate: additive increase while clean, multiplicative decrease
// when timeouts spike. The shared sender pacer still caps TOTAL
// qps at the carrier budget, so a healthy resolver can take share
// from a throttled one but the session never floods the carrier.
type resolverPacer struct {
	pacer *Pacer
	share float64 // fair share = total/N; gate only below this
	ok    atomic.Int64
	err   atomic.Int64
}

// aimdStep adjusts qps from one window of outcomes. Pure for tests.
// Lossy carrier paths run ~10% query timeouts normally, so only
// spike-level loss (>20%) cuts hard; ordinary loss still grows.
func aimdStep(qps float64, ok, err int64, maxQPS float64) float64 {
	total := ok + err
	if total < 20 {
		return qps
	}
	rate := float64(err) / float64(total)
	switch {
	case rate > 0.20:
		qps *= 0.75
	case rate > 0.12:
		qps *= 0.9
	default:
		qps += 20 // additive increase per 500ms window
	}
	if qps < 100 {
		qps = 100
	}
	if qps > maxQPS {
		qps = maxQPS
	}
	return qps
}

// NewDNSClientWithRoundTrip is NewDNSClient over an in-memory DNS
// round-trip (tests, embedded dispatcher).
func NewDNSClientWithRoundTrip(domain string, serverPub []byte, qps float64, rt func(wire []byte) []byte) (*DNSClient, error) {
	return NewDNSClientWithRoundTripRecord(domain, serverPub, qps, "txt", rt)
}

// NewDNSClientWithRoundTripRecord is NewDNSClientWithRoundTrip with
// an explicit record type ("txt" or "caa").
func NewDNSClientWithRoundTripRecord(domain string, serverPub []byte, qps float64, record string, rt func(wire []byte) []byte) (*DNSClient, error) {
	qtype, err := RecordType(record)
	if err != nil {
		return nil, err
	}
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
	ep.SetChunk(upstreamChunk(domain))
	c := &DNSClient{ep: ep, hello: hello, domain: dn, qtype: qtype, roundTrip: rt}
	resp, err := c.query(hello.Marshal())
	if err != nil {
		return nil, err
	}
	frames := unpackFrames(resp)
	if len(frames) == 0 {
		return nil, errors.New("smarttransport handshake: empty response")
	}
	ver, err := VerifyServerHello(key, frames[0])
	if err != nil {
		return nil, err
	}
	if ver >= 2 {
		ep.SetV2()
	}
	return c, nil
}

func NewDNSClient(domain, resolver string, serverPub []byte, qps float64) (*DNSClient, error) {
	return NewDNSClientRecord(domain, resolver, serverPub, qps, "txt")
}

// NewDNSClientRecord is NewDNSClient with an explicit record type
// ("txt" or "caa"); handshake runs before returning.
func NewDNSClientRecord(domain, resolver string, serverPub []byte, qps float64, record string) (*DNSClient, error) {
	return NewDNSClientResolvers(domain, []string{resolver}, serverPub, qps, record)
}

// NewDNSClientResolvers handshakes against every resolver in
// parallel and stripes the session's query workers round-robin
// across the reachable ones. Per-resolver query rate drops to
// total/N, so a single resolver's rate limit stops being the
// ceiling; the shared pacer still caps total qps at the carrier
// budget. Same clientID/session on every resolver — the server
// endpoint is shared, downstream drains to whichever query asks.
func NewDNSClientResolvers(domain string, resolvers []string, serverPub []byte, qps float64, record string) (*DNSClient, error) {
	qtype, err := RecordType(record)
	if err != nil {
		return nil, err
	}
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
	ep.SetChunk(upstreamChunk(domain))
	if len(resolvers) == 0 {
		return nil, errors.New("smarttransport: no resolvers")
	}
	if len(resolvers) > 8 {
		resolvers = resolvers[:8] // owner plan: 5-10; cap worker spread
	}
	c := &DNSClient{ep: ep, hello: hello, domain: dn, qtype: qtype}
	// Parallel handshake probe: a dead resolver must not serialise
	// 2s timeouts ahead of a live one. Collect reachable resolvers;
	// first success starts a short grace window for the rest.
	type hsResult struct {
		resolver string
		conn     *net.UDPConn
		err      error
	}
	results := make(chan hsResult, len(resolvers))
	for _, resolver := range resolvers {
		go func(resolver string) {
			raddr, err := net.ResolveUDPAddr("udp", resolver)
			if err != nil {
				results <- hsResult{resolver, nil, err}
				return
			}
			conn, err := net.DialUDP("udp", nil, raddr)
			if err != nil {
				results <- hsResult{resolver, nil, err}
				return
			}
			var lastErr error
			for attempt := 0; attempt < 3; attempt++ {
				resp, err := c.queryOn(conn, hello.Marshal(), 2*time.Second)
				if err != nil {
					lastErr = err
					continue
				}
				frames := unpackFrames(resp)
				if len(frames) == 0 {
					lastErr = errors.New("empty response (server not reachable / subdomain not routed)")
					continue
				}
				ver, err := VerifyServerHello(key, frames[0])
				if err != nil {
					lastErr = err
					continue
				}
				if ver >= 2 {
					ep.SetV2()
				}
				results <- hsResult{resolver, conn, nil}
				return
			}
			conn.Close()
			results <- hsResult{resolver, nil, lastErr}
		}(resolver)
	}
	var lastErr error
	grace := time.NewTimer(10 * time.Second)
	grace.Stop()
	for received := 0; received < len(resolvers); received++ {
		select {
		case r := <-results:
			if r.err != nil {
				lastErr = r.err
				continue
			}
			if c.conn == nil {
				c.conn, c.resolver = r.conn, r.resolver
				grace.Reset(300 * time.Millisecond)
			} else {
				r.conn.Close() // workers dial their own conns
			}
			c.resolvers = append(c.resolvers, r.resolver)
		case <-grace.C:
			received = len(resolvers) // stop waiting for stragglers
		}
	}
	if c.conn == nil {
		return nil, fmt.Errorf("smarttransport handshake: %w", lastErr)
	}
	return c, nil
}

func (c *DNSClient) Endpoint() *Endpoint { return c.ep }

// query sends one frame on the handshake conn, returns downstream.
func (c *DNSClient) query(frame []byte) ([]byte, error) {
	return c.queryTimeout(frame, 4*time.Second)
}

func (c *DNSClient) queryTimeout(frame []byte, timeout time.Duration) ([]byte, error) {
	return c.queryOn(c.conn, frame, timeout)
}

// queryOn sends one frame on conn (each pipeline worker has its own
// UDP conn, so responses never cross) and returns downstream bytes.
func (c *DNSClient) queryOn(conn *net.UDPConn, frame []byte, timeout time.Duration) ([]byte, error) {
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
			{Name: name, Type: c.qtype, Class: dns.ClassIN},
		},
		// EDNS(0) 1400: without it resolvers cap/truncate answers
		// at 512B and downstream frames never arrive.
		Additional: []dns.RR{
			{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1400, TTL: 0, Data: []byte{}},
		},
	}
	wire, err := msg.WireFormat()
	if err != nil {
		return nil, err
	}
	c.tele.sent.Add(1)
	var respWire []byte
	if c.roundTrip != nil {
		if c.rtConcurrent {
			respWire = c.roundTrip(wire)
		} else {
			c.mu.Lock()
			respWire = c.roundTrip(wire)
			c.mu.Unlock()
		}
		if respWire == nil {
			c.tele.errs.Add(1)
			return nil, errors.New("smarttransport: no response")
		}
	} else {
		conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(wire); err != nil {
			c.tele.errs.Add(1)
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			c.tele.errs.Add(1)
			return nil, err
		}
		respWire = buf[:n]
	}
	resp, err := dns.MessageFromWireFormat(respWire)
	if err != nil {
		c.tele.errs.Add(1)
		return nil, err
	}
	c.tele.recv.Add(1)
	for _, ans := range resp.Answer {
		if ans.Type == c.qtype {
			data, derr := decodeAnswerData(c.qtype, ans.Data, c.domain)
			if derr == nil {
				c.tele.respBytes.Add(int64(len(data)))
			}
			return data, derr
		}
	}
	return nil, nil
}

// Run is the query pump. Queries are pipelined: many workers keep
// queries in flight concurrently (the pacer still caps total qps),
// because one synchronous query per resolver RTT (~300ms) would cap
// throughput at a few queries/sec regardless of the pacing budget.
// Each response carries downstream frames, so poll queries are the
// downstream clock; idle sessions drop to a single keepalive poll.
func (c *DNSClient) Run(ctx context.Context) {
	// In-flight queries = workers; throughput ceiling is
	// workers/RTT. Legacy uses 100 UDP workers; 32 at 300ms RTT
	// capped Smart at ~100 qps (~35-70KB/s observed) regardless
	// of the 1000 qps pacer. 192 workers (128 at 288ms device RTT
	// still capped at ~444 qps), pacer still caps total qps.
	workers := 256
	if c.Workers > 0 {
		workers = c.Workers
	}
	if c.roundTrip != nil && !c.rtConcurrent {
		workers = 1 // in-memory test transport is not concurrent
	}
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	// Per-resolver AIMD pacers (see resolverPacer). Workers pin to
	// one resolver and draw from its budget before querying.
	resolvers := c.resolvers
	if len(resolvers) == 0 {
		resolvers = []string{c.resolver}
	}
	var rpacs []*resolverPacer
	if c.ep.sender.pacer != nil {
		maxQPS := c.ep.sender.pacer.QPS()
		share := maxQPS / float64(len(resolvers))
		for range resolvers {
			rpacs = append(rpacs, &resolverPacer{pacer: NewPacer(share), share: share})
		}
		go func() {
			t := time.NewTicker(500 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				for _, rp := range rpacs {
					ok, err := rp.ok.Swap(0), rp.err.Swap(0)
					rp.pacer.SetQPS(aimdStep(rp.pacer.QPS(), ok, err, maxQPS))
				}
			}
		}()
	}
	var lastPoll atomic.Int64
	var lastSackPoll atomic.Int64   // last forced ext-SACK poll (gap)
	var emptyStreak atomic.Int64    // consecutive empty/ACK-only answers
	var lastDownstream atomic.Int64 // last response carrying data frames
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn := c.conn
			ridx := 0
			for i, r := range resolvers {
				if r == c.resolver {
					ridx = i
				}
			}
			if c.roundTrip == nil && id > 0 {
				// Round-robin across reachable resolvers: each
				// worker pins to one resolver, spreading the
				// shared qps budget so no single resolver's
				// rate limit caps the session.
				ridx = id % len(resolvers)
				resolver := resolvers[ridx]
				raddr, err := net.ResolveUDPAddr("udp", resolver)
				if err != nil {
					return
				}
				conn, err = net.DialUDP("udp", nil, raddr)
				if err != nil {
					return
				}
				defer conn.Close()
			}
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				// Gap-forced ext-SACK poll: during download the
				// client always has upstream ACK data queued, so
				// idle polls never fire and the server's unacked
				// window fills with frames we already buffer —
				// downstream then starves to ACK-only until a
				// poll slips through (500B/95B cycle on device).
				// 15ms cadence costs ~3% of the qps budget.
				var frame []byte
				if c.ep.NeedsSackPoll() {
					now := time.Now().UnixNano()
					last := lastSackPoll.Load()
					if now-last > int64(15*time.Millisecond) && lastSackPoll.CompareAndSwap(last, now) {
						frame = c.ep.TryPollFrame()
					}
				}
				if frame == nil {
					frame = c.ep.NextOutbound()
				}
				if frame == nil {
					idle := time.Since(time.Unix(0, lastActivity.Load()))
					if c.ep.Unacked() == 0 && idle > 3*time.Second {
						// Idle: only worker 0 keepalives (battery),
						// the rest sleep until activity resumes.
						if id > 0 || idle < 5*time.Second {
							time.Sleep(200 * time.Millisecond)
							continue
						}
					}
					// Poll gate + shared pacing budget: polls used
					// to bypass the pacer (200/s on top of data),
					// pushing total qps past the carrier cap and
					// getting the session throttled. Polls now draw
					// from the same budget as data.
					// Download case: no upstream data queued, so
					// Unacked/Queued are 0 and the old 50ms gate
					// capped polls at 20/s = ~14-17KB/s downstream
					// (device: 35KB/s CAA, speedtest 86-140Kbps).
					// Poll fast while downstream data is flowing;
					// the pacer remains the total-qps cap.
					// Tiered poll rate: full speed only while data
					// is actually flowing. Empty/ACK-only answers
					// (server long-poll already waited) mean the
					// exit has nothing or a lost frame is being
					// retransmitted — polling at 1000qps then just
					// burns carrier budget (harness: 292 of 770
					// queries empty, 340B/query).
					interval := int64(50 * time.Millisecond)
					sinceData := time.Since(time.Unix(0, lastDownstream.Load()))
					switch {
					case c.ep.MoreData():
						interval = 0 // server signalled queued data: poll now
					case c.ep.Unacked() > 0 || c.ep.Queued() > 0 || sinceData < 300*time.Millisecond:
						interval = int64(1 * time.Millisecond)
					case sinceData < 2*time.Second:
						interval = int64(10 * time.Millisecond)
					default:
						// Zero-waste polling: no MoreData, nothing
						// unacked/queued, downstream quiet — empty
						// polls only burn resolver quota (device:
						// sentQps=1000 at avgPayload=30B). Back off
						// exponentially 50ms -> 500ms on empty
						// answers; MoreData/data resets instantly.
						shift := emptyStreak.Load()
						if shift > 4 {
							shift = 4
						}
						interval = int64(50*time.Millisecond) << uint(shift)
						if interval > int64(500*time.Millisecond) {
							interval = int64(500 * time.Millisecond)
						}
					}
					now := time.Now().UnixNano()
					last := lastPoll.Load()
					if now-last < interval || !lastPoll.CompareAndSwap(last, now) {
						time.Sleep(2 * time.Millisecond)
						continue
					}
					frame = c.ep.TryPollFrame()
					if frame == nil {
						time.Sleep(2 * time.Millisecond)
						continue
					}
				}
				// Timeout caps worker parking on lost queries:
				// 3*SRTT up to 2.5s (v0.8.36) parked workers so
				// long that effective qps collapsed (device
				// 2Mbps -> 440Kbps). Legacy uses fixed 500ms.
				// A timed-out query is not fatal: retransmit/FEC
				// recovers the frame; freeing the worker is what
				// keeps the query clock full.
				qTimeout := 2 * c.ep.SRTT()
				if qTimeout < 400*time.Millisecond {
					qTimeout = 400 * time.Millisecond
				}
				if qTimeout > 800*time.Millisecond {
					qTimeout = 800 * time.Millisecond
				}
				// Gate only when AIMD cut this resolver below its
				// fair share: at/above share, equal worker pinning
				// + the global pacer already bound its rate, and
				// token-waiting 256 workers just adds sleep
				// granularity loss (harness 473 -> 427 KB/s).
				if rpacs != nil && rpacs[ridx].pacer.QPS() < rpacs[ridx].share {
					rp := rpacs[ridx]
					for !rp.pacer.Allow() {
						select {
						case <-ctx.Done():
							return
						default:
						}
						time.Sleep(time.Millisecond)
					}
				}
				resp, err := c.queryOn(conn, frame, qTimeout)
				if err != nil {
					if rpacs != nil {
						rpacs[ridx].err.Add(1)
					}
					// errors = query timeout (response lost or
					// >400-800ms); frame recovery is FEC/
					// retransmit's job. Short pause only: 50ms
					// parked workers and cut in-flight queries.
					time.Sleep(10 * time.Millisecond)
					continue
				}
				if rpacs != nil {
					rpacs[ridx].ok.Add(1)
				}
				frames := unpackFrames(resp)
				if len(frames) > 0 {
					lastActivity.Store(time.Now().UnixNano())
				}
				if len(resp) > 64 { // data frames, not ACK-only
					lastDownstream.Store(time.Now().UnixNano())
					emptyStreak.Store(0)
				} else {
					emptyStreak.Add(1)
				}
				for _, f := range frames {
					c.ep.HandleWire(f)
				}
				if len(resp) <= 64 && c.ep.Queued() == 0 && !c.ep.MoreData() {
					// Empty/ACK-only downstream (len(frames)==1
					// for the ACK frame, so the old frames==0
					// check never fired): pause this worker so
					// polls do not burn the whole qps budget
					// while the server has nothing to send.
					time.Sleep(20 * time.Millisecond)
				}
			}
		}(w)
	}
	<-ctx.Done()
	if c.conn != nil {
		c.conn.Close()
	}
	wg.Wait()
}

// DNSServer is the separate-subdomain endpoint. Sessions keyed by
// clientID; handshake creates session (seen-ephemeral replay cache).
type DNSServer struct {
	domain        dns.Name
	serverPriv    []byte
	upstream      string // SOCKS5 exit, e.g. 127.0.0.1:1080; "" = direct dial
	mu            sync.Mutex
	sessions      map[string]*serverSession
	seenEph       map[string]time.Time
	lastPrune     time.Time
	activeStreams int64
	tele          teleCounters
	lastBudget    atomic.Int64 // last effective pack budget (telemetry)
}

type serverSession struct {
	ep           *Endpoint
	key          []byte
	version      int
	lastSeen     time.Time
	lastSackPoll atomic.Int64 // last gap-forced ext-SACK answer
}

func NewDNSServer(domain string, serverPriv []byte, upstream string) (*DNSServer, error) {
	dn, err := dns.ParseName(domain)
	if err != nil {
		return nil, err
	}
	return &DNSServer{
		domain: dn, serverPriv: serverPriv, upstream: upstream,
		sessions: map[string]*serverSession{}, seenEph: map[string]time.Time{},
	}, nil
}

// HandleQuery takes a wire DNS query, returns wire response (or nil).
func (s *DNSServer) HandleQuery(wire []byte) []byte {
	s.tele.sent.Add(1)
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
	if cid, eph, ver, herr := ParseClientHello(frame); herr == nil {
		downstream = s.handleHello(cid, eph, ver, q.Type, chunkBudget(&msg, q))
	} else {
		s.mu.Lock()
		sess := s.sessions[string(clientID)]
		if sess != nil {
			sess.lastSeen = time.Now()
		}
		s.mu.Unlock()
		if sess == nil {
			return s.respond(&msg, q, nil)
		}
		ep := sess.ep
		ep.HandleWire(frame)
		// Hold-to-fill long-poll: 1000 queries/s race ahead of the
		// exit, so most answers carried one small frame or ACK-only
		// (device telemetry: ~310B packed/response at 1000 resp/s
		// despite a ~900B budget). Wait briefly for the queue to
		// fill the answer budget before draining; return at once
		// when full. Cap 60ms active / 30ms idle — well inside
		// resolver timeouts, negligible vs 3s loaded latency, and
		// bytes/query is the speed multiplier under the qps cap.
		{
			hold := 30 * time.Millisecond
			if _, _, active := ep.Stats(); active > 0 {
				hold = 60 * time.Millisecond
			}
			target := effectiveBudget(&msg, q) - 64
			if ep.chunk > 0 && ep.chunk < target {
				target = ep.chunk // one full frame fills the answer; waiting for two just adds latency
			}
			deadline := time.Now().Add(hold)
			var firstData time.Time
			for time.Now().Before(deadline) {
				qb := ep.QueuedBytes()
				if qb >= target {
					break
				}
				if qb > 0 {
					if firstData.IsZero() {
						firstData = time.Now()
					} else if time.Since(firstData) > 25*time.Millisecond {
						break // burst done arriving; don't add latency
					}
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
		// Drain downstream frames fitting the EFFECTIVE response
		// budget (resolver EDNS cap + question length). Draining
		// against the larger record budget and then packFrames-ing
		// into the effective one silently dropped the tail frames
		// of every response; with global in-order delivery that
		// stalled every stream until RTO retransmit.
		budget := effectiveBudget(&msg, q)
		// Keep future downstream chunks inside what this resolver
		// actually passes (hello names are shorter than data names,
		// so handshake-time sizing can overshoot).
		// Chunk follows the resolver budget BOTH ways: shrink-only
		// meant one small-OPT query permanently shrank frames for
		// the session. Sender splits/merges queued payloads to the
		// current size at seal time, so resizing is safe.
		ep.SetChunk(downstreamChunkFor(chunkBudget(&msg, q)))
		s.lastBudget.Store(int64(budget))
		for budget > 32 {
			next := ep.NextOutbound()
			if next == nil {
				break
			}
			if len(next)+2 > budget {
				ep.RequeueFront(next)
				break
			}
			downstream = append(downstream, next)
			budget -= len(next) + 2
		}
		// Gap-forced ext-SACK: if our receiver holds buffered
		// upstream frames behind a gap, the client's unacked
		// window is filling with duplicates-to-be; its TCP ACKs
		// then stop, exit window closes, downstream starves.
		// Data answers carry only header SACK (8 seqs), so force
		// a poll frame into an answer every 15ms while the gap
		// lasts — appended if it fits, else it replaces this
		// answer's tail (frames requeue in order).
		if ep.NeedsSackPoll() {
			now := time.Now().UnixNano()
			last := sess.lastSackPoll.Load()
			if now-last > int64(15*time.Millisecond) && sess.lastSackPoll.CompareAndSwap(last, now) {
				poll := ep.PollFrame()
				for len(downstream) > 0 && budget < len(poll)+2 {
					ep.RequeueFront(downstream[len(downstream)-1])
					budget += len(downstream[len(downstream)-1]) + 2
					downstream = downstream[:len(downstream)-1]
				}
				if budget >= len(poll)+2 {
					downstream = append(downstream, poll)
					budget -= len(poll) + 2
				}
			}
		}
		if len(downstream) == 0 {
			// ACK-only frame: without it the client's upstream
			// frames are only ACKed when downstream data happens
			// to flow, so unacked state grew forever and its
			// retransmits flooded the query budget, starving new
			// data — Connected, some KB/s, nothing loads.
			downstream = append(downstream, ep.PollFrame())
		}
	}
	packed := packFrames(downstream, effectiveBudget(&msg, q))
	s.tele.respBytes.Add(int64(len(packed)))
	return s.respond(&msg, q, packed)
}

func (s *DNSServer) handleHello(clientID [ClientIDSize]byte, eph [32]byte, version int, qtype uint16, budget int) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	if sess, ok := s.sessions[string(clientID[:])]; ok {
		// Retried hello (lost response): re-seal with the existing
		// session key instead of failing the handshake.
		sess.lastSeen = time.Now()
		hello, err := SealServerHello(sess.key, sess.version)
		if err != nil {
			return nil
		}
		return [][]byte{hello}
	}
	if t, seen := s.seenEph[string(eph[:])]; seen && time.Since(t) < 10*time.Minute {
		return nil // replayed ephemeral with unknown clientID
	}
	s.seenEph[string(eph[:])] = time.Now()
	key, err := ServerSessionKey(s.serverPriv, clientID[:], eph[:])
	if err != nil {
		return nil
	}
	ep, err := NewEndpoint(key, true, 0)
	if err != nil {
		return nil
	}
	// Downstream chunk must fit this record type's answer budget
	// (CAA 700B vs TXT 1000B), parity frame included.
	if version >= 2 {
		ep.SetV2()
	}
	ep.SetChunk(downstreamChunkFor(budget))
	ep.OnNewStream = func(st *Stream) { s.serveStream(st) }
	s.sessions[string(clientID[:])] = &serverSession{ep: ep, key: key, version: version, lastSeen: time.Now()}
	log.Printf("smarttransport: handshake ok, session %x (%d active)", clientID[:4], len(s.sessions))
	hello, err := SealServerHello(key, version)
	if err != nil {
		return nil
	}
	return [][]byte{hello}
}

// pruneLocked expires idle sessions and old replay-cache entries so a
// long-running server does not leak endpoints/stream goroutines.
func (s *DNSServer) pruneLocked() {
	if time.Since(s.lastPrune) < time.Minute {
		return
	}
	s.lastPrune = time.Now()
	for id, sess := range s.sessions {
		if time.Since(sess.lastSeen) > 30*time.Minute {
			sess.ep.Close()
			delete(s.sessions, id)
		}
	}
	for eph, t := range s.seenEph {
		if time.Since(t) > 10*time.Minute {
			delete(s.seenEph, eph)
		}
	}
}

func (s *DNSServer) respond(req *dns.Message, q dns.Question, payload []byte) []byte {
	s.tele.recv.Add(1)
	resp := &dns.Message{
		ID: req.ID, Flags: 0x8180,
		Question: []dns.Question{q},
	}
	if payload != nil {
		resp.Answer = []dns.RR{{
			Name: q.Name, Type: q.Type, Class: dns.ClassIN, TTL: 0,
			Data: encodeAnswerData(q.Type, payload, s.domain),
		}}
	}
	// Echo EDNS OPT when the requester sent one (resolver expects it
	// before passing >512B answers through).
	for _, rr := range req.Additional {
		if rr.Type == dns.RRTypeOPT {
			resp.Additional = []dns.RR{
				{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1400, TTL: 0, Data: []byte{}},
			}
			break
		}
	}
	wire, err := resp.WireFormat()
	if err != nil {
		return nil
	}
	return wire
}

// ServeUDP runs the DNS server socket (dispatcher forwards the smart
// subdomain's TXT/CAA queries here; existing routes untouched).
func (s *DNSServer) ServeUDP(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); pc.Close() }()
	// 2s telemetry line for journalctl: received qps vs the
	// client's sent qps shows resolver/carrier drop share.
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		var prev Telemetry
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			cur := s.Telemetry()
			if cur.ServerQueries != prev.ServerQueries {
				s.mu.Lock()
				sessions := len(s.sessions)
				var unacked, queuedB int
				for _, sess := range s.sessions {
					unacked += sess.ep.Unacked()
					queuedB += sess.ep.QueuedBytes()
				}
				s.mu.Unlock()
				// Windowed avg payload: cumulative-since-boot
				// hid the real per-response size (device read
				// 250-370B while instantaneous was ~310B and
				// early idle ACKs diluted it for minutes).
				var winAvg int64
				if d := cur.ServerResp - prev.ServerResp; d > 0 {
					winAvg = (cur.ServerBytes - prev.ServerBytes) / d
				}
				log.Printf("smarttransport: telemetry recvQps=%d respQps=%d avgPayload=%dB budget=%dB retransmits=%d sessions=%d streams=%d unacked=%d queuedB=%d",
					(cur.ServerQueries-prev.ServerQueries)/2,
					(cur.ServerResp-prev.ServerResp)/2,
					winAvg, s.lastBudget.Load(), cur.Retransmits, sessions,
					atomic.LoadInt64(&s.activeStreams), unacked, queuedB)
			}
			prev = cur
		}
	}()
	buf := make([]byte, 4096)
	sem := make(chan struct{}, 768) // long-poll holds queries; 256 workers/session
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		pkt := append([]byte{}, buf[:n]...)
		// Concurrent handling: pipelined clients send many queries
		// in flight; serial handling would cap qps at the server.
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			if resp := s.HandleQuery(pkt); resp != nil {
				pc.WriteTo(resp, peer)
			}
		}()
	}
}

// serveStream: first payload = SOCKS5 request; forward to upstream
// SOCKS exit (or direct), then raw copy both ways. Downstream writes
// use the endpoint chunk sized to the session's record budget
// (900B TXT / ~636B CAA) so every frame fits one answer.
func (s *DNSServer) serveStream(st *Stream) {
	active := atomic.AddInt64(&s.activeStreams, 1)
	log.Printf("smarttransport: stream open (%d active)", active)
	defer atomic.AddInt64(&s.activeStreams, -1)
	head := make([]byte, 512)
	n, err := readStreamTimeout(st, head, 20*time.Second)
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
		// Read big: a 900B read chunked at 886B made a 14B tail
		// frame per read, wasting a whole query/response on it
		// (harness: 292 tiny frames, 340B/query). 32KB reads
		// chunk into full frames except the final tail.
		buf := make([]byte, 32*1024)
		for {
			m, err := exit.Read(buf)
			if m > 0 {
				st.Write(buf[:m]) // endpoint chunk = record budget
			}
			if err != nil {
				st.Close()
				return
			}
		}
	}()
	io.Copy(exit, st.Conn())
}
