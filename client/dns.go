package client

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

const (
	// pollNonceLen is the number of random bytes appended to poll queries
	// for cache busting. Without this, empty polls would be identical and
	// recursive resolvers would return cached (stale) responses.
	pollNonceLen = 4

	// sendLoop has a poll timer that automatically sends an empty polling
	// query when a certain amount of time has elapsed without a send. The
	// poll timer is initially set to initPollDelay. It increases by a
	// factor of pollDelayMultiplier every time the poll timer expires, up
	// to a maximum of maxPollDelay. The poll timer is reset to
	// initPollDelay whenever an a send occurs that is not the result of the
	// poll timer expiring.
	initPollDelay = 25 * time.Millisecond // proven; 10ms flooded pacing budget with empty polls (v0.8.26 speed regression)
	// dnsttInitPollDelay is stock dnstt-client's initial poll delay.
	// Provider SlowDNS servers hold poll answers waiting for
	// downstream data; Nitrogen's 25ms reset floods them with polls
	// that mostly return empty and can trip resolver rate limits.
	dnsttInitPollDelay  = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2.0

	// Idle poll floor: when no bulk traffic has flowed recently, a
	// send (smux keepalive ping, its pong-triggered poll) must not
	// reset the poll delay to initPollDelay. Before this, the 1s
	// keepalive reset the exponential backoff every second, so an
	// idle tunnel polled at 25/50/100/200/400ms forever (~7 qps per
	// transport) and the radio/CPU never slept — battery drain and
	// heat with zero user traffic. Active traffic (large packet or
	// >=idlePayloadThreshold downstream bytes) restores the fast
	// 25ms path immediately.
	idlePollDelay        = 500 * time.Millisecond
	idleActivityWindow   = 3 * time.Second
	idleDataThreshold    = 128 // bytes; keepalive KCP packets are smaller
	idlePayloadThreshold = 512 // downstream bytes between sends

	// A limit on the number of empty poll requests we may send in a burst
	// as a result of receiving data.
	pollLimit = 16
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// forgedInfoMilestones defines the exact totals at which an INFO log is
// emitted. After the last explicit milestone the interval logic in
// forgedInfoMilestone takes over.
var forgedInfoMilestones = [...]uint64{10, 100, 500, 1000, 2500, 5000}

// RateLimiter implements a token bucket rate limiter for DNS queries.
type RateLimiter struct {
	mu       sync.Mutex
	tokens   float64
	capacity float64
	rate     float64 // tokens per second
	lastTime time.Time
}

// NewRateLimiter creates a new token bucket rate limiter with the given
// queries-per-second rate. Returns nil for non-positive or invalid values,
// which means unlimited.
func NewRateLimiter(rps float64) *RateLimiter {
	if rps <= 0 || math.IsNaN(rps) || math.IsInf(rps, 0) {
		return nil
	}
	// Burst capacity is rate/10 (100ms of tokens), not a full second:
	// with capacity == rate, a short transfer spends the whole burst
	// instantly and pacing never engages (measured: shared-1200
	// limiter still emitted ~2550 qps over a 0.9s download), which
	// is exactly the query flooding a carrier cap punishes.
	capacity := rps / 10 // 100ms burst; rps/4 flooded the carrier cap (v0.8.26)
	if capacity < 1 {
		capacity = 1
	}
	return &RateLimiter{
		tokens:   capacity,
		capacity: capacity,
		rate:     rps,
		lastTime: time.Now(),
	}
}

// Wait blocks until a token is available. It is safe to call on a nil receiver
// (no-op), which allows clean "unlimited" behavior without nil checks at call sites.
func (rl *RateLimiter) Wait() {
	if rl == nil {
		return
	}
	for {
		rl.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(rl.lastTime).Seconds()
		rl.lastTime = now
		rl.tokens += elapsed * rl.rate
		if rl.tokens > rl.capacity {
			rl.tokens = rl.capacity
		}
		if rl.tokens >= 1.0 {
			rl.tokens -= 1.0
			rl.mu.Unlock()
			return
		}
		needed := 1.0 - rl.tokens
		waitTime := time.Duration(needed / rl.rate * float64(time.Second))
		rl.mu.Unlock()
		time.Sleep(waitTime)
	}
}

// ForgedStats tracks forged DNS response counters. It is shared between
// UDPPacketConn (per-query mode) and DNSPacketConn (shared socket mode) so
// that forged response visibility is consistent regardless of transport.
type ForgedStats struct {
	Total    uint64
	SERVFAIL uint64
	NXDOMAIN uint64
	Other    uint64
}

// Snapshot returns the counters atomically enough for diagnostics.
func (s *ForgedStats) Snapshot() ForgedStats {
	if s == nil {
		return ForgedStats{}
	}
	return ForgedStats{
		Total:    atomic.LoadUint64(&s.Total),
		SERVFAIL: atomic.LoadUint64(&s.SERVFAIL),
		NXDOMAIN: atomic.LoadUint64(&s.NXDOMAIN),
		Other:    atomic.LoadUint64(&s.Other),
	}
}

// Record increments the appropriate counter for the given RCODE and logs
// a summary at INFO level at milestone counts. Non-milestone forged
// responses are silently counted.
func (s *ForgedStats) Record(rcode uint16) {
	switch rcode {
	case dns.RcodeServerFailure:
		atomic.AddUint64(&s.SERVFAIL, 1)
	case dns.RcodeNameError:
		atomic.AddUint64(&s.NXDOMAIN, 1)
	default:
		atomic.AddUint64(&s.Other, 1)
	}
	total := atomic.AddUint64(&s.Total, 1)
	if forgedInfoMilestone(total) {
		log.Infof("forged DNS responses: total=%d, SERVFAIL=%d, NXDOMAIN=%d, other=%d",
			total,
			atomic.LoadUint64(&s.SERVFAIL),
			atomic.LoadUint64(&s.NXDOMAIN),
			atomic.LoadUint64(&s.Other))
	}
}

func forgedInfoMilestone(total uint64) bool {
	for _, m := range forgedInfoMilestones {
		if total == m {
			return true
		}
	}
	switch {
	case total <= 100_000:
		return total%10_000 == 0
	case total <= 1_000_000:
		return total%50_000 == 0
	default:
		return total%100_000 == 0
	}
}

// DNSPacketConn provides a packet-sending and -receiving interface over various
// forms of DNS. It handles the details of how packets and padding are encoded
// as a DNS name in the Question section of an upstream query, and as an RR in
// downstream responses.
//
// DNSPacketConn does not handle the mechanics of actually sending and receiving
// encoded DNS messages. That is rather the responsibility of some other
// net.PacketConn such as net.UDPConn, HTTPPacketConn, or TLSPacketConn, one of
// which must be provided to NewDNSPacketConn.
//
// We don't have a need to match up a query and a response by ID. Queries and
// responses are vehicles for carrying data and for our purposes don't need to
// be correlated. When sending a query, we generate a random ID, and when
// receiving a response, we ignore the ID.
type DNSPacketConn struct {
	clientID   turbotunnel.ClientID
	wireConfig turbotunnel.WireConfig
	domain     dns.Name
	// rrType is the DNS record type used for downstream data (TXT, NULL, CNAME,
	// A, AAAA, MX, NS, SRV, or CAA).
	rrType uint16
	// Sending on pollChan permits sendLoop to send an empty polling query.
	// sendLoop also does its own polling according to a time schedule.
	pollChan chan struct{}
	// rateLimiter throttles outgoing DNS queries (nil = unlimited).
	rateLimiter *RateLimiter
	// maxQnameLen is the maximum total QNAME length in wire format (0 = 253 per RFC).
	maxQnameLen int
	// maxNumLabels is the maximum number of data labels (0 = unlimited).
	maxNumLabels int
	// Forged response tracking (shared with UDPPacketConn in per-query mode)
	forgedStats *ForgedStats
	// ednsSize is the EDNS(0) UDP payload size advertised in queries
	// (0 = 4096). Lower values cap downstream response size for
	// restrictive resolvers (512/1000/1232/1400).
	ednsSize int
	// Transport error reporting for session health monitoring
	transportErr chan error
	// Efficiency counters (bytes-per-query diagnostics): every DNS
	// query actually sent, how many were empty polls, responses seen,
	// and downstream payload bytes carried by those responses.
	queriesSent     atomic.Uint64
	pollQueriesSent atomic.Uint64
	responsesSeen   atomic.Uint64
	// noErrorResponses counts QR=1 RCODE=NOERROR responses exactly.
	// The compat NXDOMAIN fast-fail keys on this being zero: any
	// NOERROR proves the authoritative server accepted our names,
	// so a later NXDOMAIN mix must not abort the attempt.
	noErrorResponses atomic.Uint64
	respPayloadBytes atomic.Uint64
	emptyResponses   atomic.Uint64
	// Local/ISP resolvers often pass the small handshake but break bulk
	// downstream: they truncate large answers (TC=1, answer stripped),
	// cap response size below the advertised EDNS size, or answer
	// SERVFAIL/REFUSED for tunnel QTYPEs (TXT/NULL/...). Count those
	// separately so health logic and the status string can name the
	// failure instead of showing a connected-but-dead pipe.
	truncatedResponses atomic.Uint64
	maxResponseBytes   atomic.Uint64
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
}

func (c *DNSPacketConn) effectiveEDNSSize() int {
	if c.ednsSize >= 512 {
		return c.ednsSize
	}
	return 4096
}

// NewDNSPacketConn creates a new DNSPacketConn. transport, through its WriteTo
// and ReadFrom methods, handles the actual sending and receiving the DNS
// messages encoded by DNSPacketConn. addr is the address to be passed to
// transport.WriteTo whenever a message needs to be sent.
// maxQnameLen is the max total QNAME length (0 = 253 per RFC 1035).
// maxNumLabels is the max number of data labels (0 = unlimited).
// forgedStats is shared with the transport layer (e.g. UDPPacketConn) for
// consistent forged response tracking; if nil, a new instance is created.
func NewDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, rateLimiter *RateLimiter, maxQnameLen int, maxNumLabels int, wireConfig turbotunnel.WireConfig, forgedStats *ForgedStats, rrType uint16, queueSize int, overflowMode turbotunnel.QueueOverflowMode) *DNSPacketConn {
	// Generate a new random ClientID.
	clientID := turbotunnel.NewClientID(wireConfig.ClientIDSize)
	return NewDNSPacketConnWithClientID(transport, addr, domain, rateLimiter, maxQnameLen, maxNumLabels, wireConfig, forgedStats, rrType, queueSize, overflowMode, clientID)
}

// NewDNSPacketConnWithClientID is NewDNSPacketConn with a caller-supplied
// ClientID instead of a fresh random one. KCP striping (see striping.go)
// requires every striped transport to present the SAME ClientID so the
// server demultiplexes them into one session. Callers must ensure the
// ClientID is not shared with any unrelated session.
func NewDNSPacketConnWithClientID(transport net.PacketConn, addr net.Addr, domain dns.Name, rateLimiter *RateLimiter, maxQnameLen int, maxNumLabels int, wireConfig turbotunnel.WireConfig, forgedStats *ForgedStats, rrType uint16, queueSize int, overflowMode turbotunnel.QueueOverflowMode, clientID turbotunnel.ClientID) *DNSPacketConn {
	if maxQnameLen <= 0 || maxQnameLen > 253 {
		maxQnameLen = 253
	}
	if forgedStats == nil {
		forgedStats = &ForgedStats{}
	}
	if rrType == 0 {
		rrType = dns.RRTypeTXT
	}
	c := &DNSPacketConn{
		clientID:        clientID,
		wireConfig:      wireConfig,
		domain:          domain,
		rrType:          rrType,
		pollChan:        make(chan struct{}, pollLimit),
		rateLimiter:     rateLimiter,
		maxQnameLen:     maxQnameLen,
		maxNumLabels:    maxNumLabels,
		forgedStats:     forgedStats,
		transportErr:    make(chan error, 2),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(clientID, 0, queueSize, overflowMode),
	}
	go func() {
		err := c.recvLoop(transport)
		select {
		case <-c.QueuePacketConn.Closed():
			return
		default:
		}
		if err != nil {
			log.Errorf("recvLoop: %v", err)
			select {
			case c.transportErr <- fmt.Errorf("recvLoop: %w", err):
			default:
			}
		}
	}()
	go func() {
		err := c.sendLoop(transport, addr)
		select {
		case <-c.QueuePacketConn.Closed():
			return
		default:
		}
		if err != nil {
			log.Errorf("sendLoop: %v", err)
			select {
			case c.transportErr <- fmt.Errorf("sendLoop: %w", err):
			default:
			}
		}
	}()
	return c
}

// TransportErrors returns a channel that receives errors from the
// underlying transport goroutines (recvLoop and sendLoop).
func (c *DNSPacketConn) TransportErrors() <-chan error {
	return c.transportErr
}

// SetEDNSSize sets the advertised EDNS(0) UDP payload size (0 = default
// 4096, values below 512 are treated as unset by effectiveEDNSSize).
// Call before traffic starts.
func (c *DNSPacketConn) SetEDNSSize(n int) { c.ednsSize = n }

// DNSStats is a snapshot of DNSPacketConn efficiency counters.
type DNSStats struct {
	Queries          uint64 // DNS queries sent (data + poll)
	PollQueries      uint64 // subset of Queries that were empty polls
	Responses        uint64 // valid responses seen
	NoErrorResponses uint64 // QR=1 RCODE=NOERROR responses exactly
	EmptyResponses   uint64 // responses carrying no data packet
	RespPayloadBytes uint64 // downstream payload bytes in responses
	// TruncatedResponses counts responses with the TC bit set: the
	// resolver could not (or would not) deliver the full answer over
	// UDP at the advertised EDNS size. Definitive MTU step-down signal.
	TruncatedResponses uint64
	// ErrorResponses counts non-NOERROR responses (SERVFAIL/REFUSED/
	// NXDOMAIN...): typical QTYPE filtering by a local resolver.
	ErrorResponses uint64
	// MaxResponseBytes is the largest response wire size seen; a value
	// stuck at ~512 while EDNS 1400 is advertised exposes a resolver
	// response-size cap.
	MaxResponseBytes uint64
}

// DataQueries is the subset of queries that carried data (not polls).
func (s DNSStats) DataQueries() uint64 {
	if s.Queries > s.PollQueries {
		return s.Queries - s.PollQueries
	}
	return 0
}

// Stats returns the efficiency counters.
func (c *DNSPacketConn) Stats() DNSStats {
	return DNSStats{
		Queries:            c.queriesSent.Load(),
		PollQueries:        c.pollQueriesSent.Load(),
		Responses:          c.responsesSeen.Load(),
		NoErrorResponses:   c.noErrorResponses.Load(),
		EmptyResponses:     c.emptyResponses.Load(),
		RespPayloadBytes:   c.respPayloadBytes.Load(),
		TruncatedResponses: c.truncatedResponses.Load(),
		// Non-NOERROR responses are counted once in forgedStats,
		// whether the UDP worker filtered them or recvLoop saw them.
		ErrorResponses:   atomic.LoadUint64(&c.forgedStats.Total),
		MaxResponseBytes: c.maxResponseBytes.Load(),
	}
}

// ClientID returns the ClientID this conn presents to the server.
// Striped transports of one session all return the same value.
func (c *DNSPacketConn) ClientID() turbotunnel.ClientID { return c.clientID }

// dnsResponsePayload extracts the downstream payload of a DNS response. It
// returns (nil, true) when the response has a non-NoError RCODE, indicating a
// forged or hijacked response. It returns (payload, false) on success or
// (nil, false) when the response doesn't pass format checks.
func dnsResponsePayload(resp *dns.Message, domain dns.Name, rrType uint16) ([]byte, bool) {
	if resp.Flags&0x8000 != 0x8000 {
		// QR != 1, this is not a response.
		return nil, false
	}
	if resp.Flags&0x000f != dns.RcodeNoError {
		// Non-zero RCODE indicates a forged or hijacked response.
		return nil, true
	}

	if len(resp.Answer) < 1 {
		return nil, false
	}

	// For A/AAAA, collect RDATA from all answer RRs.
	if rrType == dns.RRTypeA || rrType == dns.RRTypeAAAA {
		var chunks [][]byte
		for _, answer := range resp.Answer {
			if answer.Type != rrType {
				return nil, false
			}
			chunks = append(chunks, answer.Data)
		}
		var payload []byte
		var err error
		if rrType == dns.RRTypeA {
			payload, err = dns.DecodeRDataA(chunks)
		} else {
			payload, err = dns.DecodeRDataAAAA(chunks)
		}
		if err != nil {
			return nil, false
		}
		return payload, false
	}

	// All other types: single answer RR.
	if len(resp.Answer) != 1 {
		return nil, false
	}
	answer := resp.Answer[0]

	_, ok := answer.Name.TrimSuffix(domain)
	if !ok {
		return nil, false
	}

	if answer.Type != rrType {
		return nil, false
	}

	payload, err := dns.DecodeRDataForType(rrType, answer.Data, domain)
	if err != nil {
		return nil, false
	}

	return payload, false
}

// nextPacket reads the next length-prefixed packet from r. It returns a nil
// error only when a complete packet was read. It returns io.EOF only when there
// were 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when
// EOF occurs in the middle of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	var n uint16
	err := binary.Read(r, binary.BigEndian, &n)
	if err != nil {
		// We may return a real io.EOF only here.
		return nil, err
	}
	p := make([]byte, n)
	_, err = io.ReadFull(r, p)
	// Here we must change io.EOF to io.ErrUnexpectedEOF.
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return p, err
}

// recvLoop repeatedly calls transport.ReadFrom to receive a DNS message,
// extracts its payload and breaks it into packets, and stores the packets in a
// queue to be returned from a future call to c.ReadFrom.
//
// Whenever we receive a DNS response containing at least one data packet, we
// send on c.pollChan to permit sendLoop to send an immediate polling queries.
func (c *DNSPacketConn) recvLoop(transport net.PacketConn) error {
	for {
		var buf [4096]byte
		n, addr, err := transport.ReadFrom(buf[:])
		if err != nil {
			if err, ok := err.(net.Error); ok && err.Temporary() {
				log.Warnf("ReadFrom temporary error: %v", err)
				continue
			}
			return err
		}

		// Got a response. Try to parse it as a DNS message.
		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			log.Warnf("MessageFromWireFormat: %v", err)
			continue
		}

		for {
			cur := c.maxResponseBytes.Load()
			if uint64(n) <= cur || c.maxResponseBytes.CompareAndSwap(cur, uint64(n)) {
				break
			}
		}
		if resp.Flags&0x0200 != 0 {
			// TC=1: resolver truncated the answer. The payload (if
			// any survives) is still processed below, but the count
			// drives MTU step-down: retrying at the same EDNS size
			// will keep losing every large downstream response.
			c.truncatedResponses.Add(1)
		}
		if resp.Flags&0x8000 != 0 && resp.Flags&0x000f == dns.RcodeNoError {
			c.noErrorResponses.Add(1)
		}
		payload, isForged := dnsResponsePayload(&resp, c.domain, c.rrType)
		if !isForged {
			c.responsesSeen.Add(1)
			c.respPayloadBytes.Add(uint64(len(payload)))
			if len(payload) == 0 {
				c.emptyResponses.Add(1)
			}
		}
		if isForged {
			c.forgedStats.Record(resp.Flags & 0x000f)
			continue
		}

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		any := false
		for {
			p, err := nextPacket(r)
			if err != nil {
				break
			}
			any = true
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		// If the payload contained one or more packets, permit sendLoop
		// to poll immediately.
		if any {
			select {
			case c.pollChan <- struct{}{}:
			default:
			}
		}
	}
}

// chunks breaks p into non-empty subslices of at most n bytes, greedily so that
// only final subslice has length < n.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send sends p as a single packet encoded into a DNS query, using
// transport.WriteTo(query, addr).
//
// VayDNS encoding format:
//   - Data query:  [ClientID:N][DataLen:1][Data]
//   - Poll query:  [ClientID:N][Nonce:4]  (4 random bytes for cache busting)
//
// dnstt compatibility encoding format (when -compat dnstt):
//   - Data query:  [ClientID:8][PaddingPrefix:224+3][Padding:3][DataLen:1][Data]
//   - Poll query:  [ClientID:8][PaddingPrefix:224+8][Padding:8]
//
// The encoded bytes are base32-encoded, split into 63-byte labels, and
// appended with the tunnel domain to form the DNS query name. Label count
// and total QNAME length are constrained by maxQnameLen and maxNumLabels.
// The query QTYPE is set to rrType (e.g. TXT, CNAME, A) to match the
// server's configured response encoding.
func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) error {
	const labelLen = 63 // DNS maximum label size

	domain := c.domain

	// Calculate domain wire length (each label: 1 length byte + content).
	domainWireLen := 0
	for _, label := range domain {
		domainWireLen += 1 + len(label)
	}

	// Calculate available wire bytes for data labels.
	maxQnameLen := c.maxQnameLen
	if maxQnameLen <= 0 || maxQnameLen > 253 {
		maxQnameLen = 253
	}
	availableWireBytes := maxQnameLen - domainWireLen
	if availableWireBytes <= 0 {
		return fmt.Errorf("domain %s is too long for max-qname-len %d", domain.String(), c.maxQnameLen)
	}

	// Calculate encoded capacity from wire bytes.
	encodedCapacity := availableWireBytes * labelLen / (labelLen + 1)

	// If maxNumLabels is limited, also cap the encoded capacity.
	if c.maxNumLabels > 0 {
		maxEncoded := c.maxNumLabels * labelLen
		if encodedCapacity > maxEncoded {
			encodedCapacity = maxEncoded
		}
	}

	var decoded []byte
	{
		var buf bytes.Buffer
		buf.Write(c.clientID.Bytes())
		if len(p) > 0 {
			if c.wireConfig.IsDnstt() {
				// dnstt data: [ClientID][PaddingPrefix:224+3][Padding:3][DataLen:1][Data]
				if len(p) > c.wireConfig.MaxDataLen() {
					return fmt.Errorf("too long")
				}
				buf.WriteByte(224 + 3)
				io.CopyN(&buf, rand.Reader, 3)
			} else {
				if len(p) > c.wireConfig.MaxDataLen() {
					return fmt.Errorf("too long")
				}
			}
			buf.WriteByte(byte(len(p)))
			buf.Write(p)
		} else {
			if c.wireConfig.IsDnstt() {
				// dnstt poll: [ClientID][PaddingPrefix:224+8][Padding:8]
				buf.WriteByte(224 + 8)
				io.CopyN(&buf, rand.Reader, 8)
			} else {
				// vaydns poll: [ClientID][Nonce:4]
				io.CopyN(&buf, rand.Reader, pollNonceLen)
			}
		}
		decoded = buf.Bytes()
	}

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	// Truncate encoded data to fit within constraints.
	if len(encoded) > encodedCapacity {
		encoded = encoded[:encodedCapacity]
	}
	labels := chunks(encoded, labelLen)
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return err
	}

	var id uint16
	binary.Read(rand.Reader, binary.BigEndian, &id)
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  c.rrType,
				Class: dns.ClassIN,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: uint16(c.effectiveEDNSSize()), // requester's UDP payload size
				TTL:   0,                             // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	buf, err := query.WireFormat()
	if err != nil {
		return err
	}

	_, err = transport.WriteTo(buf, addr)
	return err
}

// initPollDelayFor returns the initial/reset poll delay for a wire
// config: stock dnstt 500ms in compat mode, proven Nitrogen 25ms
// otherwise. Wire-config gated so the legacy path is untouched.
func initPollDelayFor(wc turbotunnel.WireConfig) time.Duration {
	if wc.IsDnstt() {
		return dnsttInitPollDelay
	}
	return initPollDelay
}

// pollDelayAfterSend is the poll delay to arm after a non-timer send.
// Idle sends keep at least idlePollDelay; active sends reset to the
// fast initPollDelay so downstream latency is unchanged under load.
func pollDelayAfterSend(current time.Duration, idle bool) time.Duration {
	return pollDelayAfterSendFor(initPollDelay, current, idle)
}

// pollDelayAfterSendFor is pollDelayAfterSend with a wire-config
// initial delay (500ms compat / 25ms legacy).
func pollDelayAfterSendFor(init, current time.Duration, idle bool) time.Duration {
	if !idle {
		return init
	}
	floor := idlePollDelay
	if init > floor {
		floor = init
	}
	if current < floor {
		return floor
	}
	return current
}

// shouldSkipIdlePoll reports whether a recv-triggered immediate poll
// should be suppressed: idle (only keepalive-sized traffic recently)
// and a query already went out within idlePollDelay, so the pong of
// a keepalive does not spawn a poll burst.
func shouldSkipIdlePoll(now, lastSend, lastBulkActivity time.Time) bool {
	return now.Sub(lastBulkActivity) > idleActivityWindow &&
		now.Sub(lastSend) < idlePollDelay
}

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) sendLoop(transport net.PacketConn, addr net.Addr) error {
	initDelay := initPollDelayFor(c.wireConfig)
	pollDelay := initDelay
	pollTimer := time.NewTimer(pollDelay)
	defer pollTimer.Stop()
	outgoing := c.QueuePacketConn.OutgoingQueue(addr)
	closed := c.QueuePacketConn.Closed()
	lastSend := time.Time{}
	lastBulkActivity := time.Time{}
	var lastPayloadBytes uint64
	for {
		var p []byte
		pollTimerExpired := false
		pollRequested := false
		// Prioritize sending an actual data packet from outgoing. Only
		// consider a poll when outgoing is empty.
		select {
		case <-closed:
			return nil
		case p = <-outgoing:
		default:
			select {
			case <-closed:
				return nil
			case p = <-outgoing:
			case <-c.pollChan:
				pollRequested = true
			case <-pollTimer.C:
				pollTimerExpired = true
			}
		}
		now := time.Now()
		if pb := c.respPayloadBytes.Load(); pb-lastPayloadBytes >= idlePayloadThreshold {
			lastBulkActivity = now
			lastPayloadBytes = pb
		} else if now.Sub(lastBulkActivity) > idleActivityWindow {
			// Idle: re-baseline so keepalive pongs cannot accumulate
			// into a false bulk signal over minutes.
			lastPayloadBytes = pb
		}
		if len(p) >= idleDataThreshold {
			lastBulkActivity = now
		}
		if pollRequested && shouldSkipIdlePoll(now, lastSend, lastBulkActivity) {
			// Keepalive pong while idle: the timer poll suffices.
			continue
		}

		if len(p) > 0 {
			// A data-carrying packet displaces one pending poll
			// opportunity, if any.
			select {
			case <-c.pollChan:
			default:
			}
		}

		if pollTimerExpired {
			// We're polling because it's been a while since we last
			// polled. Increase the poll delay.
			pollDelay = time.Duration(float64(pollDelay) * pollDelayMultiplier)
			if pollDelay > maxPollDelay {
				pollDelay = maxPollDelay
			}
		} else {
			// We're sending an actual data packet, or we're polling
			// in response to a received packet. Reset the poll
			// delay to initial when bulk traffic is flowing; idle
			// keepalive-sized sends keep the idle floor so backoff
			// survives between keepalives.
			if !pollTimer.Stop() {
				<-pollTimer.C
			}
			pollDelay = pollDelayAfterSendFor(initDelay, pollDelay, now.Sub(lastBulkActivity) > idleActivityWindow)
		}
		pollTimer.Reset(pollDelay)
		lastSend = now

		// Unlike in the server, in the client we assume that because
		// the data capacity of queries is so limited, it's not worth
		// trying to send more than one packet per query.
		c.rateLimiter.Wait()
		select {
		case <-closed:
			return nil
		default:
		}
		err := c.send(transport, p, addr)
		if err == nil {
			c.queriesSent.Add(1)
			if len(p) == 0 {
				c.pollQueriesSent.Add(1)
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				log.Warnf("send timeout: %v", err)
				continue
			}
			return err
		}
	}
}
