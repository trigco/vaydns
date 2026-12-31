package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/net2share/vaydns/dns"
	log "github.com/sirupsen/logrus"
)

// SlowDNS (dnsttCompat) preflight.
//
// Evidence from the live provider domain: the NS domain IS delegated
// to a live dnstt server — a dnstt poll-shaped query answers NOERROR
// with an empty TXT (TTL 60) via Google/Cloudflare DoH, while the
// apex answers NXDOMAIN with no SOA, which is stock dnstt behaviour.
// So there is deliberately NO apex NS/SOA check here: it would
// condemn a working server. The only probe is the poll-shaped query
// itself:
//
//	[ClientID:8][232][pad:8] base32, TXT, EDNS 1232
//
// Classification:
//   - NOERROR + TXT answer        -> alive
//   - FORMERR                     -> EDNS clamp: stock dnstt-server
//     FORMERRs any query whose EDNS UDP size is below its -mtu
//     minimum (default 1232) as seen by the authoritative server.
//     A resolver that clamps/forwards a smaller EDNS size (512 or
//     1220 with cookies are the known cases) therefore breaks the
//     tunnel even though the server is alive. FORMERR is NOT
//     inconclusive: one retry at stock dnstt-client's EDNS 4096
//     separates "our 1232 was clamped" (alive at 4096, class
//     edns-clamp) from a resolver that clamps regardless, and the
//     DoH fallback then separates resolver from server.
//   - NXDOMAIN + SOA in authority -> wrong domain (definitive: a
//     real zone answered, so the name is not delegated to dnstt)
//   - bare NXDOMAIN (no SOA)      -> server reject (stock dnstt
//     rejects names it does not serve this way; advisory only,
//     a forged NXDOMAIN looks identical)
//   - SERVFAIL                    -> resolver hint (advisory)
//   - timeout                     -> resolver/path hint (advisory)
//
// Everything except the definitive SOA case is advisory: the
// session is attempted anyway. On SERVFAIL/timeout from the
// selected resolver, Google then Cloudflare DoH are tried as a
// fallback diagnosis (server alive there + dead here = resolver
// problem, not a server problem).
//
// The domain and public key are never logged or put in messages.

type preflightClass string

const (
	preflightAlive        preflightClass = "alive"
	preflightWrongDomain  preflightClass = "wrong-domain"
	preflightServerReject preflightClass = "server-reject"
	preflightServfail     preflightClass = "servfail"
	preflightFormerr      preflightClass = "formerr-edns"
	preflightEdnsClamp    preflightClass = "edns-clamp"
	preflightTimeout      preflightClass = "timeout"
	preflightInconclusive preflightClass = "inconclusive"
)

const (
	preflightAttemptCount   = 2
	preflightAttemptTimeout = 4 * time.Second
	preflightEDNSSize       = 1232
	// preflightEDNSStockSize is the EDNS UDP size stock
	// dnstt-client advertises on every query. The session path
	// currently advertises 1232 then 1000 (mobile.go EDNS ladder);
	// 1000 is below stock dnstt-server's default minimum, so a
	// FORMERR at 1232 that answers at 4096 proves the ladder, not
	// the server, is the failure.
	preflightEDNSStockSize = 4096
)

// Fallback DoH endpoints, tried in order on SERVFAIL/timeout.
var preflightFallbackDoH = []string{
	"https://dns.google/dns-query",
	"https://cloudflare-dns.com/dns-query",
}

type preflightResult struct {
	Class       preflightClass
	Rcode       int // -1 when no response was classified
	ViaFallback bool
	// EDNS4096Only is set when the 1232 probe FORMERR'd but the
	// same resolver answered the stock-4096 probe (class
	// edns-clamp): the server is alive, the EDNS size is not.
	EDNS4096Only bool
	Attempts     int
	Message      string
	Err          error
}

// definitive reports whether the class settles the question: no
// retry or fallback can change it.
func (c preflightClass) definitive() bool {
	switch c {
	case preflightAlive, preflightWrongDomain, preflightServerReject:
		return true
	}
	return false
}

func preflightMessage(class preflightClass, viaFallback bool) string {
	switch class {
	case preflightAlive:
		if viaFallback {
			return "SlowDNS সার্ভার ঠিক আছে (DoH fallback-এ alive), কিন্তু বেছে নেওয়া resolver fail করেছে — অন্য resolver বা DoH বেছে নিন। Server is alive via DoH fallback but the selected resolver failed; try another resolver/DoH. Trying session anyway…"
		}
		return "SlowDNS server alive (NOERROR TXT)"
	case preflightWrongDomain:
		return "ভুল NS ডোমেইন: এই ডোমেইন SlowDNS সার্ভারে delegated নয় — প্রোভাইডারের দেওয়া NS ডোমেইন ঠিকমতো বসান। Wrong NS domain: this domain is not delegated to a SlowDNS (dnstt) server — check the provider NS domain."
	case preflightServerReject:
		return "SlowDNS সার্ভার query reject করেছে (bare NXDOMAIN) — NS ডোমেইন ঠিক আছে কিনা দেখুন। Server rejected the tunnel name (bare NXDOMAIN); trying session anyway…"
	case preflightEdnsClamp:
		return "SlowDNS সার্ভার alive, কিন্তু EDNS 1232 query FORMERR হয়েছে, 4096-এ উত্তর এসেছে — resolver EDNS clamp করছে। Server is alive at EDNS 4096 (stock dnstt size) but FORMERR at 1232: the resolver clamps EDNS; try DoH/DoT or another resolver. Trying session anyway…"
	case preflightFormerr:
		return "SlowDNS query FORMERR হয়েছে — resolver EDNS size clamp করছে (সার্ভারের minimum 1232-এর নিচে), তাই tunnel query reject হচ্ছে। FORMERR: the resolver forwards an EDNS size below the SlowDNS server minimum (1232); try DoH/DoT or another resolver. Trying session anyway…"
	case preflightServfail:
		return "Resolver SERVFAIL দিচ্ছে — অন্য resolver বা DoH (8.8.8.8 / 1.1.1.1) চেষ্টা করুন। Resolver returned SERVFAIL; try another resolver or DoH. Trying session anyway…"
	case preflightTimeout:
		return "Resolver থেকে কোনো উত্তর আসেনি (timeout) — অন্য resolver বা DoH চেষ্টা করুন। No answer from the resolver (timeout); try another resolver or DoH. Trying session anyway…"
	default:
		return "SlowDNS preflight inconclusive; trying session anyway…"
	}
}

// preflightDial opens one packet conn for a single preflight
// attempt. A fresh conn per attempt keeps a dead stream/DoH
// connection from poisoning the retry.
type preflightDial func(ctx context.Context) (net.PacketConn, net.Addr, error)

type preflightOptions struct {
	attempts int
	timeout  time.Duration
}

func (o preflightOptions) withDefaults() preflightOptions {
	if o.attempts <= 0 {
		o.attempts = preflightAttemptCount
	}
	if o.timeout <= 0 {
		o.timeout = preflightAttemptTimeout
	}
	return o
}

var preflightBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// buildDnsttPollQuery builds one dnstt poll-shaped query:
// [ClientID:8][224+8][pad:8] base32-encoded as labels under domain,
// TXT, RD set, EDNS 1232. Fresh ClientID/pad/ID per call so
// recursive caches cannot answer a stale copy.
func buildDnsttPollQuery(domain dns.Name) ([]byte, uint16, error) {
	return buildDnsttPollQueryEDNS(domain, preflightEDNSSize)
}

func buildDnsttPollQueryEDNS(domain dns.Name, ednsSize int) ([]byte, uint16, error) {
	decoded := make([]byte, 0, 17)
	clientID := make([]byte, 8)
	if _, err := rand.Read(clientID); err != nil {
		return nil, 0, err
	}
	decoded = append(decoded, clientID...)
	decoded = append(decoded, 224+8)
	pad := make([]byte, 8)
	if _, err := rand.Read(pad); err != nil {
		return nil, 0, err
	}
	decoded = append(decoded, pad...)

	encoded := make([]byte, preflightBase32.EncodedLen(len(decoded)))
	preflightBase32.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	var labels [][]byte
	for len(encoded) > 63 {
		labels = append(labels, encoded[:63])
		encoded = encoded[63:]
	}
	if len(encoded) > 0 {
		labels = append(labels, encoded)
	}
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return nil, 0, err
	}

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN},
		},
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: uint16(ednsSize),
				TTL:   0,
				Data:  []byte{},
			},
		},
	}
	buf, err := query.WireFormat()
	if err != nil {
		return nil, 0, err
	}
	return buf, id, nil
}

// classifyPreflightResponse maps one DNS response to a class. The
// caller has already checked QR and the transaction ID.
func classifyPreflightResponse(resp *dns.Message) preflightClass {
	switch resp.Rcode() {
	case dns.RcodeNoError:
		for _, answer := range resp.Answer {
			if answer.Type == dns.RRTypeTXT {
				return preflightAlive
			}
		}
		// NOERROR without TXT (NODATA/wildcard) does not prove a
		// dnstt server is answering.
		return preflightInconclusive
	case dns.RcodeNameError:
		for _, authority := range resp.Authority {
			if authority.Type == dns.RRTypeSOA {
				return preflightWrongDomain
			}
		}
		return preflightServerReject
	case dns.RcodeFormatError:
		// Stock dnstt-server's EDNS-minimum rejection (see the
		// classification comment at the top of this file). It is
		// a definitive signal about the resolver path, not an
		// inconclusive answer.
		return preflightFormerr
	case dns.RcodeServerFailure:
		return preflightServfail
	default:
		return preflightInconclusive
	}
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// exchangePreflight runs one attempt: dial, send the poll query,
// read until a matching response or the deadline. Forged/stale
// packets (wrong ID, QR=0, unparseable) are skipped, not classified.
func exchangePreflight(ctx context.Context, dial preflightDial, domain dns.Name, timeout time.Duration) (preflightClass, int, error) {
	return exchangePreflightEDNS(ctx, dial, domain, timeout, preflightEDNSSize)
}

func exchangePreflightEDNS(ctx context.Context, dial preflightDial, domain dns.Name, timeout time.Duration, ednsSize int) (preflightClass, int, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, addr, err := dial(attemptCtx)
	if err != nil {
		if ctx.Err() == nil && isTimeoutErr(err) {
			return preflightTimeout, -1, err
		}
		return preflightInconclusive, -1, err
	}
	defer conn.Close()

	// Unblock a stuck ReadFrom when the attempt deadline or the
	// parent context (Stop) fires; SetDeadline covers real UDP,
	// this covers stream/DoH adapters and fakes.
	stopWatcher := make(chan struct{})
	defer close(stopWatcher)
	go func() {
		select {
		case <-attemptCtx.Done():
			conn.Close()
		case <-stopWatcher:
		}
	}()

	query, id, err := buildDnsttPollQueryEDNS(domain, ednsSize)
	if err != nil {
		return preflightInconclusive, -1, err
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.WriteTo(query, addr); err != nil {
		if ctx.Err() == nil && (isTimeoutErr(err) || attemptCtx.Err() == context.DeadlineExceeded) {
			return preflightTimeout, -1, err
		}
		return preflightInconclusive, -1, err
	}

	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil && (isTimeoutErr(err) || attemptCtx.Err() == context.DeadlineExceeded) {
				return preflightTimeout, -1, err
			}
			return preflightInconclusive, -1, err
		}
		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			continue
		}
		if resp.Flags&0x8000 == 0 || resp.ID != id {
			continue
		}
		return classifyPreflightResponse(&resp), int(resp.Rcode()), nil
	}
}

// runDnsttPreflight probes primary (opts.attempts tries), then, on
// SERVFAIL/timeout only, each fallback once. Definitive classes
// return immediately. The domain string is used only to build the
// query; it never appears in the result or logs.
func runDnsttPreflight(ctx context.Context, domain string, primary preflightDial, fallbacks []preflightDial, opts preflightOptions) preflightResult {
	opts = opts.withDefaults()
	name, err := dns.ParseName(domain)
	if err != nil {
		return preflightResult{
			Class:   preflightInconclusive,
			Rcode:   -1,
			Message: preflightMessage(preflightInconclusive, false),
			Err:     errors.New("preflight: invalid domain"),
		}
	}

	result := preflightResult{Class: preflightInconclusive, Rcode: -1}
	for i := 0; i < opts.attempts; i++ {
		if ctx.Err() != nil {
			break
		}
		class, rcode, err := exchangePreflight(ctx, primary, name, opts.timeout)
		result = preflightResult{
			Class: class, Rcode: rcode, Attempts: result.Attempts + 1, Err: err,
		}
		if class.definitive() {
			result.Message = preflightMessage(class, false)
			return result
		}
	}

	primaryClass := result.Class
	if primaryClass == preflightFormerr && ctx.Err() == nil {
		// One retry through the same resolver at stock
		// dnstt-client's EDNS 4096. Alive here proves the
		// 1232 probe was clamped below the server minimum
		// on this path; still FORMERR proves the resolver
		// clamps regardless of what we advertise.
		class, rcode, err := exchangePreflightEDNS(ctx, primary, name, opts.timeout, preflightEDNSStockSize)
		attempts := result.Attempts + 1
		switch {
		case class == preflightAlive:
			return preflightResult{
				Class: preflightEdnsClamp, Rcode: rcode,
				EDNS4096Only: true, Attempts: attempts,
				Message: preflightMessage(preflightEdnsClamp, false),
			}
		case class.definitive():
			return preflightResult{
				Class: class, Rcode: rcode, Attempts: attempts,
				Message: preflightMessage(class, false), Err: err,
			}
		default:
			result.Attempts = attempts
			result.Err = err
		}
	}

	if result.Class != preflightServfail && result.Class != preflightTimeout &&
		result.Class != preflightFormerr {
		result.Message = preflightMessage(result.Class, false)
		return result
	}

	// SERVFAIL/timeout/FORMERR: is it the resolver or the
	// server? Ask Google, then Cloudflare, over DoH. (DoH
	// resolvers forward their own large EDNS size to the
	// authoritative server, so alive there + FORMERR here is
	// proof of a selected-resolver EDNS clamp.)
	for _, fallback := range fallbacks {
		if ctx.Err() != nil {
			break
		}
		class, rcode, err := exchangePreflight(ctx, fallback, name, opts.timeout)
		result = preflightResult{
			Class: class, Rcode: rcode, ViaFallback: true,
			Attempts: result.Attempts + 1, Err: err,
		}
		if class.definitive() {
			break
		}
	}
	if result.Class == preflightAlive && result.ViaFallback &&
		primaryClass == preflightFormerr {
		result.Message = "SlowDNS সার্ভার ঠিক আছে (DoH fallback-এ alive), কিন্তু বেছে নেওয়া resolver EDNS clamp করে FORMERR দিচ্ছে — DoH/DoT বা অন্য resolver বেছে নিন। Server is alive via DoH fallback but the selected resolver clamps EDNS below the server minimum (FORMERR); try DoH/DoT or another resolver. Trying session anyway…"
		return result
	}
	result.Message = preflightMessage(result.Class, result.ViaFallback)
	return result
}

// preflightForConfig builds the primary dial from the configured
// transport/resolver (UDP, TCP, DoH or DoT respected as selected)
// plus Google/Cloudflare DoH fallbacks, skipping a fallback that
// duplicates the selected DoH resolver.
func preflightForConfig(ctx context.Context, cfg config) preflightResult {
	resolver := cfg.resolvers[0]
	var primary preflightDial
	switch cfg.transport {
	case "doh":
		primary = dohPreflightDial(resolver.addr)
	case "dot", "tcp":
		primary = streamPreflightDial(cfg.transport, resolver.addr)
	default: // udp
		primary = udpPreflightDial(resolver.addr)
	}

	var fallbacks []preflightDial
	for _, url := range preflightFallbackDoH {
		if cfg.transport == "doh" && strings.EqualFold(resolver.addr, url) {
			continue
		}
		fallbacks = append(fallbacks, dohPreflightDial(url))
	}

	result := runDnsttPreflight(ctx, cfg.domain, primary, fallbacks, preflightOptions{})
	// Class/transport only: never the domain or key.
	log.Infof("slowdns preflight transport=%s class=%s rcode=%d viaFallback=%v edns4096Only=%v attempts=%d",
		cfg.transport, result.Class, result.Rcode, result.ViaFallback, result.EDNS4096Only, result.Attempts)
	return result
}

func udpPreflightDial(resolverAddr string) preflightDial {
	return func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		addr, err := net.ResolveUDPAddr("udp", resolverAddr)
		if err != nil {
			return nil, nil, err
		}
		conn, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return nil, nil, err
		}
		return conn, addr, nil
	}
}

func streamPreflightDial(transport, resolverAddr string) preflightDial {
	return func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		var conn net.Conn
		var err error
		if transport == "dot" {
			dialer := &tls.Dialer{
				NetDialer: &net.Dialer{},
				Config:    &tls.Config{MinVersion: tls.VersionTLS12},
			}
			conn, err = dialer.DialContext(ctx, "tcp", resolverAddr)
		} else {
			var d net.Dialer
			conn, err = d.DialContext(ctx, "tcp", resolverAddr)
		}
		if err != nil {
			return nil, nil, err
		}
		return &streamPacketConn{conn: conn}, conn.RemoteAddr(), nil
	}
}

// streamPacketConn adapts a DNS-over-TCP/DoT stream (2-byte length
// prefix) to net.PacketConn for one preflight exchange.
type streamPacketConn struct {
	conn net.Conn
}

func (c *streamPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var header [2]byte
	if _, err := io.ReadFull(c.conn, header[:]); err != nil {
		return 0, c.conn.RemoteAddr(), err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	msg := make([]byte, length)
	if _, err := io.ReadFull(c.conn, msg); err != nil {
		return 0, c.conn.RemoteAddr(), err
	}
	return copy(p, msg), c.conn.RemoteAddr(), nil
}

func (c *streamPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(p)))
	if _, err := c.conn.Write(header[:]); err != nil {
		return 0, err
	}
	return c.conn.Write(p)
}

func (c *streamPacketConn) Close() error                       { return c.conn.Close() }
func (c *streamPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *streamPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *streamPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *streamPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

type preflightAddr string

func (a preflightAddr) Network() string { return "doh" }
func (a preflightAddr) String() string  { return string(a) }

func dohPreflightDial(url string) preflightDial {
	return func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		return &dohPacketConn{url: url, client: &http.Client{}}, preflightAddr(url), nil
	}
}

// dohPacketConn adapts one DoH POST/response to net.PacketConn:
// WriteTo performs the request, ReadFrom returns the stored body.
type dohPacketConn struct {
	url    string
	client *http.Client

	mu       sync.Mutex
	deadline time.Time
	resp     []byte
	err      error
	closed   bool
}

func (c *dohPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	deadline := c.deadline
	c.mu.Unlock()

	ctx := context.Background()
	var cancel context.CancelFunc
	if !deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(p))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("User-Agent", "")
	resp, err := c.client.Do(req)
	if err != nil {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("doh status %d", resp.StatusCode)
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		return 0, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		return 0, err
	}
	c.mu.Lock()
	c.resp = body
	c.mu.Unlock()
	return len(p), nil
}

func (c *dohPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.resp != nil {
		return copy(p, c.resp), preflightAddr(c.url), nil
	}
	if c.err != nil {
		return 0, preflightAddr(c.url), c.err
	}
	return 0, preflightAddr(c.url), errors.New("doh: no response")
}

func (c *dohPacketConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *dohPacketConn) LocalAddr() net.Addr { return preflightAddr(c.url) }

func (c *dohPacketConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *dohPacketConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *dohPacketConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
