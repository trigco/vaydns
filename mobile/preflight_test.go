package mobile

import (
	"bytes"
	"context"
	"encoding/base32"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
)

// fakeTimeoutError simulates a read deadline expiring.
type fakeTimeoutError struct{}

func (fakeTimeoutError) Error() string   { return "i/o timeout" }
func (fakeTimeoutError) Timeout() bool   { return true }
func (fakeTimeoutError) Temporary() bool { return true }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "fake" }
func (fakeAddr) String() string  { return "fake" }

// fakePacketConn is a net.PacketConn whose responses are built from
// the query by a responder func (so the transaction ID echoes, as a
// real resolver would). A nil responder result means no answer:
// ReadFrom returns a timeout error, simulating the deadline.
type fakePacketConn struct {
	responder func(query []byte) [][]byte

	mu        sync.Mutex
	queries   [][]byte
	responses [][]byte
	deadline  time.Time
	closed    bool
}

func (c *fakePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queries = append(c.queries, append([]byte(nil), p...))
	if c.responder != nil {
		c.responses = append(c.responses, c.responder(p)...)
	}
	return len(p), nil
}

func (c *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.responses) == 0 {
		return 0, fakeAddr{}, fakeTimeoutError{}
	}
	resp := c.responses[0]
	c.responses = c.responses[1:]
	return copy(p, resp), fakeAddr{}, nil
}

func (c *fakePacketConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *fakePacketConn) LocalAddr() net.Addr { return fakeAddr{} }

func (c *fakePacketConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *fakePacketConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *fakePacketConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

// fakeDial hands out one fakePacketConn per attempt, cycling
// through responders (the last one repeats).
type fakeDial struct {
	responders []func(query []byte) [][]byte
	calls      int
	conns      []*fakePacketConn
}

func (d *fakeDial) dial(_ context.Context) (net.PacketConn, net.Addr, error) {
	i := d.calls
	if i >= len(d.responders) {
		i = len(d.responders) - 1
	}
	d.calls++
	conn := &fakePacketConn{responder: d.responders[i]}
	d.conns = append(d.conns, conn)
	return conn, fakeAddr{}, nil
}

// preflightResponse builds a DNS response echoing the query ID and
// question, with the given RCODE and sections.
func preflightResponse(query []byte, rcode uint16, answer, authority []dns.RR) []byte {
	q, err := dns.MessageFromWireFormat(query)
	if err != nil {
		panic(err)
	}
	resp := &dns.Message{
		ID:        q.ID,
		Flags:     0x8180 | rcode, // QR=1 RD=1 RA=1
		Question:  q.Question,
		Answer:    answer,
		Authority: authority,
	}
	buf, err := resp.WireFormat()
	if err != nil {
		panic(err)
	}
	return buf
}

func respondAlive(query []byte) [][]byte {
	q, _ := dns.MessageFromWireFormat(query)
	// Live dnstt poll answer shape: NOERROR, empty TXT, TTL 60.
	return [][]byte{preflightResponse(query, dns.RcodeNoError, []dns.RR{
		{
			Name:  q.Question[0].Name,
			Type:  dns.RRTypeTXT,
			Class: dns.ClassIN,
			TTL:   60,
			Data:  dns.EncodeRDataTXT(nil),
		},
	}, nil)}
}

func respondWrongDomain(query []byte) [][]byte {
	soaName, _ := dns.ParseName("example.com")
	mname, _ := dns.ParseName("ns.example.com")
	data := append(mname.WireFormat(), 0) // RNAME root
	data = append(data, make([]byte, 20)...)
	return [][]byte{preflightResponse(query, dns.RcodeNameError, nil, []dns.RR{
		{Name: soaName, Type: dns.RRTypeSOA, Class: dns.ClassIN, TTL: 300, Data: data},
	})}
}

func respondBareNXDomain(query []byte) [][]byte {
	return [][]byte{preflightResponse(query, dns.RcodeNameError, nil, nil)}
}

func respondServfail(query []byte) [][]byte {
	return [][]byte{preflightResponse(query, dns.RcodeServerFailure, nil, nil)}
}

func respondRefused(query []byte) [][]byte {
	return [][]byte{preflightResponse(query, 5, nil, nil)} // REFUSED
}

func respondNoData(query []byte) [][]byte {
	return [][]byte{preflightResponse(query, dns.RcodeNoError, nil, nil)}
}

func respondTimeout(_ []byte) [][]byte { return nil }

var testPreflightOpts = preflightOptions{attempts: 2, timeout: 200 * time.Millisecond}

const testPreflightDomain = "ns.example.com"

func TestPreflightQueryShape(t *testing.T) {
	domain, err := dns.ParseName(testPreflightDomain)
	if err != nil {
		t.Fatal(err)
	}
	buf, id, err := buildDnsttPollQuery(domain)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := dns.MessageFromWireFormat(buf)
	if err != nil {
		t.Fatal(err)
	}
	if msg.ID != id {
		t.Errorf("ID = %d, want %d", msg.ID, id)
	}
	if msg.Flags&0x0100 == 0 {
		t.Error("RD not set")
	}
	if len(msg.Question) != 1 || msg.Question[0].Type != dns.RRTypeTXT {
		t.Fatalf("question = %+v, want one TXT", msg.Question)
	}
	// EDNS OPT 1232.
	foundOPT := false
	for _, rr := range msg.Additional {
		if rr.Type == dns.RRTypeOPT {
			foundOPT = true
			if rr.Class != 1232 {
				t.Errorf("EDNS size = %d, want 1232", rr.Class)
			}
		}
	}
	if !foundOPT {
		t.Error("no EDNS OPT record")
	}
	// QNAME = base32([ClientID:8][232][pad:8]) + domain.
	labels := msg.Question[0].Name
	if len(labels) != 1+len(domain) {
		t.Fatalf("labels = %d, want 1 data + %d domain", len(labels), len(domain))
	}
	for i, label := range domain {
		if !bytes.Equal(labels[1+i], label) {
			t.Errorf("domain label %d = %q, want %q", i, labels[1+i], label)
		}
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	decoded, err := enc.DecodeString(strings.ToUpper(string(labels[0])))
	if err != nil {
		t.Fatalf("base32 decode data label: %v", err)
	}
	if len(decoded) != 17 {
		t.Fatalf("decoded poll = %d bytes, want 17 (8+1+8)", len(decoded))
	}
	if decoded[8] != 232 {
		t.Errorf("padding prefix = %d, want 232 (224+8)", decoded[8])
	}
}

func TestPreflightClasses(t *testing.T) {
	cases := []struct {
		name         string
		responder    func([]byte) [][]byte
		wantClass    preflightClass
		wantAttempts int
	}{
		{"alive NOERROR TXT", respondAlive, preflightAlive, 1},
		{"wrong domain NXDOMAIN+SOA", respondWrongDomain, preflightWrongDomain, 1},
		{"server reject bare NXDOMAIN", respondBareNXDomain, preflightServerReject, 1},
		{"servfail retries, no fallback given", respondServfail, preflightServfail, 2},
		{"timeout retries, no fallback given", respondTimeout, preflightTimeout, 2},
		{"NOERROR no TXT inconclusive", respondNoData, preflightInconclusive, 2},
		{"REFUSED inconclusive", respondRefused, preflightInconclusive, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			primary := &fakeDial{responders: []func([]byte) [][]byte{tc.responder}}
			result := runDnsttPreflight(context.Background(), testPreflightDomain,
				primary.dial, nil, testPreflightOpts)
			if result.Class != tc.wantClass {
				t.Errorf("class = %s, want %s (err=%v)", result.Class, tc.wantClass, result.Err)
			}
			if result.Attempts != tc.wantAttempts {
				t.Errorf("attempts = %d, want %d", result.Attempts, tc.wantAttempts)
			}
			if result.ViaFallback {
				t.Error("ViaFallback set without fallbacks")
			}
			if strings.Contains(result.Message, testPreflightDomain) {
				t.Errorf("message leaks domain: %q", result.Message)
			}
			// Every attempt set a read deadline on the fake conn.
			for _, conn := range primary.conns {
				if conn.deadline.IsZero() {
					t.Error("preflight did not set a deadline")
				}
				if len(conn.queries) != 1 {
					t.Errorf("queries per conn = %d, want 1", len(conn.queries))
				}
			}
		})
	}
}

func TestPreflightWrongDomainMessageBanglaEnglish(t *testing.T) {
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondWrongDomain}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, nil, testPreflightOpts)
	if result.Class != preflightWrongDomain {
		t.Fatalf("class = %s, want wrong-domain", result.Class)
	}
	if !strings.Contains(result.Message, "ভুল NS ডোমেইন") {
		t.Errorf("message missing Bangla: %q", result.Message)
	}
	if !strings.Contains(result.Message, "Wrong NS domain") {
		t.Errorf("message missing English: %q", result.Message)
	}
}

func TestPreflightFallbackOnServfail(t *testing.T) {
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondServfail}}
	google := &fakeDial{responders: []func([]byte) [][]byte{respondAlive}}
	cloudflare := &fakeDial{responders: []func([]byte) [][]byte{respondAlive}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, []preflightDial{google.dial, cloudflare.dial}, testPreflightOpts)
	if result.Class != preflightAlive || !result.ViaFallback {
		t.Fatalf("result = %+v, want alive via fallback", result)
	}
	if result.Attempts != 3 {
		t.Errorf("attempts = %d, want 3 (2 primary + 1 fallback)", result.Attempts)
	}
	if cloudflare.calls != 0 {
		t.Errorf("cloudflare called %d times after google answered alive", cloudflare.calls)
	}
	if !strings.Contains(result.Message, "resolver") {
		t.Errorf("alive-via-fallback message must hint resolver problem: %q", result.Message)
	}
}

func TestPreflightFallbackOnTimeoutToSecondEndpoint(t *testing.T) {
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondTimeout}}
	google := &fakeDial{responders: []func([]byte) [][]byte{respondServfail}}
	cloudflare := &fakeDial{responders: []func([]byte) [][]byte{respondWrongDomain}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, []preflightDial{google.dial, cloudflare.dial}, testPreflightOpts)
	if result.Class != preflightWrongDomain || !result.ViaFallback {
		t.Fatalf("result = %+v, want wrong-domain via fallback", result)
	}
	if result.Attempts != 4 {
		t.Errorf("attempts = %d, want 4 (2 primary + 2 fallback)", result.Attempts)
	}
}

func TestPreflightFallbackAlsoFails(t *testing.T) {
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondServfail}}
	google := &fakeDial{responders: []func([]byte) [][]byte{respondServfail}}
	cloudflare := &fakeDial{responders: []func([]byte) [][]byte{respondTimeout}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, []preflightDial{google.dial, cloudflare.dial}, testPreflightOpts)
	if result.Class != preflightTimeout || !result.ViaFallback {
		t.Fatalf("result = %+v, want timeout via fallback", result)
	}
	if !strings.Contains(result.Message, "timeout") {
		t.Errorf("message missing timeout hint: %q", result.Message)
	}
}

func TestPreflightDefinitiveSkipsFallback(t *testing.T) {
	for _, responder := range []func([]byte) [][]byte{
		respondAlive, respondWrongDomain, respondBareNXDomain,
	} {
		primary := &fakeDial{responders: []func([]byte) [][]byte{responder}}
		fallback := &fakeDial{responders: []func([]byte) [][]byte{respondAlive}}
		result := runDnsttPreflight(context.Background(), testPreflightDomain,
			primary.dial, []preflightDial{fallback.dial}, testPreflightOpts)
		if fallback.calls != 0 {
			t.Errorf("class %s: fallback called %d times, want 0", result.Class, fallback.calls)
		}
	}
}

func TestPreflightSkipsMismatchedID(t *testing.T) {
	responder := func(query []byte) [][]byte {
		// Forged bare NXDOMAIN with a wrong ID first, then the
		// real NOERROR TXT answer.
		q, _ := dns.MessageFromWireFormat(query)
		forged := &dns.Message{
			ID: q.ID + 1, Flags: 0x8180 | dns.RcodeNameError, Question: q.Question,
		}
		forgedBuf, _ := forged.WireFormat()
		return append([][]byte{forgedBuf}, respondAlive(query)...)
	}
	primary := &fakeDial{responders: []func([]byte) [][]byte{responder}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, nil, testPreflightOpts)
	if result.Class != preflightAlive {
		t.Fatalf("class = %s, want alive (mismatched ID skipped)", result.Class)
	}
}

func TestPreflightDefaults(t *testing.T) {
	opts := preflightOptions{}.withDefaults()
	if opts.attempts != 2 || opts.timeout != 4*time.Second {
		t.Errorf("defaults = %+v, want 2 attempts / 4s", opts)
	}
	if len(preflightFallbackDoH) != 2 ||
		!strings.Contains(preflightFallbackDoH[0], "dns.google") ||
		!strings.Contains(preflightFallbackDoH[1], "cloudflare") {
		t.Errorf("fallback endpoints = %v, want google then cloudflare", preflightFallbackDoH)
	}
}
