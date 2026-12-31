package mobile

import (
	"context"
	"strings"
	"testing"

	"github.com/net2share/vaydns/dns"
)

// SlowDNS fix slice: FORMERR is stock dnstt-server's EDNS-minimum
// rejection (default -mtu 1232 as seen by the authoritative
// server), not an inconclusive answer. Before this, a resolver
// clamping EDNS below 1232 produced class=inconclusive, no DoH
// fallback diagnosis, and a generic hint — the exact failure was
// invisible in status and logs.

func respondFormerr(query []byte) [][]byte {
	return [][]byte{preflightResponse(query, dns.RcodeFormatError, nil, nil)}
}

// respondAliveOnlyAtStockEDNS mimics a clamping resolver in front
// of a stock dnstt-server: FORMERR below EDNS 4096, NOERROR empty
// TXT at the stock dnstt-client size.
func respondAliveOnlyAtStockEDNS(query []byte) [][]byte {
	q, err := dns.MessageFromWireFormat(query)
	if err != nil {
		panic(err)
	}
	for _, rr := range q.Additional {
		if rr.Type == dns.RRTypeOPT && int(rr.Class) >= preflightEDNSStockSize {
			return respondAlive(query)
		}
	}
	return respondFormerr(query)
}

func TestPreflightStockEDNSSize(t *testing.T) {
	// Stock dnstt-client advertises EDNS 4096 on every query.
	if preflightEDNSStockSize != 4096 {
		t.Errorf("preflightEDNSStockSize = %d, want 4096 (stock dnstt)", preflightEDNSStockSize)
	}
	domain, err := dns.ParseName(testPreflightDomain)
	if err != nil {
		t.Fatal(err)
	}
	buf, _, err := buildDnsttPollQueryEDNS(domain, preflightEDNSStockSize)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := dns.MessageFromWireFormat(buf)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rr := range msg.Additional {
		if rr.Type == dns.RRTypeOPT {
			found = true
			if int(rr.Class) != 4096 {
				t.Errorf("OPT class = %d, want 4096", rr.Class)
			}
		}
	}
	if !found {
		t.Error("no EDNS OPT record in 4096 poll query")
	}
}

func TestPreflightFormerrClassifiedNotInconclusive(t *testing.T) {
	resp := &dns.Message{Flags: 0x8180 | dns.RcodeFormatError}
	if got := classifyPreflightResponse(resp); got != preflightFormerr {
		t.Errorf("classify FORMERR = %s, want %s", got, preflightFormerr)
	}
	if preflightFormerr.definitive() {
		t.Error("formerr must not be definitive: 4096 retry + DoH fallback still run")
	}
}

func TestPreflightFormerrAliveAt4096IsEdnsClamp(t *testing.T) {
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondAliveOnlyAtStockEDNS}}
	fallback := &fakeDial{responders: []func([]byte) [][]byte{respondAlive}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, []preflightDial{fallback.dial}, testPreflightOpts)
	if result.Class != preflightEdnsClamp {
		t.Fatalf("class = %s, want edns-clamp (err=%v)", result.Class, result.Err)
	}
	if !result.EDNS4096Only {
		t.Error("EDNS4096Only not set")
	}
	if result.Attempts != 3 {
		t.Errorf("attempts = %d, want 3 (2x EDNS1232 FORMERR + 1x EDNS4096 alive)", result.Attempts)
	}
	if fallback.calls != 0 {
		t.Errorf("fallback called %d times, want 0 (primary already proved clamp)", fallback.calls)
	}
	for _, want := range []string{"FORMERR", "4096", "1232", "resolver"} {
		if !strings.Contains(result.Message, want) {
			t.Errorf("message %q missing %q", result.Message, want)
		}
	}
	if strings.Contains(result.Message, testPreflightDomain) {
		t.Errorf("message leaks domain: %q", result.Message)
	}
}

func TestPreflightFormerrFallbackAliveBlamesResolverClamp(t *testing.T) {
	// Resolver clamps regardless of advertised size; DoH fallback
	// (which forwards its own large EDNS) proves the server alive.
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondFormerr}}
	fallback := &fakeDial{responders: []func([]byte) [][]byte{respondAlive}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, []preflightDial{fallback.dial}, testPreflightOpts)
	if result.Class != preflightAlive || !result.ViaFallback {
		t.Fatalf("result = %+v, want alive via fallback", result)
	}
	if result.Attempts != 4 {
		t.Errorf("attempts = %d, want 4 (2 primary + 1 stock-EDNS retry + 1 fallback)", result.Attempts)
	}
	for _, want := range []string{"FORMERR", "EDNS", "DoH"} {
		if !strings.Contains(result.Message, want) {
			t.Errorf("message %q missing %q", result.Message, want)
		}
	}
}

func TestPreflightFormerrEverywhereStaysFormerr(t *testing.T) {
	primary := &fakeDial{responders: []func([]byte) [][]byte{respondFormerr}}
	fallback := &fakeDial{responders: []func([]byte) [][]byte{respondFormerr}}
	result := runDnsttPreflight(context.Background(), testPreflightDomain,
		primary.dial, []preflightDial{fallback.dial}, testPreflightOpts)
	if result.Class != preflightFormerr {
		t.Fatalf("class = %s, want formerr-edns", result.Class)
	}
	if result.Rcode != int(dns.RcodeFormatError) {
		t.Errorf("rcode = %d, want FORMERR (1)", result.Rcode)
	}
	if !strings.Contains(result.Message, "FORMERR") ||
		!strings.Contains(result.Message, "1232") {
		t.Errorf("message %q must name FORMERR + the 1232 minimum", result.Message)
	}
}
