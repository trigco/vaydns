package mobile

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
)

const compatBase = `"domain":"ns.example.com","publicKey":"` +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"`

func TestParseConfigDnsttCompatForcesSlowDnsShape(t *testing.T) {
	cfg, err := parseConfig(`{` + compatBase + `,"dnsttCompat":true,` +
		`"recordTypes":["null","caa"],"resolvers":["8.8.8.8","1.1.1.1"],` +
		`"mtu":1400,"bufferSizeKB":4096,"dnsWorkers":300,` +
		`"smartTransport":true,"quicTransport":true,"transport":"doh"}`)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if !cfg.dnsttCompat {
		t.Fatal("dnsttCompat not parsed")
	}
	if len(cfg.recordTypes) != 1 || cfg.recordTypes[0] != "txt" {
		t.Errorf("recordTypes = %v, want [txt]", cfg.recordTypes)
	}
	if len(cfg.resolvers) != 1 || cfg.resolvers[0].label != "8.8.8.8" {
		t.Errorf("resolvers = %v, want single 8.8.8.8", cfg.resolvers)
	}
	if cfg.mtu != 0 || cfg.bufferSizeKB != 0 || cfg.dnsWorkers != 0 {
		t.Errorf("inherited tuning kept: mtu=%d buffer=%d workers=%d",
			cfg.mtu, cfg.bufferSizeKB, cfg.dnsWorkers)
	}
	if cfg.smartTransport || cfg.quicTransport {
		t.Error("smart/quic must be off in compat mode")
	}
	if cfg.transport != "doh" {
		t.Errorf("transport = %q, want doh preserved", cfg.transport)
	}
}

func TestParseConfigNoCompatByDefault(t *testing.T) {
	cfg, err := parseConfig(`{` + compatBase + `,"recordTypes":["null"]}`)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.dnsttCompat {
		t.Fatal("dnsttCompat must default false (proven Nitrogen path)")
	}
	if len(cfg.recordTypes) != 1 || cfg.recordTypes[0] != "null" {
		t.Errorf("recordTypes = %v, want [null] untouched", cfg.recordTypes)
	}
}

func TestServerForAttemptSetsDnsttCompat(t *testing.T) {
	cfg, err := parseConfig(`{` + compatBase + `,"dnsttCompat":true}`)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	server, err := serverForAttempt(cfg, combo{recordType: "txt"})
	if err != nil {
		t.Fatalf("serverForAttempt: %v", err)
	}
	if !server.DnsttCompat {
		t.Fatal("server.DnsttCompat not set — provider dnstt will NXDOMAIN")
	}
	if server.RecordType != "txt" {
		t.Errorf("RecordType = %q, want txt", server.RecordType)
	}
}

func TestMtuLevelsForConfigCompatEdnsLadder(t *testing.T) {
	got := mtuLevelsForConfig(config{dnsttCompat: true, mtu: 1400})
	// Single stock EDNS 4096 level; below-1232 levels FORMERR.
	want := []int{4096}
	if len(got) != len(want) {
		t.Fatalf("levels = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("levels = %v, want %v", got, want)
		}
	}
}

func TestAttemptErrorSummaryPerCombo(t *testing.T) {
	resetAttemptErrors()
	defer resetAttemptErrors()
	recordAttemptError(
		combo{recordType: "txt", resolver: resolverEntry{label: "8.8.8.8"}},
		errors.New("noise handshake: timeout"),
	)
	summary := attemptErrorSummary()
	if !strings.Contains(summary, "TXT") ||
		!strings.Contains(summary, "8.8.8.8") ||
		!strings.Contains(summary, "noise handshake") {
		t.Errorf("summary = %q, want combo + stage error", summary)
	}
	if strings.Contains(summary, "example.com") {
		t.Errorf("summary leaks domain: %q", summary)
	}
}

func TestCompatUDPParams(t *testing.T) {
	if compatUDPTimeout != 5*time.Second {
		t.Errorf("compatUDPTimeout = %v, want 5s", compatUDPTimeout)
	}
	if compatUDPWorkersCap != 64 {
		t.Errorf("compatUDPWorkersCap = %d, want 64", compatUDPWorkersCap)
	}
	for in, want := range map[int]int{8: 8, 32: 32, 64: 64, 100: 64, 300: 64} {
		if got := compatWorkers(in); got != want {
			t.Errorf("compatWorkers(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestShouldFastFailNXDomainOnlyWithZeroNoError(t *testing.T) {
	flood := client.ForgedStats{Total: 40, NXDOMAIN: 40}
	if !shouldFastFailNXDomain(flood, 0, 5*time.Second) {
		t.Error("NXDOMAIN flood with zero NOERROR must fast-fail")
	}
	if shouldFastFailNXDomain(flood, 1, 5*time.Second) {
		t.Error("one NOERROR proves names accepted; must not fast-fail")
	}
	if shouldFastFailNXDomain(flood, 0, 2*time.Second) {
		t.Error("must not fast-fail inside the 4s grace")
	}
	mixed := client.ForgedStats{Total: 40, NXDOMAIN: 20, SERVFAIL: 20}
	if shouldFastFailNXDomain(mixed, 0, 5*time.Second) {
		t.Error("NXDOMAIN minority must not fast-fail")
	}
	small := client.ForgedStats{Total: 10, NXDOMAIN: 10}
	if shouldFastFailNXDomain(small, 0, 5*time.Second) {
		t.Error("below flood threshold must not fast-fail")
	}
}

func TestAttemptDiagnosticsFields(t *testing.T) {
	diag := attemptDiagnostics(
		client.ForgedStats{Total: 40, NXDOMAIN: 30, SERVFAIL: 9, Other: 1},
		client.ResponseStats{
			Responses: 12, NoErrorResponses: 12, EmptyResponses: 10,
			TruncatedResponses: 3, MaxResponseBytes: 1232,
		},
	)
	for _, want := range []string{
		"responses=12", "noerror=12", "empty=10", "truncated=3",
		"maxRespBytes=1232", "nxdomain=30", "servfail=9",
	} {
		if !strings.Contains(diag, want) {
			t.Errorf("diag %q missing %q", diag, want)
		}
	}
}
