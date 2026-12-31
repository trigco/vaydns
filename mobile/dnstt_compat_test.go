package mobile

import (
	"errors"
	"strings"
	"testing"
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
	want := []int{1232, 1000, 512}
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
