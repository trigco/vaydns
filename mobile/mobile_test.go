package mobile

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const testKey = "66202ea88608386a234708d20d3d265ac54598b4e1131d87131028036b54fe39"

func TestParseConfigDefaults(t *testing.T) {
	cfg, err := parseConfig(fmt.Sprintf(
		`{"domain":"v.nitrogen.bond","publicKey":%q}`, testKey))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.transport != "udp" {
		t.Errorf("transport = %q, want udp", cfg.transport)
	}
	if cfg.resolvers[0].addr != "8.8.8.8:53" {
		t.Errorf("resolverAddr = %q, want 8.8.8.8:53", cfg.resolvers[0].addr)
	}
	if cfg.socksAddr != "127.0.0.1:1080" {
		t.Errorf("socksAddr = %q, want 127.0.0.1:1080", cfg.socksAddr)
	}
	if len(cfg.recordTypes) != 1 || cfg.recordTypes[0] != "txt" {
		t.Errorf("recordTypes = %v, want [txt]", cfg.recordTypes)
	}
	if cfg.connectTimeout != 20*time.Second {
		t.Errorf("connectTimeout = %v, want 20s", cfg.connectTimeout)
	}
}

func TestParseConfigNormalization(t *testing.T) {
	tests := []struct {
		name         string
		json         string
		wantResolver string
		wantTypes    string
		wantSocks    string
	}{
		{
			name:         "udp bare IP gets port 53",
			json:         `{"resolver":"1.1.1.1","transport":"udp"}`,
			wantResolver: "1.1.1.1:53",
		},
		{
			name:         "udp explicit port kept",
			json:         `{"resolver":"1.1.1.1:5353","transport":"UDP"}`,
			wantResolver: "1.1.1.1:5353",
		},
		{
			name:         "udp hostname",
			json:         `{"resolver":"dns.google","transport":"udp"}`,
			wantResolver: "dns.google:53",
		},
		{
			name:         "udp bare IPv6 bracketed",
			json:         `{"resolver":"2606:4700:4700::1111","transport":"udp"}`,
			wantResolver: "[2606:4700:4700::1111]:53",
		},
		{
			name:         "dot bare IP gets port 853",
			json:         `{"resolver":"1.1.1.1","transport":"dot"}`,
			wantResolver: "1.1.1.1:853",
		},
		{
			name:         "dot explicit port kept",
			json:         `{"resolver":"dns.google:8853","transport":"dot"}`,
			wantResolver: "dns.google:8853",
		},
		{
			name:         "doh bare IP",
			json:         `{"resolver":"1.1.1.1","transport":"doh"}`,
			wantResolver: "https://1.1.1.1/dns-query",
		},
		{
			name:         "doh bare hostname",
			json:         `{"resolver":"dns.google","transport":"doh"}`,
			wantResolver: "https://dns.google/dns-query",
		},
		{
			name:         "doh host with port",
			json:         `{"resolver":"dns.google:8443","transport":"doh"}`,
			wantResolver: "https://dns.google:8443/dns-query",
		},
		{
			name:         "doh full URL kept",
			json:         `{"resolver":"https://dns.google/dns-query","transport":"doh"}`,
			wantResolver: "https://dns.google/dns-query",
		},
		{
			name:         "doh URL without path gets dns-query",
			json:         `{"resolver":"https://dns.google","transport":"doh"}`,
			wantResolver: "https://dns.google/dns-query",
		},
		{
			name:         "doh schemeless host and path",
			json:         `{"resolver":"dns.google/dns-query","transport":"doh"}`,
			wantResolver: "https://dns.google/dns-query",
		},
		{
			name:         "record types lowercased and deduped in order",
			json:         `{"recordTypes":["TXT","null","Txt","HTTPS",""]}`,
			wantResolver: "8.8.8.8:53",
			wantTypes:    "txt,null,https",
		},
		{
			name:         "socks bare port means localhost",
			json:         `{"socksAddr":"1081"}`,
			wantResolver: "8.8.8.8:53",
			wantSocks:    "127.0.0.1:1081",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Inject the required domain/key into the test JSON object.
			jsonStr := `{"domain":"v.nitrogen.bond","publicKey":"` + testKey + `",` +
				strings.TrimPrefix(tc.json, "{")
			cfg, err := parseConfig(jsonStr)
			if err != nil {
				t.Fatalf("parseConfig(%s): %v", jsonStr, err)
			}
			if cfg.resolvers[0].addr != tc.wantResolver {
				t.Errorf("resolverAddr = %q, want %q", cfg.resolvers[0].addr, tc.wantResolver)
			}
			if tc.wantTypes != "" && strings.Join(cfg.recordTypes, ",") != tc.wantTypes {
				t.Errorf("recordTypes = %v, want %s", cfg.recordTypes, tc.wantTypes)
			}
			if tc.wantSocks != "" && cfg.socksAddr != tc.wantSocks {
				t.Errorf("socksAddr = %q, want %q", cfg.socksAddr, tc.wantSocks)
			}
		})
	}
}

func TestParseConfigErrors(t *testing.T) {
	base := `"domain":"v.nitrogen.bond","publicKey":"` + testKey + `"`
	tests := []struct {
		name string
		json string
	}{
		{"not json", `{`},
		{"missing domain", `{"publicKey":"` + testKey + `"}`},
		{"domain with scheme", `{"domain":"https://v.nitrogen.bond","publicKey":"` + testKey + `"}`},
		{"missing key", `{"domain":"v.nitrogen.bond"}`},
		{"bad key", `{"domain":"v.nitrogen.bond","publicKey":"xyz"}`},
		{"short key", `{"domain":"v.nitrogen.bond","publicKey":"abcd"}`},
		{"bad transport", `{` + base + `,"transport":"carrier-pigeon"}`},
		{"unknown record type", `{` + base + `,"recordTypes":["txt","bogus"]}`},
		{"udp resolver as URL", `{` + base + `,"transport":"udp","resolver":"https://dns.google/dns-query"}`},
		{"resolver bad port", `{` + base + `,"resolver":"8.8.8.8:99999"}`},
		{"negative timeout", `{` + base + `,"connectTimeoutSeconds":-5}`},
		{"huge timeout", `{` + base + `,"connectTimeoutSeconds":10000}`},
		{"bad socksAddr", `{` + base + `,"socksAddr":"not a port"}`},
		{"socksAddr bad port", `{` + base + `,"socksAddr":"127.0.0.1:99999"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseConfig(tc.json); err == nil {
				t.Errorf("parseConfig(%s) succeeded, want error", tc.json)
			}
		})
	}
}

func TestRecordTypesAndVersion(t *testing.T) {
	types := strings.Split(RecordTypes(), ",")
	if len(types) != 36 {
		t.Errorf("RecordTypes() has %d types, want 36: %s", len(types), RecordTypes())
	}
	for _, want := range []string{"txt", "null", "https", "openpgpkey"} {
		found := false
		for _, rt := range types {
			if rt == want {
				found = true
			}
		}
		if !found {
			t.Errorf("RecordTypes() missing %q", want)
		}
	}
	if Version() == "" {
		t.Error("Version() is empty")
	}
}

// recorder collects callback states for lifecycle tests.
type recorder struct {
	mu     sync.Mutex
	events []string // "state:recordType"
	notify chan string
}

func newRecorder() *recorder {
	return &recorder{notify: make(chan string, 64)}
}

func (r *recorder) OnState(state, message, recordType string) {
	event := state + ":" + recordType
	r.mu.Lock()
	r.events = append(r.events, event)
	r.mu.Unlock()
	r.notify <- event
}

func (r *recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

// waitFor blocks until an event with the given prefix arrives or the
// deadline passes, returning all events seen so far.
func (r *recorder) waitFor(t *testing.T, prefix string, timeout time.Duration) []string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		for _, e := range r.snapshot() {
			if strings.HasPrefix(e, prefix) {
				return r.snapshot()
			}
		}
		select {
		case <-r.notify:
		case <-deadline:
			t.Fatalf("timed out waiting for %q; events: %v", prefix, r.snapshot())
		}
	}
}

// unreachableConfig points at a UDP port where nothing answers, so no
// session can ever be established, with a short connect timeout.
func unreachableConfig(recordTypes string, timeoutSeconds float64) string {
	return fmt.Sprintf(`{
		"domain": "v.example.com",
		"publicKey": %q,
		"resolver": "127.0.0.1:9",
		"transport": "udp",
		"recordTypes": %s,
		"socksAddr": "127.0.0.1:0",
		"connectTimeoutSeconds": %v
	}`, testKey, recordTypes, timeoutSeconds)
}

func TestStartFailoverAllTypesFail(t *testing.T) {
	rec := newRecorder()
	if err := Start(unreachableConfig(`["txt","null"]`, 0.3), rec); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !IsRunning() {
		t.Error("IsRunning() = false right after Start")
	}
	if err := Start(unreachableConfig(`["txt"]`, 0.3), rec); err == nil {
		t.Error("second Start while running succeeded, want error")
	}

	events := rec.waitFor(t, StateError, 10*time.Second)
	want := []string{"connecting:txt", "error:"} // parallel probe: one connecting event
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Errorf("events = %v, want %v", events, want)
	}
	// The run goroutine clears the flag just after the error callback.
	deadline := time.Now().Add(2 * time.Second)
	for IsRunning() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if IsRunning() {
		t.Error("IsRunning() = true after error state")
	}

	// Stop after error reports disconnected once, then is a no-op.
	Stop()
	events = rec.snapshot()
	if last := events[len(events)-1]; last != "disconnected:" {
		t.Errorf("after Stop, last event = %q, want disconnected:", last)
	}
	Stop()
	if got := rec.snapshot(); len(got) != len(events) {
		t.Errorf("second Stop produced events: %v", got)
	}
}

func TestStopDuringConnecting(t *testing.T) {
	rec := newRecorder()
	// Long connect timeout: without prompt cancellation Stop would block
	// for the full handshake timeout.
	if err := Start(unreachableConfig(`["txt"]`, 30), rec); err != nil {
		t.Fatalf("Start: %v", err)
	}
	rec.waitFor(t, "connecting:txt", 5*time.Second)

	stopped := make(chan struct{})
	go func() {
		Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return within 5s during connecting")
	}
	if IsRunning() {
		t.Error("IsRunning() = true after Stop")
	}
	events := rec.snapshot()
	if last := events[len(events)-1]; last != "disconnected:" {
		t.Errorf("last event = %q, want disconnected: (all: %v)", last, events)
	}
	Stop() // idempotent
}

func TestStartInvalidConfigDoesNotRun(t *testing.T) {
	if err := Start(`{"domain":"v.example.com"}`, newRecorder()); err == nil {
		t.Fatal("Start with missing key succeeded, want error")
	}
	if IsRunning() {
		t.Error("IsRunning() = true after failed Start")
	}
}

func TestDNSWorkersConfig(t *testing.T) {
	// Auto (absent) keeps the proven total budget.
	cfg, err := parseConfig(fmt.Sprintf(
		`{"domain":"v.nitrogen.bond","publicKey":%q}`, testKey))
	if err != nil {
		t.Fatalf("parseConfig auto: %v", err)
	}
	if cfg.dnsWorkers != 0 || dnsWorkerBudget(cfg) != 100 {
		t.Errorf("auto dnsWorkers=%d budget=%d, want 0/100", cfg.dnsWorkers, dnsWorkerBudget(cfg))
	}
	if quicWorkers(cfg) != 128 {
		t.Errorf("auto quicWorkers=%d, want proven 128", quicWorkers(cfg))
	}
	// Manual budget passes through to legacy total and QUIC.
	cfg, err = parseConfig(fmt.Sprintf(
		`{"domain":"v.nitrogen.bond","publicKey":%q,"dnsWorkers":300}`, testKey))
	if err != nil {
		t.Fatalf("parseConfig 300: %v", err)
	}
	if dnsWorkerBudget(cfg) != 300 || quicWorkers(cfg) != 300 {
		t.Errorf("manual budget=%d quic=%d, want 300/300", dnsWorkerBudget(cfg), quicWorkers(cfg))
	}
	// Out-of-range values are rejected, never silently flooding.
	for _, bad := range []int{-1, 5, 1001} {
		if _, err := parseConfig(fmt.Sprintf(
			`{"domain":"v.nitrogen.bond","publicKey":%q,"dnsWorkers":%d}`, testKey, bad)); err == nil {
			t.Errorf("dnsWorkers=%d accepted, want error", bad)
		}
	}
}
