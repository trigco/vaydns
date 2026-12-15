package mobile

import (
	"testing"

	"github.com/net2share/vaydns/client"
	"time"
)

// Regression: v0.8.3 ran one session per record type, so a record
// filtered by a local resolver never blocked the working ones. The
// striped single-session mapping tries only the favorite record;
// rotation must restore the escape hatch.
func TestComboRotatorRotatesPastDeadFavorite(t *testing.T) {
	r := newComboRotator([]string{"null", "txt", "cname"})
	now := time.Now()
	next, ok := r.markDeadAndNext("null", now)
	if !ok || next != "txt" {
		t.Fatalf("dead favorite should rotate to txt, got %q ok=%v", next, ok)
	}
	// txt dies too: cname next, null still in cooldown (no flap back).
	next, ok = r.markDeadAndNext("txt", now.Add(time.Second))
	if !ok || next != "cname" {
		t.Fatalf("want cname, got %q ok=%v", next, ok)
	}
	// All dead: no rotation until cooldown expires.
	if _, ok = r.markDeadAndNext("cname", now.Add(2*time.Second)); ok {
		t.Fatal("all records in cooldown must not rotate")
	}
	// After cooldown the favorite is probed again.
	next, ok = r.markDeadAndNext("cname", now.Add(deadRecordCooldown+time.Second))
	if !ok || next != "null" {
		t.Fatalf("after cooldown want null probe, got %q ok=%v", next, ok)
	}
}

func TestComboRotatorSingleRecord(t *testing.T) {
	r := newComboRotator([]string{"txt"})
	if _, ok := r.markDeadAndNext("txt", time.Now()); ok {
		t.Fatal("single record cannot rotate")
	}
}

func TestEffectiveSharedRPSDefaults(t *testing.T) {
	cases := []struct {
		cfg  config
		n    int
		want float64
	}{
		{config{}, 1, 1000},              // single: paced at carrier cap
		{config{}, 4, 1200},              // striped default unchanged
		{config{sharedRps: 500}, 1, 500}, // explicit wins
		{config{sharedRps: -1}, 1, 0},    // explicitly disabled
		{config{sharedRps: -1}, 4, 0},    // disabled striped too
		{config{rps: 300}, 1, 0},         // per-resolver pacing replaces
		{config{rps: 300, sharedRps: 900}, 2, 900},
	}
	for _, tc := range cases {
		if got := effectiveSharedRPS(tc.cfg, tc.n); got != tc.want {
			t.Errorf("cfg=%+v n=%d: got %v want %v", tc.cfg, tc.n, got, tc.want)
		}
	}
}

func TestPoolDeadRegistry(t *testing.T) {
	pool := newSessionPool(nil)
	c := combo{recordType: "null", resolver: resolverEntry{label: "192.168.1.1"}}
	pool.markDead(c, "no-data", time.Now())
	dead := pool.deadList()
	if len(dead) != 1 || dead[0].reason != "no-data" {
		t.Fatalf("dead list = %+v", dead)
	}
	snap := buildDiagnosticsDead(nil, dead, time.Now())
	if len(snap.Dead) != 1 || snap.Dead[0].Combo != c.String() {
		t.Fatalf("diagnostics dead = %+v", snap.Dead)
	}
	// Reconnecting clears the dead mark.
	pool.add(c, "127.0.0.1:1", 512)
	if len(pool.deadList()) != 0 {
		t.Fatal("add should clear dead mark")
	}
}

// Watchdog must fire at MTU 512 too (attempt no longer gates on
// mtu>512): simulated local resolver that handshakes then answers
// empty/error for this QTYPE.
func TestWatchdogFiresForDeadRecordType(t *testing.T) {
	start := time.Now()
	wd := newNoDataWatchdog(start)
	reason := ""
	for i := 1; i <= 10; i++ {
		now := start.Add(time.Duration(i) * time.Second)
		// Handshake payload only (500B), then empty/error answers:
		// queries grow, downstream payload never does.
		reason = wd.observe(now, []client.TransportStat{{
			Name: "192.168.1.1:53", Reason: client.ReasonEmptyResponses,
			Queries: uint64(i * 10), PollQueries: uint64(i * 2),
			Responses: uint64(i * 8), EmptyResponses: uint64(i * 8),
			ErrorResponses: uint64(i), RespPayloadBytes: 500, MaxResponseBytes: 512,
		}})
	}
	if reason == "" {
		t.Fatal("watchdog never fired for connect-but-no-data combo")
	}
}
