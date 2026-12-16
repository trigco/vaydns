package mobile

import (
	"github.com/net2share/vaydns/client"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func testCombo(record, resolver string) combo {
	return combo{recordType: record, resolver: resolverEntry{label: resolver}}
}

// seedThroughput drives recordBytes with synthetic timestamps so the EWMA
// settles near bps without sleeping.
func seedThroughput(s *pipeStats, bps float64, start time.Time) {
	s.recordBytes(0, 1, start) // prime the sampler
	// 20 one-second windows at the target rate.
	for i := 1; i <= 20; i++ {
		s.recordBytes(0, int(bps), start.Add(time.Duration(i)*time.Second))
	}
}

func pickCounts(t *testing.T, pool *sessionPool, n int) map[string]int {
	t.Helper()
	counts := make(map[string]int)
	for i := 0; i < n; i++ {
		info, ok := pool.pickSession(nil)
		if !ok {
			t.Fatal("pickSession returned no session")
		}
		counts[info.combo.String()]++
	}
	return counts
}

func TestPickPrefersFasterPipe(t *testing.T) {
	pool := newSessionPool(nil)
	pool.rng = rand.New(rand.NewSource(1))
	fast := testCombo("txt", "8.8.8.8")
	slow := testCombo("null", "1.1.1.1")
	pool.addWithLatency(fast, "127.0.0.1:1", 1400, 300*time.Millisecond)
	pool.addWithLatency(slow, "127.0.0.1:2", 1400, 300*time.Millisecond)
	now := time.Now()
	seedThroughput(pool.statsFor(fast), 500*1024, now.Add(-20*time.Second))
	seedThroughput(pool.statsFor(slow), 50*1024, now.Add(-20*time.Second))

	counts := pickCounts(t, pool, 4000)
	fastShare := float64(counts[fast.String()]) / 4000
	// 10x throughput, sqrt-compressed, plus 15% uniform exploration:
	// expect roughly 0.85*0.76 + 0.075 ≈ 0.72.
	if fastShare < 0.60 || fastShare > 0.85 {
		t.Errorf("fast pipe share = %.2f, want 0.60..0.85 (counts %v)", fastShare, counts)
	}
}

func TestExplorationFloorPreventsStarvation(t *testing.T) {
	pool := newSessionPool(nil)
	pool.rng = rand.New(rand.NewSource(2))
	fast := testCombo("txt", "8.8.8.8")
	dead := testCombo("a", "9.9.9.9")
	pool.addWithLatency(fast, "127.0.0.1:1", 1400, 100*time.Millisecond)
	pool.addWithLatency(dead, "127.0.0.1:2", 512, 5*time.Second)
	now := time.Now()
	seedThroughput(pool.statsFor(fast), 1024*1024, now.Add(-20*time.Second))
	// Dead pipe: near-zero throughput and repeated recent errors.
	seedThroughput(pool.statsFor(dead), 10, now.Add(-20*time.Second))
	for i := 0; i < 10; i++ {
		pool.statsFor(dead).recordError(now)
	}

	counts := pickCounts(t, pool, 4000)
	deadShare := float64(counts[dead.String()]) / 4000
	// Exploration floor alone gives ~0.15/2 = 7.5% of picks.
	if deadShare < 0.03 {
		t.Errorf("starved pipe share = %.3f, want >= 0.03 (counts %v)", deadShare, counts)
	}
	if deadShare > 0.20 {
		t.Errorf("dead pipe share = %.3f, want <= 0.20 (counts %v)", deadShare, counts)
	}
}

func TestEWMADecaysWhenIdle(t *testing.T) {
	s := &pipeStats{}
	start := time.Now()
	seedThroughput(s, 500*1024, start.Add(-20*time.Second))
	fresh := s.throughputAt(start)
	if fresh < 400*1024 {
		t.Fatalf("fresh throughput = %.0f B/s, want > 400KB/s", fresh)
	}
	// One tau (5s) idle: ~37% remains. Three tau: ~5%.
	oneTau := s.throughputAt(start.Add(throughputTau))
	if oneTau > fresh*0.5 || oneTau < fresh*0.25 {
		t.Errorf("throughput after 1 tau idle = %.0f, want ~37%% of %.0f", oneTau, fresh)
	}
	threeTau := s.throughputAt(start.Add(3 * throughputTau))
	if threeTau > fresh*0.1 {
		t.Errorf("throughput after 3 tau idle = %.0f, want < 10%% of %.0f", threeTau, fresh)
	}
}

func TestColdStartFairness(t *testing.T) {
	pool := newSessionPool(nil)
	pool.rng = rand.New(rand.NewSource(3))
	combos := []combo{
		testCombo("txt", "8.8.8.8"),
		testCombo("null", "1.1.1.1"),
		testCombo("caa", "9.9.9.9"),
		testCombo("https", "8.8.4.4"),
	}
	for i, c := range combos {
		// No latency, no byte samples: identical priors.
		pool.add(c, "127.0.0.1:"+string(rune('1'+i)), 1400)
	}
	counts := pickCounts(t, pool, 8000)
	for _, c := range combos {
		share := float64(counts[c.String()]) / 8000
		if share < 0.18 || share > 0.32 {
			t.Errorf("cold-start share for %s = %.2f, want ~0.25 (counts %v)", c, share, counts)
		}
	}
}

func TestPickSinglePipeAndEmpty(t *testing.T) {
	pool := newSessionPool(nil)
	if _, ok := pool.pick(); ok {
		t.Error("pick on empty pool returned ok")
	}
	only := testCombo("txt", "8.8.8.8")
	pool.add(only, "127.0.0.1:9", 1000)
	for i := 0; i < 100; i++ {
		addr, ok := pool.pick()
		if !ok || addr != "127.0.0.1:9" {
			t.Fatalf("single-pipe pick = %q, %v", addr, ok)
		}
	}
	pool.remove(only)
	if _, ok := pool.pick(); ok {
		t.Error("pick after remove returned ok")
	}
	// Stats survive remove/re-add (reconnect keeps history).
	pool.statsFor(only).recordError(time.Now())
	pool.add(only, "127.0.0.1:10", 1000)
	if got := pool.statsFor(only).snapshot(time.Now()).errors; got != 1 {
		t.Errorf("errors after reconnect = %d, want 1", got)
	}
}

func TestPickExcludesTried(t *testing.T) {
	pool := newSessionPool(nil)
	pool.rng = rand.New(rand.NewSource(4))
	a := testCombo("txt", "8.8.8.8")
	b := testCombo("null", "1.1.1.1")
	pool.add(a, "127.0.0.1:1", 1400)
	pool.add(b, "127.0.0.1:2", 1400)
	for i := 0; i < 50; i++ {
		info, ok := pool.pickSession(map[string]bool{a.String(): true})
		if !ok || info.combo.String() != b.String() {
			t.Fatalf("pickSession excluding a = %v, %v; want b", info.combo, ok)
		}
	}
	if _, ok := pool.pickSession(map[string]bool{a.String(): true, b.String(): true}); ok {
		t.Error("pickSession with all excluded returned ok")
	}
}

func TestFormatSession(t *testing.T) {
	c := testCombo("txt", "8.8.8.8")
	// No stats: exact legacy format.
	if got := formatSession(sessionInfo{combo: c, mtu: 1400}, time.Now()); got != "TXT via 8.8.8.8 MTU1400" {
		t.Errorf("legacy format = %q", got)
	}
	st := &pipeStats{}
	st.recordConnect(850 * time.Millisecond)
	now := time.Now()
	seedThroughput(st, 120*1024, now.Add(-20*time.Second))
	got := formatSession(sessionInfo{combo: c, mtu: 1400, stats: st}, now)
	if !strings.HasPrefix(got, "TXT via 8.8.8.8 MTU1400 850ms ") {
		t.Errorf("format with stats = %q, want latency suffix", got)
	}
	if !strings.HasSuffix(got, "KB/s") {
		t.Errorf("format with stats = %q, want throughput suffix", got)
	}
}

func TestActiveFlowPenaltySpreadsConcurrentFlows(t *testing.T) {
	now := time.Now()
	busy := &pipeStats{}
	busy.recordConnect(30 * time.Millisecond)
	seedThroughput(busy, 500*1024, now.Add(-20*time.Second))
	idle := &pipeStats{}
	idle.recordConnect(400 * time.Millisecond) // slow to connect, no samples yet

	if busy.weight(now) <= idle.weight(now) {
		t.Fatalf("idle busy pipe should outrank slow idle pipe: %.1f vs %.1f",
			busy.weight(now), idle.weight(now))
	}
	busy.flowStarted()
	busy.flowStarted()
	if busy.weight(now) >= idle.weight(now) {
		t.Errorf("pipe with 2 active flows should lose to idle pipe: %.1f vs %.1f",
			busy.weight(now), idle.weight(now))
	}
}

func TestSelectCombosDistinctAxes(t *testing.T) {
	resolvers := []resolverEntry{{label: "8.8.8.8"}, {label: "1.1.1.1"}, {label: "9.9.9.9"}, {label: "8.8.4.4"}}
	records := []string{"txt", "caa", "https", "svcb"}

	// 4x4 capped at 4: every pipe a distinct record AND distinct resolver.
	// (Regression: anti-diagonal order gave txt x3 + caa x1.)
	combos := selectCombos(records, resolvers, 4)
	if len(combos) != 4 {
		t.Fatalf("4x4 combos = %d, want 4", len(combos))
	}
	seenRec, seenRes := map[string]bool{}, map[string]bool{}
	for _, c := range combos {
		if seenRec[c.recordType] || seenRes[c.resolver.label] {
			t.Errorf("4x4 combo %s repeats an axis (combos %v)", c, combos)
		}
		seenRec[c.recordType] = true
		seenRes[c.resolver.label] = true
	}
	if combos[0].recordType != "txt" || combos[0].resolver.label != "8.8.8.8" {
		t.Errorf("first combo = %s, want favorite record + primary resolver", combos[0])
	}

	// 1x4 and 4x1 use all four of the long axis.
	if got := selectCombos(records[:1], resolvers, 4); len(got) != 4 {
		t.Errorf("1x4 combos = %v, want 4", got)
	}
	if got := selectCombos(records, resolvers[:1], 4); len(got) != 4 {
		t.Errorf("4x1 combos = %v, want 4", got)
	}
	// 2x2 fills the whole matrix, no duplicates.
	got := selectCombos(records[:2], resolvers[:2], 4)
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c.String()] {
			t.Errorf("2x2 duplicate combo %s", c)
		}
		seen[c.String()] = true
	}
	if len(got) != 4 {
		t.Errorf("2x2 combos = %v, want 4", got)
	}
	// 5 resolvers x 10 records still caps at 4 distinct-axis pipes.
	many := make([]string, 10)
	for i := range many {
		many[i] = records[i%len(records)] + string(rune('a'+i))
	}
	if got := selectCombos(many, append(resolvers, resolverEntry{label: "1.0.0.1"}), 4); len(got) != 4 {
		t.Errorf("10x5 combos = %v, want 4", got)
	}
}

func TestCountingConnBytesAndActiveFlows(t *testing.T) {
	pool := newSessionPool(nil)
	c := testCombo("txt", "8.8.8.8")
	pool.add(c, "127.0.0.1:1", 1400)
	st := pool.statsFor(c)
	st.flowStarted()
	snap := st.snapshot(time.Now())
	if snap.activeFlows != 1 {
		t.Fatalf("activeFlows = %d, want 1", snap.activeFlows)
	}
	st.recordBytes(100, 900, time.Now())
	snap = st.snapshot(time.Now())
	if snap.bytesUp != 100 || snap.bytesDown != 900 {
		t.Errorf("bytes up/down = %d/%d, want 100/900", snap.bytesUp, snap.bytesDown)
	}
	st.flowEnded()
	st.flowEnded() // must not go negative
	if got := st.snapshot(time.Now()).activeFlows; got != 0 {
		t.Errorf("activeFlows after end = %d, want 0", got)
	}
}

func TestSelectSessionsStripingMapping(t *testing.T) {
	resolvers := []resolverEntry{{label: "1.1.1.1"}, {label: "9.9.9.9"}, {label: "8.8.8.8"}, {label: "8.8.4.4"}}
	records := []string{"txt", "null", "caa", "https"}
	total := func(cs []combo) int {
		n := 0
		for _, c := range cs {
			n += len(c.resolverList())
		}
		return n
	}
	// Owner case: many records x 2 resolvers = 4 sessions, each
	// striped over both resolvers (was: 1 session, 1 record).
	got := selectSessions(records, resolvers[:2])
	if len(got) != 4 || total(got) != 8 {
		t.Fatalf("4x2 = %d sessions/%d transports, want 4/8: %v", len(got), total(got), got)
	}
	for i, c := range got {
		if c.recordType != records[i] || len(c.resolverList()) != 2 {
			t.Errorf("4x2 session %d = %s, want %s striped x2", i, c, records[i])
		}
	}
	// 4x4: 4 sessions x rotating pairs, total transports capped at 8,
	// every resolver used.
	got = selectSessions(records, resolvers)
	if len(got) != 4 || total(got) != 8 {
		t.Fatalf("4x4 = %d/%d, want 4/8", len(got), total(got))
	}
	seen := map[string]bool{}
	for _, c := range got {
		for _, r := range c.resolverList() {
			seen[r.label] = true
		}
	}
	if len(seen) != 4 {
		t.Errorf("4x4 resolvers used = %v, want all 4", seen)
	}
	// 2 records x 4 resolvers: 2 sessions, each striped x4.
	if got = selectSessions(records[:2], resolvers); len(got) != 2 || total(got) != 8 {
		t.Errorf("2x4 = %v, want 2 sessions x4", got)
	}
	// 3x3: 3 sessions, total <= 8.
	if got = selectSessions(records[:3], resolvers[:3]); len(got) != 3 || total(got) > 8 {
		t.Errorf("3x3 = %v total %d", got, total(got))
	}
	// 1 record x many resolvers: one striped session, capped at 4.
	many := append(append([]resolverEntry{}, resolvers...), resolverEntry{label: "9.9.9.10"}, resolverEntry{label: "1.0.0.1"})
	if got = selectSessions(records[:1], many); len(got) != 1 || len(got[0].resolverList()) != maxStripedTransports {
		t.Errorf("1x6 = %v, want 1 session x %d", got, maxStripedTransports)
	}
	if got = selectSessions(records[:1], resolvers); len(got) != 1 || len(got[0].resolverList()) != 4 {
		t.Errorf("1x4 = %v, want 1 session x 4", got)
	}
	// Many records x 1 resolver: legacy, one session per record.
	got = selectSessions(records, resolvers[:1])
	if len(got) != 4 {
		t.Fatalf("4x1 sessions = %d, want 4", len(got))
	}
	for _, c := range got {
		if len(c.resolverList()) != 1 {
			t.Errorf("4x1 session %s should be single-resolver", c)
		}
	}
	// 1x1 unchanged; striped status string.
	if got = selectSessions(records[:1], resolvers[:1]); len(got) != 1 || got[0].String() != "TXT via 1.1.1.1" {
		t.Errorf("1x1 = %v", got)
	}
	if got = selectSessions(records[:1], resolvers[:2]); got[0].String() != "TXT via 1.1.1.1+9.9.9.9" {
		t.Errorf("striped String = %q", got[0].String())
	}
	// Pacing budget split: aggregate stays at budget.
	if p := sessionPacing(config{}, 2, 4); p != 300 {
		t.Errorf("pacing 4 sessions = %v, want 300 (1200/4)", p)
	}
	if p := sessionPacing(config{}, 1, 4); p != 250 {
		t.Errorf("pacing single-resolver 4 sessions = %v, want 250", p)
	}
	if p := sessionPacing(config{sharedRps: -1}, 2, 4); p != 0 {
		t.Errorf("pacing disabled = %v, want 0", p)
	}
}

func TestMTULevelsFor(t *testing.T) {
	cases := []struct {
		cfg  int
		want []int
	}{
		{0, []int{1400, 1232, 1000, 512}}, // auto never starts at 1500
		{1500, []int{1500, 1400, 1232, 1000, 512}},
		{1400, []int{1400, 1232, 1000, 512}},
		{1000, []int{1000, 512}},
		{512, []int{512}},
		{1200, []int{1200, 1000, 512}},
	}
	for _, tc := range cases {
		got := mtuLevelsFor(tc.cfg)
		if len(got) != len(tc.want) {
			t.Errorf("mtuLevelsFor(%d) = %v, want %v", tc.cfg, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("mtuLevelsFor(%d) = %v, want %v", tc.cfg, got, tc.want)
				break
			}
		}
	}
}

func TestNoDataWatchdog(t *testing.T) {
	t0 := time.Now()
	stat := func(name string, q, poll, payload, trunc uint64) client.TransportStat {
		return client.TransportStat{Name: name, Queries: q, PollQueries: poll,
			RespPayloadBytes: payload, TruncatedResponses: trunc}
	}

	// Single local resolver, truncated bulk: step down quickly.
	wd := newNoDataWatchdog(t0)
	if r := wd.observe(t0.Add(time.Second), []client.TransportStat{stat("local:53", 50, 10, 1000, 0)}); r != "" {
		t.Errorf("early trunc sample triggered: %q", r)
	}
	if r := wd.observe(t0.Add(3*time.Second), []client.TransportStat{stat("local:53", 200, 20, 2000, 30)}); r != client.ReasonTruncated {
		t.Errorf("truncated verdict = %q, want truncated", r)
	}

	// Single resolver, payload never grows despite data queries.
	wd = newNoDataWatchdog(t0)
	wd.observe(t0.Add(time.Second), []client.TransportStat{stat("local:53", 30, 5, 500, 0)})
	if r := wd.observe(t0.Add(5*time.Second), []client.TransportStat{stat("local:53", 200, 20, 500, 0)}); r != "" {
		t.Errorf("no-data triggered inside grace: %q", r)
	}
	if r := wd.observe(t0.Add(12*time.Second), []client.TransportStat{stat("local:53", 400, 40, 500, 0)}); r != client.ReasonNoData {
		t.Errorf("no-data verdict = %q, want no-data", r)
	}

	// Idle tunnel: keepalive pongs keep payload growing, no trigger.
	wd = newNoDataWatchdog(t0)
	for i := 1; i <= 30; i++ {
		r := wd.observe(t0.Add(time.Duration(i)*time.Second),
			[]client.TransportStat{stat("local:53", uint64(i*3), uint64(i), uint64(500+i*40), 0)})
		if r != "" {
			t.Fatalf("idle keepalive triggered at %ds: %q", i, r)
		}
	}

	// Striped: dead local + working public must NOT step MTU down.
	wd = newNoDataWatchdog(t0)
	wd.observe(t0.Add(time.Second), []client.TransportStat{
		stat("local:53", 30, 5, 0, 0), stat("8.8.8.8:53", 30, 5, 5000, 0)})
	r := wd.observe(t0.Add(15*time.Second), []client.TransportStat{
		stat("local:53", 400, 40, 0, 50), stat("8.8.8.8:53", 400, 40, 500000, 0)})
	if r != "" {
		t.Errorf("mixed striped triggered step-down: %q", r)
	}

	// Striped all-local, all truncated: step down.
	wd = newNoDataWatchdog(t0)
	wd.observe(t0.Add(time.Second), []client.TransportStat{
		stat("local1:53", 30, 5, 100, 0), stat("local2:53", 30, 5, 100, 0)})
	r = wd.observe(t0.Add(4*time.Second), []client.TransportStat{
		stat("local1:53", 200, 20, 300, 40), stat("local2:53", 200, 20, 300, 25)})
	if r == "" {
		t.Error("all-truncated striped did not trigger")
	}
}

func TestNoDataWatchdogSparseTruncationNoTrigger(t *testing.T) {
	t0 := time.Now()
	wd := newNoDataWatchdog(t0)
	// One stray TC every ~20s on an otherwise flowing pipe: cumulative
	// count passes 5, windowed count never does.
	for i := 0; i <= 12; i++ {
		r := wd.observe(t0.Add(time.Duration(i*10)*time.Second),
			[]client.TransportStat{{Name: "8.8.8.8:53",
				Queries: uint64(100 + i*100), PollQueries: 10,
				RespPayloadBytes:   uint64(10000 + i*50000),
				TruncatedResponses: uint64(i / 2)}})
		if r != "" {
			t.Fatalf("sparse TC triggered at sample %d: %q", i, r)
		}
	}
}

func TestFormatSessionUnhealthyReason(t *testing.T) {
	c := testCombo("txt", "192.168.1.1")
	info := sessionInfo{combo: c, mtu: 1400, stats: &pipeStats{},
		transportStats: func() []client.TransportStat {
			return []client.TransportStat{{
				Name: "192.168.1.1:53", Healthy: false, Reason: client.ReasonNoData,
				Queries: 340, EmptyResponses: 210, TruncatedResponses: 12,
				MaxResponseBytes: 512,
			}}
		}}
	got := formatSession(info, time.Now())
	want := "(no-data q=340 empty=210 trunc=12 err=0 maxresp=512)"
	if !strings.Contains(got, want) {
		t.Errorf("formatSession = %q, want containing %q", got, want)
	}
}

func TestWatchdogTrickleStepDown(t *testing.T) {
	t0 := time.Now()
	stat := func(q, poll, payload uint64) client.TransportStat {
		return client.TransportStat{Name: "8.8.8.8:53", Queries: q, PollQueries: poll, RespPayloadBytes: payload}
	}
	// MTU 1500 fragment-drop: many data queries, trickle payload.
	wd := newNoDataWatchdog(t0)
	wd.mtu = 1500
	wd.observe(t0.Add(time.Second), []client.TransportStat{stat(50, 10, 2000)})
	if r := wd.observe(t0.Add(8*time.Second), []client.TransportStat{stat(400, 60, 8000)}); r != "trickle" {
		t.Errorf("trickle verdict = %q, want trickle", r)
	}
	// Healthy flow at 1500: no trigger.
	wd = newNoDataWatchdog(t0)
	wd.mtu = 1500
	wd.observe(t0.Add(time.Second), []client.TransportStat{stat(50, 10, 2000)})
	if r := wd.observe(t0.Add(8*time.Second), []client.TransportStat{stat(400, 60, 900000)}); r != "" {
		t.Errorf("healthy 1500 triggered: %q", r)
	}
	// Small MTU: trickle check disabled.
	wd = newNoDataWatchdog(t0)
	wd.mtu = 512
	wd.observe(t0.Add(time.Second), []client.TransportStat{stat(50, 10, 2000)})
	if r := wd.observe(t0.Add(8*time.Second), []client.TransportStat{stat(400, 60, 8000)}); r == "trickle" {
		t.Errorf("512 trickle should not fire")
	}
	// Idle at 1500: few data queries, no trigger.
	wd = newNoDataWatchdog(t0)
	wd.mtu = 1500
	wd.observe(t0.Add(time.Second), []client.TransportStat{stat(12, 10, 2000)})
	if r := wd.observe(t0.Add(8*time.Second), []client.TransportStat{stat(16, 12, 2200)}); r != "" {
		t.Errorf("idle 1500 triggered: %q", r)
	}
}

func TestResolverMTUMemory(t *testing.T) {
	c := combo{recordType: "txt", resolver: resolverEntry{label: "9.9.9.9", addr: "9.9.9.9:53"}}
	levels := mtuLevelsFor(1500)
	if got := rememberedMTULevel(c, levels); got != 0 {
		t.Fatalf("fresh level = %d, want 0", got)
	}
	rememberMTUFailed(c, 1500)
	rememberMTUFailed(c, 1400)
	if got := levels[rememberedMTULevel(c, levels)]; got != 1232 {
		t.Fatalf("after failures start MTU = %d, want 1232", got)
	}
	rememberMTUWorking(c, 1232)
	if got := levels[rememberedMTULevel(c, levels)]; got != 1232 {
		t.Fatalf("working start MTU = %d, want 1232", got)
	}
}
