package mobile

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/net2share/vaydns/client"
	log "github.com/sirupsen/logrus"
	"io"
	"math"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Multi-session pool: several record-type x resolver combinations run as
// simultaneous tunnel sessions, each with its own local SOCKS endpoint on
// an ephemeral port. A small SOCKS5 balancer on the public socksAddr
// distributes connections round-robin across the live sessions, so
// selecting 2 records x 2 resolvers really uses all four at once instead
// of racing to a single winner.
//
// The balancer also answers UDP ASSOCIATE for DNS (port 53) by relaying
// the query over TCP through a tunnel session. The tunnel itself is
// TCP-only, so without this, device DNS (and therefore browsing in VPN
// mode) fails even though TCP apps work.

const maxSessions = 4

type sessionInfo struct {
	combo combo
	addr  string
	mtu   int // working MTU level for this pipe (512/1000/1232/1400)
	stats *pipeStats
	// transportStats, when set, returns live per-resolver striping
	// stats for status display (nil for single-resolver sessions).
	transportStats func() []client.TransportStat
}

// pipeStats tracks one pipe (record type x resolver) across reconnects so
// pick() can prefer pipes that actually move bytes, and so the status
// string can show per-pipe latency/throughput (HANDOVER Phase 1, and the
// diagnostic prerequisite for the §8.3 aggregation cap: with these numbers
// we can tell a slow pipe from a shared carrier/resolver rate cap).
type pipeStats struct {
	bytesUp   atomic.Uint64
	bytesDown atomic.Uint64
	picks     atomic.Uint64

	mu             sync.Mutex
	connectLatency time.Duration // EWMA of attempt->session-established
	attempts       int
	errors         int
	retries        int
	activeFlows    int
	ewmaBps        float64 // EWMA payload throughput, bytes/sec, up+down
	lastSample     time.Time
	lastSampleByte uint64
	lastActivity   time.Time
	errEWMA        float64 // decaying recent-error score
	lastError      time.Time
}

const (
	// Throughput EWMA time constant: long enough to smooth DNS burstiness,
	// short enough to follow a pipe going bad within a download.
	throughputTau = 2 * time.Second
	// Recent errors stop penalizing a pipe after about a minute.
	errorTau = 60 * time.Second
	// Exploration floor: this share of picks is uniform across live pipes,
	// so a pipe whose stats went stale (or that was unlucky early) keeps
	// getting flows and can prove itself again. Prevents starvation and
	// the oscillation of pure best-pipe selection.
	exploreEpsilon = 0.15
	// Prior throughput assumed for a pipe with no byte samples yet, scaled
	// down by connect latency. Keeps cold start close to round-robin.
	priorBps = 64 * 1024
)

func (s *pipeStats) recordConnect(latency time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if latency > 0 {
		if s.connectLatency == 0 {
			s.connectLatency = latency
		} else {
			s.connectLatency = (3*s.connectLatency + latency) / 4
		}
	}
}

func (s *pipeStats) recordAttempt(retry bool) {
	s.mu.Lock()
	s.attempts++
	if retry {
		s.retries++
	}
	s.mu.Unlock()
}

func (s *pipeStats) recordError(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errors++
	s.errEWMA = s.errScoreAt(now) + 1
	s.lastError = now
}

// errScoreAt decays the recent-error score to now. Caller holds s.mu.
func (s *pipeStats) errScoreAt(now time.Time) float64 {
	if s.lastError.IsZero() {
		return 0
	}
	return s.errEWMA * math.Exp(-float64(now.Sub(s.lastError))/float64(errorTau))
}

func (s *pipeStats) recordBytes(up, down int, now time.Time) {
	if up > 0 {
		s.bytesUp.Add(uint64(up))
	}
	if down > 0 {
		s.bytesDown.Add(uint64(down))
	}
	total := s.bytesUp.Load() + s.bytesDown.Load()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastActivity = now
	if s.lastSample.IsZero() {
		s.lastSample = now
		s.lastSampleByte = total
		return
	}
	dt := now.Sub(s.lastSample)
	if dt < 100*time.Millisecond {
		return // too short to sample; bytes accumulate into the next window
	}
	instant := float64(total-s.lastSampleByte) / dt.Seconds()
	alpha := 1 - math.Exp(-float64(dt)/float64(throughputTau))
	if s.ewmaBps == 0 {
		s.ewmaBps = instant
	} else {
		s.ewmaBps += alpha * (instant - s.ewmaBps)
	}
	s.lastSample = now
	s.lastSampleByte = total
}

// throughputAt returns the EWMA throughput decayed for idle time, so a pipe
// that was fast minutes ago does not keep winning picks on stale stats.
func (s *pipeStats) throughputAt(now time.Time) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastActivity.IsZero() {
		return 0
	}
	bps := s.ewmaBps * math.Exp(-float64(now.Sub(s.lastActivity))/float64(throughputTau))
	// Bytes since the last EWMA sample count immediately, so a
	// pipe that just started moving does not read 0.
	if !s.lastSample.IsZero() {
		total := s.bytesUp.Load() + s.bytesDown.Load()
		if total > s.lastSampleByte {
			if dt := now.Sub(s.lastSample).Seconds(); dt >= 0.1 {
				if instant := float64(total-s.lastSampleByte) / dt; instant > bps {
					bps = instant
				}
			}
		}
	}
	return bps
}

// weight is the selection weight for pick(): sqrt of effective throughput
// (compresses ratios, so 10x throughput earns ~3x the flows, not all of
// them), discounted by connect latency, recent errors, and flows already
// running on the pipe (spreads concurrent flows instead of stacking them).
func (s *pipeStats) weight(now time.Time) float64 {
	bps := s.throughputAt(now)
	s.mu.Lock()
	latency := s.connectLatency
	active := s.activeFlows
	errScore := s.errScoreAt(now)
	s.mu.Unlock()
	if bps <= 0 {
		bps = priorBps
		if latency > 0 {
			bps *= float64(200*time.Millisecond) / float64(200*time.Millisecond+latency)
		}
	}
	w := math.Sqrt(bps)
	if latency > 0 {
		w /= 1 + latency.Seconds()
	}
	w /= 1 + 0.5*errScore
	// Quadratic active-flow penalty: a pipe already carrying flows has an
	// inflated throughput EWMA (it is the only one moving bytes), so a
	// linear penalty still stacks every concurrent flow onto it and the
	// aggregate caps at that one pipe (observed live: 4 flows, all on the
	// fast pipe, aggregate below single-flow). Squared, the 3rd-4th flow
	// spills to an idle pipe.
	w /= float64(1+active) * float64(1+active)
	if w <= 0 || math.IsNaN(w) {
		return 1
	}
	return w
}

type pipeSnapshot struct {
	connectLatency time.Duration
	throughputBps  float64
	bytesUp        uint64
	bytesDown      uint64
	attempts       int
	errors         int
	retries        int
	activeFlows    int
}

func (s *pipeStats) snapshot(now time.Time) pipeSnapshot {
	s.mu.Lock()
	snap := pipeSnapshot{
		connectLatency: s.connectLatency,
		attempts:       s.attempts,
		errors:         s.errors,
		retries:        s.retries,
		activeFlows:    s.activeFlows,
	}
	s.mu.Unlock()
	snap.throughputBps = s.throughputAt(now)
	snap.bytesUp = s.bytesUp.Load()
	snap.bytesDown = s.bytesDown.Load()
	return snap
}

func (s *pipeStats) flowStarted() {
	s.mu.Lock()
	s.activeFlows++
	s.mu.Unlock()
}

func (s *pipeStats) flowEnded() {
	s.mu.Lock()
	if s.activeFlows > 0 {
		s.activeFlows--
	}
	s.mu.Unlock()
}

// formatSession renders one pipe for the connected status string, e.g.
// "TXT via 8.8.8.8 MTU1400 850ms 120KB/s". The prefix is unchanged from
// before stats existed; latency/throughput are appended only when known.
// The app displays the message verbatim, so this stays backward-compatible.
func formatSession(info sessionInfo, now time.Time) string {
	s := fmt.Sprintf("%s MTU%d", info.combo.String(), info.mtu)
	if info.stats == nil {
		return s
	}
	snap := info.stats.snapshot(now)
	if snap.connectLatency > 0 {
		s += fmt.Sprintf(" %dms", snap.connectLatency.Milliseconds())
	}
	if snap.throughputBps > 0 {
		s += " " + formatRate(snap.throughputBps)
	}
	if info.transportStats != nil {
		if ts := info.transportStats(); len(ts) > 1 || (len(ts) == 1 && !ts[0].Healthy) {
			parts := make([]string, len(ts))
			for i, t := range ts {
				parts[i] = t.Name + ":" + formatRate(t.DownBps)
				if !t.Healthy && t.Reason != "" {
					// Name the failure with its counters, e.g.
					// 192.168.1.1:53:0B/s(no-data q=340 empty=210
					// trunc=12 err=0 maxresp=512) — enough for the
					// owner to report exactly how a local resolver
					// breaks (truncation vs QTYPE filtering vs
					// empty answers) without logcat.
					parts[i] += fmt.Sprintf("(%s q=%d empty=%d trunc=%d err=%d maxresp=%d)",
						t.Reason, t.Queries, t.EmptyResponses,
						t.TruncatedResponses, t.ErrorResponses, t.MaxResponseBytes)
				}
			}
			s += " [" + strings.Join(parts, " ") + "]"
		}
	}
	return s
}

func formatRate(bps float64) string {
	switch {
	case bps >= 1024*1024:
		return fmt.Sprintf("%.1fMB/s", bps/(1024*1024))
	case bps >= 1024:
		return fmt.Sprintf("%.0fKB/s", bps/1024)
	default:
		return fmt.Sprintf("%.0fB/s", bps)
	}
}

// deadCombo records a combo proven dead (handshake ok, no downstream
// payload at the lowest MTU, or no connect across the MTU ladder) so
// diagnostics/logs/status can name it after the session is torn down.
type deadCombo struct {
	combo  string
	reason string
	at     time.Time
}

type sessionPool struct {
	mu       sync.Mutex
	sessions map[string]sessionInfo
	stats    map[string]*pipeStats // survives remove/re-add (reconnects)
	dead     map[string]deadCombo
	rng      *rand.Rand
	onChange func([]sessionInfo)
}

func (p *sessionPool) markDead(c combo, reason string, now time.Time) {
	p.mu.Lock()
	if p.dead == nil {
		p.dead = make(map[string]deadCombo)
	}
	p.dead[c.String()] = deadCombo{combo: c.String(), reason: reason, at: now}
	p.mu.Unlock()
	log.Warnf("combo dead: %s (%s)", c, reason)
}

func (p *sessionPool) deadList() []deadCombo {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]deadCombo, 0, len(p.dead))
	for _, d := range p.dead {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].combo < out[j].combo })
	return out
}

func newSessionPool(onChange func([]sessionInfo)) *sessionPool {
	return &sessionPool{
		sessions: make(map[string]sessionInfo),
		stats:    make(map[string]*pipeStats),
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
		onChange: onChange,
	}
}

// statsFor returns the persistent stats for a combo, creating them on
// first use. Safe to call before the pipe first connects.
func (p *sessionPool) statsFor(c combo) *pipeStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statsForLocked(c)
}

func (p *sessionPool) statsForLocked(c combo) *pipeStats {
	st, ok := p.stats[c.String()]
	if !ok {
		st = &pipeStats{}
		p.stats[c.String()] = st
	}
	return st
}

func (p *sessionPool) add(c combo, addr string, mtu int) {
	p.addWithLatency(c, addr, mtu, 0)
}

func (p *sessionPool) addWithLatency(c combo, addr string, mtu int, latency time.Duration) {
	p.addSession(c, addr, mtu, latency, nil)
}

func (p *sessionPool) addSession(c combo, addr string, mtu int, latency time.Duration, transportStats func() []client.TransportStat) {
	st := p.statsFor(c)
	if latency > 0 {
		st.recordConnect(latency)
	}
	p.mu.Lock()
	delete(p.dead, c.String())
	p.sessions[c.String()] = sessionInfo{combo: c, addr: addr, mtu: mtu, stats: st, transportStats: transportStats}
	list := p.listLocked()
	p.mu.Unlock()
	if p.onChange != nil {
		p.onChange(list)
	}
}

func (p *sessionPool) remove(c combo) {
	p.mu.Lock()
	if _, ok := p.sessions[c.String()]; !ok {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, c.String())
	list := p.listLocked()
	p.mu.Unlock()
	if p.onChange != nil {
		p.onChange(list)
	}
}

func (p *sessionPool) listLocked() []sessionInfo {
	list := make([]sessionInfo, 0, len(p.sessions))
	for _, info := range p.sessions {
		list = append(list, info)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].combo.String() < list[j].combo.String() })
	return list
}

func (p *sessionPool) all() []sessionInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.listLocked()
}

func (p *sessionPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sessions)
}

// pick returns a live session SOCKS address, score-weighted (see
// pipeStats.weight) with a uniform exploration floor.
func (p *sessionPool) pick() (string, bool) {
	info, ok := p.pickSession(nil)
	return info.addr, ok
}

// pickSession chooses a live pipe, optionally excluding combos already
// tried for this flow. Cold start (no byte samples) weights pipes by a
// latency-scaled prior, which is close to round-robin fairness; the
// epsilon-uniform share guarantees every live pipe keeps receiving flows.
func (p *sessionPool) pickSession(exclude map[string]bool) (sessionInfo, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.listLocked()
	candidates := list[:0]
	for _, info := range list {
		if !exclude[info.combo.String()] {
			candidates = append(candidates, info)
		}
	}
	if len(candidates) == 0 {
		return sessionInfo{}, false
	}
	now := time.Now()
	var chosen sessionInfo
	if len(candidates) == 1 || p.rng.Float64() < exploreEpsilon {
		chosen = candidates[p.rng.Intn(len(candidates))]
	} else {
		weights := make([]float64, len(candidates))
		total := 0.0
		for i, info := range candidates {
			w := 1.0
			if info.stats != nil {
				w = info.stats.weight(now)
			}
			weights[i] = w
			total += w
		}
		r := p.rng.Float64() * total
		chosen = candidates[len(candidates)-1]
		for i, w := range weights {
			r -= w
			if r < 0 {
				chosen = candidates[i]
				break
			}
		}
	}
	if chosen.stats != nil {
		chosen.stats.picks.Add(1)
	}
	return chosen, true
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

// errMTUStepDown is returned by attempt when a session connected but
// downstream data does not flow (or answers arrive truncated): the
// handshake's small packets pass a local resolver that caps/filters
// bulk responses, so connect success alone must not pin the MTU level.
// sessionWorker reacts by retrying at the next lower level.
var errMTUStepDown = errors.New("connected but no downstream data")

// mtuLevels are tried in order in adaptive mode. Auto starts at the
// proven 1400, NOT 1500: v0.8.26 auto-1500 passed the handshake
// (small packets) but bulk responses fragmented and the carrier
// dropped the fragments, leaving a connected trickle (~100 B/s,
// nothing loaded). 1500 stays available as a manual cap, guarded
// by the trickle watchdog below which steps down on proven stall.
var mtuLevels = []int{1400, 1232, 1000, 512}

// mtuLadderAll includes manual-only 1500 for fixed-cap ladders.
var mtuLadderAll = []int{1500, 1400, 1232, 1000, 512}

// mtuLevelsFor returns the step-down ladder for a config MTU. A fixed
// MTU is a cap, not a pin: levels at or below it remain available for
// no-data/truncation step-down (previously a fixed 1400 could never
// escape a truncating local resolver).
// mtuLevelsForConfig returns the MTU ladder for a run. dnsttCompat
// levels are EDNS downstream caps (1232 = dnstt-server default, then
// 1000). There is deliberately no 512 resting level: stock dnstt
// answers do not fit usefully in 512, so resting there only pins a
// dead session; 1000 is the floor and the ladder retries from there.
// KCP MTU itself stays adaptive from the full-length QNAME.
func mtuLevelsForConfig(cfg config) []int {
	if cfg.dnsttCompat {
		return []int{1232, 1000}
	}
	return mtuLevelsFor(cfg.mtu)
}

func mtuLevelsFor(cfgMTU int) []int {
	if cfgMTU <= 0 {
		return append([]int(nil), mtuLevels...)
	}
	levels := []int{cfgMTU}
	for _, l := range mtuLadderAll {
		if l < cfgMTU {
			levels = append(levels, l)
		}
	}
	return levels
}

// Per-resolver MTU memory: many resolvers refuse/truncate records at
// high MTU but work lower. Remember the working ceiling per
// record+resolver so reconnects start at a level that connects
// instead of re-failing down the whole ladder every time.
var resolverMTUMemory = struct {
	sync.Mutex
	working map[string]int // highest MTU proven to carry data
	ceiling map[string]int // MTU at/above which connect/data failed
}{working: map[string]int{}, ceiling: map[string]int{}}

func mtuMemoryKey(c combo) []string {
	keys := []string{}
	for _, r := range c.resolverList() {
		keys = append(keys, c.recordType+"|"+r.addr)
	}
	return keys
}

// rememberedMTULevel returns start index into levels from memory.
func rememberedMTULevel(c combo, levels []int) int {
	resolverMTUMemory.Lock()
	defer resolverMTUMemory.Unlock()
	limit := 0
	for _, k := range mtuMemoryKey(c) {
		if w := resolverMTUMemory.working[k]; w > 0 && (limit == 0 || w < limit) {
			limit = w
		}
		if ceil := resolverMTUMemory.ceiling[k]; ceil > 0 && (limit == 0 || ceil-1 < limit) {
			limit = ceil - 1
		}
	}
	if limit <= 0 {
		return 0
	}
	for i, l := range levels {
		if l <= limit {
			return i
		}
	}
	return len(levels) - 1
}

func rememberMTUWorking(c combo, mtu int) {
	resolverMTUMemory.Lock()
	defer resolverMTUMemory.Unlock()
	for _, k := range mtuMemoryKey(c) {
		if mtu > resolverMTUMemory.working[k] {
			resolverMTUMemory.working[k] = mtu
		}
		if ceil := resolverMTUMemory.ceiling[k]; ceil > 0 && ceil <= mtu {
			delete(resolverMTUMemory.ceiling, k)
		}
	}
}

func rememberMTUFailed(c combo, mtu int) {
	resolverMTUMemory.Lock()
	defer resolverMTUMemory.Unlock()
	for _, k := range mtuMemoryKey(c) {
		if ceil := resolverMTUMemory.ceiling[k]; ceil == 0 || mtu < ceil {
			resolverMTUMemory.ceiling[k] = mtu
		}
		if resolverMTUMemory.working[k] >= mtu {
			delete(resolverMTUMemory.working, k)
		}
	}
}

// noDataWatchdog detects connect-but-no-traffic after a session is
// established. It triggers only when EVERY transport is bad, so one
// dead local resolver striped with a working public one does not drag
// the whole session's MTU down (striping health already deprioritizes
// the dead pipe). Two signals per transport:
//   - truncated: >=5 TC responses since connect (definitive size cap)
//   - no-data: downstream payload has not grown for >=8s while >=20
//     data queries were sent (empty/error answers, silent drops)
//
// Idle tunnels do not trigger: smux keepalive pings are data queries
// whose pongs grow downstream payload, resetting the no-data clock.
type noDataWatchdog struct {
	connectedAt time.Time
	mtu         int // 0 = unknown (tests): trickle check enabled
	per         map[string]*watchdogTransport
}

type watchdogTransport struct {
	lastPayloadBytes uint64
	lastPayloadAt    time.Time
	dataQAtPayload   uint64
	// Truncation is windowed, not cumulative: 5 TC responses inside
	// one 10s window means a size cap; 5 stray TC over hours on a
	// healthy public resolver must not step the MTU down.
	truncWindowBase uint64
	truncWindowAt   time.Time
	seen            bool
	// Trickle window: data queries vs downstream payload growth.
	// Fragment-drop at oversized EDNS (1500) lets small responses
	// through, so payload grows a little and the no-data clock
	// never fires, yet nothing actually loads.
	trickleAt      time.Time
	tricklePayload uint64
	trickleDataQ   uint64
}

const (
	watchdogTruncThreshold   = 5
	watchdogNoDataAfter      = 8 * time.Second
	watchdogMinDataQueries   = 20
	watchdogTruncGracePeriod = 2 * time.Second
	watchdogTruncWindow      = 10 * time.Second
	// Trickle: >=30 data queries in 6s but <16KB downstream
	// payload (<~2.7KB/s while apps are clearly trying) at a
	// large MTU means bulk responses are being lost (fragment
	// drop / size cap), not a slow-but-working path: even
	// 50KB/s grows the window 18x past the threshold. Idle
	// tunnels send ~1-2 data queries (keepalive) per window.
	watchdogTrickleWindow   = 6 * time.Second
	watchdogTrickleMinDataQ = 30
	watchdogTrickleMaxBytes = 16 * 1024
	watchdogTrickleMinMTU   = 1400
)

func newNoDataWatchdog(connectedAt time.Time) *noDataWatchdog {
	return &noDataWatchdog{connectedAt: connectedAt, per: make(map[string]*watchdogTransport)}
}

// observe feeds one stats sample; it returns a step-down reason when
// every transport is bad, else "".
func (w *noDataWatchdog) observe(now time.Time, stats []client.TransportStat) string {
	if len(stats) == 0 {
		return ""
	}
	reasons := make([]string, 0, len(stats))
	allBad := true
	for _, t := range stats {
		wt := w.per[t.Name]
		if wt == nil {
			wt = &watchdogTransport{lastPayloadAt: w.connectedAt}
			w.per[t.Name] = wt
		}
		dataQ := t.Queries
		if t.Queries > t.PollQueries {
			dataQ = t.Queries - t.PollQueries
		} else {
			dataQ = 0
		}
		if !wt.seen || t.RespPayloadBytes < wt.lastPayloadBytes {
			// First sample, or counters reset by an internal
			// reconnect: re-baseline instead of comparing across
			// transport generations.
			wt.seen = true
			wt.lastPayloadBytes = t.RespPayloadBytes
			wt.lastPayloadAt = now
			wt.dataQAtPayload = dataQ
			wt.truncWindowBase = 0
			wt.truncWindowAt = w.connectedAt
			wt.trickleAt = now
			wt.tricklePayload = t.RespPayloadBytes
			wt.trickleDataQ = dataQ
			if t.TruncatedResponses < watchdogTruncThreshold {
				wt.truncWindowBase = t.TruncatedResponses
			}
		} else if t.RespPayloadBytes > wt.lastPayloadBytes {
			wt.lastPayloadBytes = t.RespPayloadBytes
			wt.lastPayloadAt = now
			wt.dataQAtPayload = dataQ
		}
		if now.Sub(wt.truncWindowAt) >= watchdogTruncWindow {
			wt.truncWindowBase = t.TruncatedResponses
			wt.truncWindowAt = now
		}
		switch {
		case now.Sub(w.connectedAt) >= watchdogTruncGracePeriod &&
			t.TruncatedResponses-wt.truncWindowBase >= watchdogTruncThreshold:
			reasons = append(reasons, client.ReasonTruncated)
		case now.Sub(w.connectedAt) >= watchdogNoDataAfter &&
			now.Sub(wt.lastPayloadAt) >= watchdogNoDataAfter &&
			dataQ-wt.dataQAtPayload >= watchdogMinDataQueries:
			reason := t.Reason
			if reason == "" {
				reason = client.ReasonNoData
			}
			reasons = append(reasons, reason)
		case w.trickleBad(now, wt, t, dataQ):
			reasons = append(reasons, "trickle")
		default:
			allBad = false // at least one transport is carrying data
		}
	}
	if !allBad {
		return ""
	}
	return strings.Join(reasons, "+")
}

// trickleBad reports a proven stall window and re-baselines the
// window either way once it matures, so a healthy burst resets it.
func (w *noDataWatchdog) trickleBad(now time.Time, wt *watchdogTransport, t client.TransportStat, dataQ uint64) bool {
	if w.mtu > 0 && w.mtu < watchdogTrickleMinMTU {
		return false // small MTU: low bytes/query is expected
	}
	if wt.trickleAt.IsZero() {
		wt.trickleAt, wt.tricklePayload, wt.trickleDataQ = now, t.RespPayloadBytes, dataQ
		return false
	}
	if now.Sub(wt.trickleAt) < watchdogTrickleWindow {
		return false
	}
	dq := dataQ - wt.trickleDataQ
	dp := t.RespPayloadBytes - wt.tricklePayload
	wt.trickleAt, wt.tricklePayload, wt.trickleDataQ = now, t.RespPayloadBytes, dataQ
	return dq >= watchdogTrickleMinDataQ && dp < watchdogTrickleMaxBytes
}

// comboRotator picks the next record type when the current one is
// proven dead on the selected resolvers. Dead records cool down
// before being probed again, so a filtered favorite (e.g. NULL on a
// local ISP resolver) cannot flap the session back every retry, but
// recovery is automatic if the resolver starts passing it.
type comboRotator struct {
	records   []string
	deadUntil map[string]time.Time
	cooldown  time.Duration
}

const deadRecordCooldown = 2 * time.Minute

func newComboRotator(records []string) *comboRotator {
	return &comboRotator{records: records, deadUntil: make(map[string]time.Time), cooldown: deadRecordCooldown}
}

// markDeadAndNext records current as dead and returns the next record
// not in cooldown (favorite order preserved, wrapping). ok=false when
// every other record is also in cooldown (or there is only one).
func (r *comboRotator) markDeadAndNext(current string, now time.Time) (next string, ok bool) {
	r.deadUntil[current] = now.Add(r.cooldown)
	idx := 0
	for i, rec := range r.records {
		if rec == current {
			idx = i
			break
		}
	}
	for k := 1; k < len(r.records); k++ {
		cand := r.records[(idx+k)%len(r.records)]
		if until, dead := r.deadUntil[cand]; !dead || !now.Before(until) {
			return cand, true
		}
	}
	return "", false
}

// sessionWorker keeps one combination connected, retrying with backoff
// until ctx is cancelled. It registers in the pool while its session is up.
//
// allowRotate is true when this is the only session (striped
// multi-resolver or 1x1): if its record type is proven dead on the
// selected resolvers it rotates to the next selected record type.
// Legacy (v0.8.3) ran one session per record type, so a working
// record always carried traffic; the striped single-session mapping
// removed that escape hatch and left users stuck on a filtered
// favorite record. With several sessions each owns its record, so a
// dead one instead cools down (no polling/battery burn) and probes
// again later while siblings carry traffic.
func sessionWorker(ctx context.Context, cfg config, c combo, pool *sessionPool, allowRotate bool) {
	sessionWorkerAt(ctx, cfg, c, pool, allowRotate, "")
}

// sessionWorkerAt is sessionWorker with a fixed local listen address
// (dnsttCompat raw forwarder). Empty listenAddr = ephemeral session port
// behind the SOCKS balancer, as before.
func sessionWorkerAt(ctx context.Context, cfg config, c combo, pool *sessionPool, allowRotate bool, listenAddr string) {
	delay := time.Second
	levels := mtuLevelsForConfig(cfg)
	level := rememberedMTULevel(c, levels)
	rotator := newComboRotator(cfg.recordTypes)
	stats := pool.statsFor(c)
	first := true
	connectFails := 0 // consecutive no-connect attempts in this MTU cycle
	for ctx.Err() == nil {
		mtu := levels[level%len(levels)]
		addr := listenAddr
		if addr == "" {
			port, err := freePort()
			if err != nil {
				if !sleepCtx(ctx, delay) {
					return
				}
				continue
			}
			addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		}
		stats.recordAttempt(!first)
		first = false
		connected, err := attempt(ctx, cfg, c, addr, mtu, nil, false, func(latency time.Duration, tunnel *client.Tunnel) {
			pool.addSession(c, addr, mtu, latency, tunnel.TransportStats)
		})
		pool.remove(c)
		if err != nil && ctx.Err() == nil {
			stats.recordError(time.Now())
			recordAttemptError(c, err)
		}
		if ctx.Err() != nil {
			return
		}
		dead := false
		reason := ""
		switch {
		case errors.Is(err, errMTUStepDown) && level < len(levels)-1:
			rememberMTUFailed(c, mtu)
			// Connected but downstream dead/truncated at this MTU
			// (local resolver size cap): step down and retry at once.
			level++
			delay = time.Second
			connectFails = 0
		case errors.Is(err, errMTUStepDown):
			// Dead at the lowest MTU: not a size cap, the record
			// type/resolver path itself carries no downstream.
			dead, reason = true, err.Error()
		case connected:
			rememberMTUWorking(c, mtu)
			delay = time.Second
			connectFails = 0
		default:
			// Adaptive MTU: this resolver may cap DNS response size;
			// step down and retry sooner. A full ladder with no
			// connect at all also indicts the record type.
			rememberMTUFailed(c, mtu)
			level++
			connectFails++
			if connectFails >= len(levels) {
				dead, reason = true, "no connect across MTU ladder"
				connectFails = 0
			}
			if delay < 15*time.Second {
				delay *= 2
			}
		}
		if dead {
			pool.markDead(c, reason, time.Now())
			level = rememberedMTULevel(c, levels)
			if allowRotate {
				if next, ok := rotator.markDeadAndNext(c.recordType, time.Now()); ok {
					log.Warnf("rotating record type %s -> %s (dead on selected resolvers)", c.recordType, next)
					c.recordType = next
					stats = pool.statsFor(c)
					delay = time.Second
				} else {
					// All selected records dead/in cooldown: probe
					// again after a pause instead of hot-looping.
					delay = 30 * time.Second
				}
			} else {
				// Sibling sessions carry traffic; cool this dead
				// pipe down instead of polling on it.
				delay = 60 * time.Second
			}
		}
		if !sleepCtx(ctx, delay) {
			return
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// --- SOCKS5 balancer ---

type balancer struct {
	pool *sessionPool
	ln   net.Listener
}

func startBalancer(addr string, pool *sessionPool) (*balancer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	b := &balancer{pool: pool, ln: ln}
	go b.acceptLoop()
	return b, nil
}

func (b *balancer) close() { b.ln.Close() }

func (b *balancer) acceptLoop() {
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		go b.handle(conn)
	}
}

func readSocksTarget(r io.Reader) (string, int, []byte, error) {
	// Returns host, port, and the raw address bytes (ATYP+addr+port) so the
	// request can be forwarded verbatim to a session endpoint.
	var head [1]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", 0, nil, err
	}
	atyp := head[0]
	raw := []byte{atyp}
	var host string
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, nil, err
		}
		raw = append(raw, buf...)
		host = net.IP(buf).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", 0, nil, err
		}
		buf := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, nil, err
		}
		raw = append(raw, lb[0])
		raw = append(raw, buf...)
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, nil, err
		}
		raw = append(raw, buf...)
		host = net.IP(buf).String()
	default:
		return "", 0, nil, fmt.Errorf("unsupported ATYP %d", atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, nil, err
	}
	raw = append(raw, pb[:]...)
	return host, int(binary.BigEndian.Uint16(pb[:])), raw, nil
}

func socksReply(conn net.Conn, rep byte, addr net.Addr) {
	ip := net.IPv4(127, 0, 0, 1)
	port := 0
	if a, ok := addr.(*net.TCPAddr); ok {
		ip = a.IP.To4()
		port = a.Port
	}
	if a, ok := addr.(*net.UDPAddr); ok {
		ip = a.IP.To4()
		port = a.Port
	}
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	buf := []byte{0x05, rep, 0x00, 0x01}
	buf = append(buf, ip...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	buf = append(buf, pb[:]...)
	conn.Write(buf)
}

func (b *balancer) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	conn.Write([]byte{0x05, 0x00}) // no auth
	var req [3]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	host, port, raw, err := readSocksTarget(conn)
	if err != nil {
		return
	}
	switch cmd {
	case 0x01: // CONNECT
		upstream, err := b.dialViaSession(raw)
		if err != nil {
			socksReply(conn, 0x05, nil)
			return
		}
		defer upstream.Close()
		socksReply(conn, 0x00, upstream.LocalAddr())
		conn.SetDeadline(time.Time{})
		relay(conn, upstream)
	case 0x03: // UDP ASSOCIATE
		b.udpAssociate(conn)
	default:
		socksReply(conn, 0x07, nil)
	}
	_ = host
	_ = port
}

// dialViaSession opens a SOCKS CONNECT through a pooled session endpoint.
// raw is ATYP+addr+port as received from the client. The returned conn
// counts payload bytes into the pipe's stats and releases the pipe's
// active-flow slot on Close. Failed dials penalize the pipe and retry on
// a different pipe when one is available.
func (b *balancer) dialViaSession(raw []byte) (net.Conn, error) {
	var lastErr error
	tried := make(map[string]bool)
	for i := 0; i < 3; i++ {
		info, ok := b.pool.pickSession(tried)
		if !ok {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("no live tunnel session")
		}
		tried[info.combo.String()] = true
		conn, err := socksDial(info.addr, raw)
		if err == nil {
			if info.stats != nil {
				info.stats.flowStarted()
				return &countingConn{Conn: conn, stats: info.stats}, nil
			}
			return conn, nil
		}
		if info.stats != nil {
			info.stats.recordError(time.Now())
		}
		lastErr = err
	}
	return nil, lastErr
}

// countingConn counts payload bytes per direction into pipeStats. Read is
// downstream (tunnel -> client), Write is upstream (client -> tunnel).
type countingConn struct {
	net.Conn
	stats *pipeStats
	once  sync.Once
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.stats.recordBytes(0, n, time.Now())
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.stats.recordBytes(n, 0, time.Now())
	}
	return n, err
}

func (c *countingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.stats.flowEnded)
	return err
}

func socksDial(socksAddr string, rawTarget []byte) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", socksAddr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks greeting failed")
	}
	req := []byte{0x05, 0x01, 0x00}
	req = append(req, rawTarget...)
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[1] != 0x00 {
		conn.Close()
		return nil, errors.New("socks connect failed")
	}
	if _, _, _, err := readSocksTarget(conn); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}

// udpAssociate relays DNS queries (dst port 53) over TCP through a tunnel
// session. Other UDP is dropped (the tunnel is TCP-only); browsers and
// apps fall back to TCP when UDP gets no answer.
func (b *balancer) udpAssociate(ctrl net.Conn) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		socksReply(ctrl, 0x01, nil)
		return
	}
	defer udp.Close()
	socksReply(ctrl, 0x00, udp.LocalAddr())
	ctrl.SetDeadline(time.Time{})
	go func() {
		io.Copy(io.Discard, ctrl)
		udp.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go b.handleUDPPacket(udp, clientAddr, pkt)
	}
}

func (b *balancer) handleUDPPacket(udp *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	// SOCKS UDP header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA
	if len(pkt) < 4 || pkt[2] != 0 {
		return
	}
	r := strings.NewReader(string(pkt[3:]))
	host, port, _, err := readSocksTarget(r)
	if err != nil || port != 53 {
		return
	}
	headerLen := len(pkt) - r.Len()
	query := pkt[headerLen:]
	if len(query) < 12 {
		return
	}
	dst := host
	ip := net.ParseIP(dst)
	if ip == nil {
		dst = "8.8.8.8"
		ip = net.ParseIP(dst)
	}
	var raw []byte
	if ip4 := ip.To4(); ip4 != nil {
		raw = []byte{0x01}
		raw = append(raw, ip4...)
	} else {
		raw = []byte{0x04}
		raw = append(raw, ip.To16()...)
	}
	raw = append(raw, 0, 53)

	// DNS cache: webpage loads repeat the same lookups; answering from
	// cache avoids a full tunnel round trip per query. Key = question
	// section (name+type+class), TTL 60s, transaction ID rewritten.
	if cached := dnsCacheGet(query); cached != nil {
		out := append([]byte(nil), pkt[:headerLen]...)
		out = append(out, cached...)
		udp.WriteToUDP(out, clientAddr)
		return
	}
	upstream, err := b.dialViaSession(raw)
	if err != nil {
		return
	}
	defer upstream.Close()
	upstream.SetDeadline(time.Now().Add(10 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	if _, err := upstream.Write(append(lb[:], query...)); err != nil {
		return
	}
	if _, err := io.ReadFull(upstream, lb[:]); err != nil {
		return
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
	if _, err := io.ReadFull(upstream, resp); err != nil {
		return
	}
	dnsCachePut(query, resp)
	out := append([]byte(nil), pkt[:headerLen]...)
	out = append(out, resp...)
	udp.WriteToUDP(out, clientAddr)
}

// --- small DNS response cache ---

type dnsCacheEntry struct {
	resp    []byte
	expires time.Time
}

var (
	dnsCacheMu sync.Mutex
	dnsCache   = make(map[string]dnsCacheEntry)
)

func dnsQuestionKey(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	// Question section starts at 12, ends after QTYPE+QCLASS.
	i := 12
	for i < len(msg) && msg[i] != 0 {
		i += int(msg[i]) + 1
	}
	if i+5 > len(msg) {
		return "", false
	}
	return string(msg[12 : i+5]), true
}

func dnsCacheGet(query []byte) []byte {
	key, ok := dnsQuestionKey(query)
	if !ok {
		return nil
	}
	dnsCacheMu.Lock()
	defer dnsCacheMu.Unlock()
	entry, ok := dnsCache[key]
	if !ok || time.Now().After(entry.expires) {
		return nil
	}
	resp := append([]byte(nil), entry.resp...)
	copy(resp[0:2], query[0:2]) // transaction ID
	return resp
}

func dnsCachePut(query, resp []byte) {
	key, ok := dnsQuestionKey(query)
	if !ok || len(resp) < 12 {
		return
	}
	dnsCacheMu.Lock()
	if len(dnsCache) > 2048 {
		dnsCache = make(map[string]dnsCacheEntry)
	}
	dnsCache[key] = dnsCacheEntry{resp: append([]byte(nil), resp...), expires: time.Now().Add(60 * time.Second)}
	dnsCacheMu.Unlock()
}
