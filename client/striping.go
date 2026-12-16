package client

import (
	"errors"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// KCP striping (Phase 1): one KCP+Noise+smux session whose packets are
// striped across several DNS transports that share ONE ClientID and ONE
// record type, differing only by resolver. The server demultiplexes by
// ClientID (+ KCP conv), and same-QTYPE queries are routed by the
// dispatcher to the same server instance, so no server change is needed.
// This aggregates a single TCP flow across resolvers, which the previous
// one-session-per-pipe balancer could not do (a flow was pinned to one
// session). Striping across record types does NOT work today: different
// QTYPEs land on different server instances (Phase 2).

// TransportStat is a snapshot of one striped sub-transport.
type TransportStat struct {
	Name        string
	UpPackets   uint64
	UpBytes     uint64
	DownPackets uint64
	DownBytes   uint64
	Errors      uint64
	DownBps     float64 // EWMA downstream bytes/sec, idle-decayed
	Healthy     bool
	// DNS efficiency counters (zero when sub-transport has none).
	Queries            uint64
	PollQueries        uint64
	Responses          uint64
	EmptyResponses     uint64
	RespPayloadBytes   uint64
	TruncatedResponses uint64
	ErrorResponses     uint64
	MaxResponseBytes   uint64
	// Reason names why Healthy is false ("" when healthy): "no-data",
	// "empty-responses", "error-responses", "truncated", "stale" or
	// "errors". Shown in the app status string so a local resolver
	// that connects but carries no traffic is diagnosable on-device.
	Reason string
}

// Health reasons for TransportStat.Reason.
const (
	ReasonNoData         = "no-data"
	ReasonEmptyResponses = "empty-responses"
	ReasonErrorResponses = "error-responses"
	ReasonTruncated      = "truncated"
	ReasonStale          = "stale"
	ReasonErrors         = "errors"
)

// classifyDNSHealth decides from DNS counters whether a transport that
// is sending queries is actually carrying downstream data. siblingDown
// means another transport (or, for a lone transport, the handshake
// itself) proved the server reachable, so silence here indicts this
// resolver path, not the server. age is time since the transport was
// created; lastDownAge is time since the last downstream packet
// (negative when none ever arrived).
//
// The classic local-resolver failure: handshake (small packets) works,
// bulk downstream does not — answers truncated at 512, QTYPE filtered
// with SERVFAIL/REFUSED, or empty NOERROR answers. Each maps to a
// distinct reason so the fix (MTU step-down vs different record type
// vs different resolver) is visible in the status string.
func classifyDNSHealth(ds DNSStats, downPackets uint64, siblingDown bool, age, lastDownAge time.Duration) (healthy bool, reason string) {
	dataQ := ds.DataQueries()
	// Truncation is definitive even while some traffic flows: every
	// large answer is being cut. Require a meaningful share so one
	// stray TC on a healthy pipe does not flap health.
	if ds.TruncatedResponses >= 5 && ds.Responses > 0 &&
		ds.TruncatedResponses*4 >= ds.Responses {
		return false, ReasonTruncated
	}
	if !siblingDown {
		return true, ""
	}
	if downPackets == 0 && ds.RespPayloadBytes == 0 && age >= stripeNoDataGrace {
		switch {
		case ds.ErrorResponses >= 20 && dataQ >= 20:
			return false, ReasonErrorResponses
		case ds.Responses >= 20 && ds.EmptyResponses*10 >= ds.Responses*9:
			return false, ReasonEmptyResponses
		case dataQ >= 20:
			return false, ReasonNoData
		}
	}
	// Delivered before, silent since, while siblings deliver. A
	// transport that NEVER delivered counts from creation: previously
	// the stale check required a first downstream packet, so a dead
	// local resolver kept full round-robin weight forever and ate a
	// fixed share of every flow's packets (KCP retransmit collapse).
	silentFor := lastDownAge
	if silentFor < 0 {
		silentFor = age
	}
	if silentFor > stripeStaleAfter && dataQ >= 20 {
		if downPackets == 0 {
			return false, ReasonNoData
		}
		return false, ReasonStale
	}
	return true, ""
}

type stripeSub struct {
	name string
	conn net.PacketConn // DNSPacketConn for this resolver
	addr net.Addr

	upPackets   atomic.Uint64
	upBytes     atomic.Uint64
	downPackets atomic.Uint64
	downBytes   atomic.Uint64
	errors      atomic.Uint64

	createdAt time.Time

	mu         sync.Mutex
	ewmaBps    float64
	lastSample time.Time
	lastBytes  uint64
	lastDown   time.Time
	lastError  time.Time
	consecErr  int
	currentW   float64 // smooth weighted-round-robin state
}

const (
	stripeTau          = 2 * time.Second
	stripeUnhealthyFor = 10 * time.Second
	// A transport with no downstream packet for this long while siblings
	// are receiving is treated as slow/dead and mostly skipped (but still
	// probed by the exploration share so it can recover).
	stripeStaleAfter = 15 * time.Second
	// Grace before queries-but-no-payload counts as no-data: the
	// handshake itself needs a few round trips on a slow resolver.
	stripeNoDataGrace = 5 * time.Second
)

func (s *stripeSub) recordDown(n int, now time.Time) {
	s.downPackets.Add(1)
	total := s.downBytes.Add(uint64(n))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastDown = now
	s.consecErr = 0
	if s.lastSample.IsZero() {
		s.lastSample = now
		s.lastBytes = total
		return
	}
	dt := now.Sub(s.lastSample)
	if dt < 100*time.Millisecond {
		return
	}
	instant := float64(total-s.lastBytes) / dt.Seconds()
	alpha := 1 - math.Exp(-float64(dt)/float64(stripeTau))
	if s.ewmaBps == 0 {
		s.ewmaBps = instant
	} else {
		s.ewmaBps += alpha * (instant - s.ewmaBps)
	}
	s.lastSample = now
	s.lastBytes = total
}

func (s *stripeSub) recordError(now time.Time) {
	s.errors.Add(1)
	s.mu.Lock()
	s.consecErr++
	s.lastError = now
	s.mu.Unlock()
}

func (s *stripeSub) dnsStats() (DNSStats, bool) {
	dc, ok := s.conn.(interface{ Stats() DNSStats })
	if !ok {
		return DNSStats{}, false
	}
	return dc.Stats(), true
}

// healthLocked classifies the transport; caller must NOT hold s.mu
// (dnsStats takes no lock, but lastDown/consecErr are read under it).
func (s *stripeSub) health(now time.Time, anyDown bool) (bool, string) {
	s.mu.Lock()
	consecErr, lastError, lastDown := s.consecErr, s.lastError, s.lastDown
	s.mu.Unlock()
	if consecErr >= 3 && now.Sub(lastError) < stripeUnhealthyFor {
		return false, ReasonErrors
	}
	ds, ok := s.dnsStats()
	if !ok {
		// No DNS counters (non-DNS sub-transport): fall back to the
		// downstream-silence check, counting from creation when no
		// packet ever arrived.
		if anyDown {
			silentFor := now.Sub(s.createdAt)
			if !lastDown.IsZero() {
				silentFor = now.Sub(lastDown)
			}
			if silentFor > stripeStaleAfter && s.upPackets.Load() >= 20 {
				if s.downPackets.Load() == 0 {
					return false, ReasonNoData
				}
				return false, ReasonStale
			}
		}
		return true, ""
	}
	lastDownAge := time.Duration(-1)
	if !lastDown.IsZero() {
		lastDownAge = now.Sub(lastDown)
	}
	return classifyDNSHealth(ds, s.downPackets.Load(), anyDown,
		now.Sub(s.createdAt), lastDownAge)
}

// weight: base 1 (cold start = round-robin), scaled by measured
// downstream throughput, heavily discounted when unhealthy. A
// queries-but-no-payload transport (dead local resolver) drops to a
// ~0.5% probe share instead of eating an equal share of packets.
func (s *stripeSub) weight(now time.Time, anyDown bool) float64 {
	s.mu.Lock()
	w := 1.0
	if s.ewmaBps > 0 {
		decayed := s.ewmaBps
		if !s.lastDown.IsZero() {
			decayed *= math.Exp(-float64(now.Sub(s.lastDown)) / float64(stripeTau))
		}
		w = 0.25 + math.Sqrt(decayed/(64*1024))
		if w > 4 {
			w = 4
		}
	}
	s.mu.Unlock()
	if healthy, reason := s.health(now, anyDown); !healthy {
		switch reason {
		case ReasonNoData, ReasonEmptyResponses, ReasonErrorResponses:
			w *= 0.02
		case ReasonTruncated:
			w *= 0.25
		default: // stale, errors
			w *= 0.05
		}
	}
	if w <= 0 || math.IsNaN(w) {
		return 0.01
	}
	return w
}

func (s *stripeSub) healthy(now time.Time, anyDown bool) bool {
	healthy, _ := s.health(now, anyDown)
	return healthy
}

func (s *stripeSub) stat(now time.Time, anyDown bool) TransportStat {
	s.mu.Lock()
	bps := s.ewmaBps
	if bps > 0 && !s.lastDown.IsZero() {
		bps *= math.Exp(-float64(now.Sub(s.lastDown)) / float64(stripeTau))
	}
	// Include bytes arrived since the last EWMA sample: with a
	// 100ms sampling gate and bursty DNS responses the EWMA alone
	// lagged seconds behind reality and rows showed ~0-1KB/s while
	// the session total moved 10x that.
	if !s.lastSample.IsZero() {
		if pending := s.downBytes.Load() - s.lastBytes; pending > 0 {
			if dt := now.Sub(s.lastSample).Seconds(); dt >= 0.1 {
				if instant := float64(pending) / dt; instant > bps {
					bps = instant
				}
			}
		}
	}
	s.mu.Unlock()
	healthy, reason := s.health(now, anyDown)
	st := TransportStat{
		Name: s.name, UpPackets: s.upPackets.Load(), UpBytes: s.upBytes.Load(),
		DownPackets: s.downPackets.Load(), DownBytes: s.downBytes.Load(),
		Errors: s.errors.Load(), DownBps: bps, Healthy: healthy, Reason: reason,
	}
	if ds, ok := s.dnsStats(); ok {
		st.Queries, st.PollQueries = ds.Queries, ds.PollQueries
		st.Responses, st.EmptyResponses = ds.Responses, ds.EmptyResponses
		st.RespPayloadBytes = ds.RespPayloadBytes
		st.TruncatedResponses = ds.TruncatedResponses
		st.ErrorResponses = ds.ErrorResponses
		st.MaxResponseBytes = ds.MaxResponseBytes
	}
	return st
}

// MuxPacketConn stripes outgoing KCP packets across sub-transports
// (smooth weighted round-robin) and merges incoming packets into one
// queue, normalizing the source address so KCP sees a single peer.
// A dead sub-transport degrades to a small probe share; it never kills
// the session. Close is idempotent and waits for merge goroutines.
type MuxPacketConn struct {
	*turbotunnel.QueuePacketConn
	subs      []*stripeSub
	mu        sync.Mutex // guards smooth-WRR state
	closed    atomic.Bool
	closeOnce sync.Once
	wg        sync.WaitGroup
	pickCount atomic.Uint64
}

func NewMuxPacketConn(subs []StripeTransport, queueSize int, overflow turbotunnel.QueueOverflowMode) (*MuxPacketConn, error) {
	if len(subs) == 0 {
		return nil, errors.New("striping: no transports")
	}
	m := &MuxPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, queueSize, overflow),
	}
	for _, st := range subs {
		if st.Conn == nil {
			return nil, errors.New("striping: nil transport conn")
		}
		sub := &stripeSub{name: st.Name, conn: st.Conn, addr: st.Addr, createdAt: time.Now()}
		m.subs = append(m.subs, sub)
		m.wg.Add(1)
		go m.mergeLoop(sub)
	}
	return m, nil
}

// StripeTransport is one sub-transport of a MuxPacketConn.
type StripeTransport struct {
	Name string
	Conn net.PacketConn
	Addr net.Addr
}

func (m *MuxPacketConn) mergeLoop(s *stripeSub) {
	defer m.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, _, err := s.conn.ReadFrom(buf)
		if err != nil {
			if !m.closed.Load() {
				s.recordError(time.Now())
			}
			return
		}
		s.recordDown(n, time.Now())
		m.QueueIncoming(buf[:n], turbotunnel.DummyAddr{})
	}
}

// pick selects a sub-transport by smooth weighted round-robin
// (nginx-style): each pick adds weight to currentW, chooses the max,
// subtracts total. Deterministic, no starvation, proportions follow
// weights. Every 50th packet is an exploration probe to the
// least-recently-down transport so a recovered resolver rejoins; a
// transport already classified queries-but-no-payload is probed only
// every 200th packet — at 1-in-20 a dead local resolver was eating
// 5% of all packets and forcing constant KCP retransmission.
func (m *MuxPacketConn) pick(now time.Time) *stripeSub {
	if len(m.subs) == 1 {
		return m.subs[0]
	}
	anyDown := false
	for _, s := range m.subs {
		if s.downPackets.Load() > 0 {
			anyDown = true
			break
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := m.pickCount.Add(1); n%50 == 0 {
		// Probe the stalest transport occasionally.
		var stalest *stripeSub
		var stalestT time.Time
		for _, s := range m.subs {
			s.mu.Lock()
			t := s.lastDown
			s.mu.Unlock()
			if stalest == nil || t.Before(stalestT) {
				stalest, stalestT = s, t
			}
		}
		if healthy, _ := stalest.health(now, anyDown); healthy || n%200 == 0 {
			return stalest
		}
		// Known-dead stalest: fall through to weighted pick this time.
	}
	total := 0.0
	var best *stripeSub
	for _, s := range m.subs {
		w := s.weight(now, anyDown)
		total += w
		s.currentW += w
		if best == nil || s.currentW > best.currentW {
			best = s
		}
	}
	best.currentW -= total
	return best
}

func (m *MuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if m.closed.Load() {
		return 0, net.ErrClosed
	}
	// Try the picked transport first; on write error, fail over to each
	// other transport in turn so one dead resolver does not drop the
	// packet or kill the session.
	first := m.pick(time.Now())
	order := make([]*stripeSub, 0, len(m.subs))
	order = append(order, first)
	for _, s := range m.subs {
		if s != first {
			order = append(order, s)
		}
	}
	var lastErr error
	for _, s := range order {
		n, err := s.conn.WriteTo(p, s.addr)
		if err == nil {
			s.upPackets.Add(1)
			s.upBytes.Add(uint64(n))
			return n, nil
		}
		s.recordError(time.Now())
		lastErr = err
	}
	return 0, lastErr
}

func (m *MuxPacketConn) Close() error {
	var err error
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		for _, s := range m.subs {
			s.conn.Close()
		}
		err = m.QueuePacketConn.Close()
		m.wg.Wait()
	})
	return err
}

// Stats returns per-transport snapshots.
func (m *MuxPacketConn) Stats() []TransportStat {
	now := time.Now()
	anyDown := false
	for _, s := range m.subs {
		if s.downPackets.Load() > 0 {
			anyDown = true
			break
		}
	}
	out := make([]TransportStat, len(m.subs))
	for i, s := range m.subs {
		out[i] = s.stat(now, anyDown)
	}
	return out
}

// byteRateSampler estimates bytes/sec from a cumulative counter
// observed at poll time (used for the lone non-striped transport,
// whose DownBps was previously never set and always showed 0).
type byteRateSampler struct {
	mu         sync.Mutex
	ewmaBps    float64
	lastSample time.Time
	lastBytes  uint64
	lastSeen   time.Time
}

func (r *byteRateSampler) observe(total uint64, now time.Time) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if total > r.lastBytes {
		r.lastSeen = now
	}
	if r.lastSample.IsZero() {
		r.lastSample, r.lastBytes = now, total
		return 0
	}
	dt := now.Sub(r.lastSample)
	if dt >= 100*time.Millisecond && total >= r.lastBytes {
		instant := float64(total-r.lastBytes) / dt.Seconds()
		alpha := 1 - math.Exp(-float64(dt)/float64(stripeTau))
		if r.ewmaBps == 0 {
			r.ewmaBps = instant
		} else {
			r.ewmaBps += alpha * (instant - r.ewmaBps)
		}
		r.lastSample, r.lastBytes = now, total
	}
	bps := r.ewmaBps
	if bps > 0 && !r.lastSeen.IsZero() {
		bps *= math.Exp(-float64(now.Sub(r.lastSeen)) / float64(stripeTau))
	}
	return bps
}
