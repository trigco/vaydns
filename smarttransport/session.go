package smarttransport

import (
	"encoding/binary"
	"sort"
	"sync"
	"time"
)

// Priority classes for the stream scheduler. Small interactive flows
// (thumbnails, posters, DNS-like lookups) must not queue behind bulk
// downloads — that head-of-line blocking is what made videos tap-to-play.
type Priority uint8

const (
	PriorityHigh Priority = iota
	PriorityNormal
	PriorityBulk
)

// Pacer is a qps token bucket. The carrier caps total queries
// (~1000 qps measured), so every frame — data, parity, poll — draws
// from the same budget; polls are only emitted when downstream data is
// actually expected (unacked data outstanding or recent activity).
type Pacer struct {
	mu     sync.Mutex
	qps    float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func NewPacer(qps float64) *Pacer {
	// Small burst: qps/10 let 100 queries leave instantly at
	// session start / after idle, which carrier and public
	// resolvers read as a flood and throttle/blackhole.
	burst := qps / 50
	if burst < 4 {
		burst = 4
	}
	if burst > 20 {
		burst = 20
	}
	return &Pacer{qps: qps, burst: burst, tokens: burst, last: time.Now(), now: time.Now}
}

// SetQPS adjusts the rate (adaptive pacing: back off when the
// resolver/carrier starts dropping queries, recover slowly).
func (p *Pacer) SetQPS(qps float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if qps < 50 {
		qps = 50
	}
	p.qps = qps
	p.burst = qps / 50
	if p.burst < 4 {
		p.burst = 4
	}
	if p.burst > 20 {
		p.burst = 20
	}
	if p.tokens > p.burst {
		p.tokens = p.burst
	}
}

func (p *Pacer) QPS() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.qps
}

// Allow consumes one token if available.
func (p *Pacer) Allow() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.tokens += now.Sub(p.last).Seconds() * p.qps
	if p.tokens > p.burst {
		p.tokens = p.burst
	}
	p.last = now
	if p.tokens < 1 {
		return false
	}
	p.tokens--
	return true
}

type queued struct {
	stream   uint8
	priority Priority
	payload  []byte
	fin      bool // must not overtake queued data of the same stream
}

// Sender assigns sequence numbers, piggybacks ACK+SACK on every frame,
// schedules streams by priority, and appends FEC parity downstream.
type Sender struct {
	mu      sync.Mutex
	codec   *Codec
	pacer   *Pacer
	seq     uint32
	pollSeq uint32
	queues  [3][]queued
	fec     *fecEncoder // nil = no FEC (upstream)
	recv    *Receiver   // for piggyback ACK state
	pending [][]byte    // sealed parity waiting for pacing budget
	front   [][]byte    // requeued frames that did not fit a response; strict order
	unacked map[uint32]unackedFrame
	resendQ [][]byte
	srtt    time.Duration // measured ACK round-trip (first tries only)
	lastAck time.Time     // last ACK that pruned unacked state (watchdog progress)
	slots   int           // priority scheduler slot counter (per sender)
	fecAt   time.Time     // last data frame added to FEC group
	// resendTurn alternates retransmits with fresh data so a large
	// resend queue can never starve new frames (the retransmit-flood
	// collapse: unacked frames resent forever, ahead of everything,
	// until the carrier throttled the whole session).
	resendTurn   int      // fresh frames since last resend (interleave 1:3)
	lastStream   [3]uint8 // per-priority round-robin fairness
	maxPayload   int      // coalesce queued small writes up to this (0 = off)
	ackedWin     int      // frames ACK-pruned in current loss window
	retransmits  int64    // cumulative fast+RTO retransmits (telemetry)
	lostWin      int      // fast/RTO retransmits in current loss window
	extSackBytes int      // poll-payload SACK bitmap size (0 = default 64)
	v2           bool     // per-stream ordering: 4B stream-seq prefix
	streamSeq    map[uint8]uint32
}

// MaxUnacked bounds in-flight frames. Without a window the sender
// sealed fresh frames without limit while one lost gap frame held
// cumulative ACK: receiver buffered thousands, ext-SACK (384 seqs)
// could not prune them, RTO resent duplicates at ~500/s, AQM queue
// filled with resends and exit reads blocked — payload starved to
// ACK-only despite an active download. 512 frames >> BDP
// (~112KB at 3Mbps/300ms downstream) and inside ext-SACK range.
const MaxUnacked = 256

type unackedFrame struct {
	wire   []byte
	sentAt time.Time
	tries  int
}

// RetransmitAfter is the initial RTO for frames FEC could not recover,
// before any RTT measurement. Once ACKs arrive the RTO adapts to the
// measured resolver RTT (clamped), with per-try exponential backoff so
// a lossy path is not flooded with duplicates — the duplicate waste
// that capped the legacy engine.
const RetransmitAfter = 1200 * time.Millisecond

func (s *Sender) rtoLocked() time.Duration {
	if s.srtt == 0 {
		return RetransmitAfter
	}
	// Owner plan: RTO 2x measured RTT. The old 1.25x+50ms fired
	// on ordinary resolver jitter, duplicating frames into the
	// shared qps budget. SACK fast-retransmit still covers the
	// gap frame quickly; RTO is the backstop, not the clock.
	rto := s.srtt * 2
	if rto < 500*time.Millisecond {
		rto = 500 * time.Millisecond
	}
	if rto > 2500*time.Millisecond {
		rto = 2500 * time.Millisecond
	}
	return rto
}

func NewSender(codec *Codec, pacer *Pacer, fecGroup int, recv *Receiver) *Sender {
	s := &Sender{codec: codec, pacer: pacer, recv: recv, unacked: map[uint32]unackedFrame{}}
	if fecGroup > 0 {
		s.fec = newFECEncoder(fecGroup)
	}
	return s
}

// queuedLocked reports frames still waiting behind the one being
// sealed (MoreData signal for adaptive polling).
func (s *Sender) queuedLocked() bool {
	if len(s.pending) > 0 || len(s.resendQ) > 0 || len(s.front) > 0 {
		return true
	}
	for _, q := range s.queues {
		if len(q) > 0 {
			return true
		}
	}
	return false
}

// adaptFEClLocked tunes parity ratio to measured loss: clean path
// 12:1 (8.3% overhead), lossy 8:1, bad 6:1 (16.7%). Fixed heavy
// FEC wastes budget on clean paths; fixed light FEC forces RTO
// stalls on lossy ones. Group never exceeds DefaultGroupSize so
// parity frames stay inside the downstream chunk budget math.
func (s *Sender) adaptFEClLocked() {
	if s.fec == nil || s.ackedWin < 64 {
		return
	}
	loss := float64(s.lostWin) / float64(s.ackedWin+s.lostWin)
	switch {
	case loss > 0.08:
		s.fec.groupSize = 6
	case loss > 0.02:
		s.fec.groupSize = 8
	default:
		s.fec.groupSize = DefaultGroupSize
	}
	s.ackedWin, s.lostWin = 0, 0
}

func (s *Sender) Queue(stream uint8, prio Priority, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Coalesce into the last queued frame of the same stream when
	// it still fits: small TCP reads otherwise waste a whole
	// query/response each (the 14B-tail-frame bug). No latency is
	// added — only already-queued bytes merge.
	if s.maxPayload > 0 && len(payload) > 0 {
		q := s.queues[prio]
		if len(q) > 0 {
			last := &q[len(q)-1]
			if last.stream == stream && !last.fin && len(last.payload)+len(payload) <= s.maxPayload {
				merged := make([]byte, 0, len(last.payload)+len(payload))
				last.payload = append(append(merged, last.payload...), payload...)
				return
			}
		}
	}
	cp := append([]byte(nil), payload...)
	s.queues[prio] = append(s.queues[prio], queued{stream: stream, priority: prio, payload: cp})
}

// Next returns the next sealed frame to transmit, or nil if the pacing
// budget is exhausted or nothing is queued. High priority drains first,
// but bulk still gets 1 in 8 slots so downloads never starve.
func (s *Sender) Next() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Retransmits alternate with fresh data (see resendTurn): a
	// resend queue built up over a lossy minute must not monopolise
	// the query budget while new stream data waits behind it.
	if len(s.front) > 0 {
		out := s.front[0]
		s.front = s.front[1:]
		return out
	}
	hasFresh := len(s.pending) > 0
	for _, q := range s.queues {
		if len(q) > 0 {
			hasFresh = true
		}
	}
	if len(s.resendQ) > 0 && (s.resendTurn >= 3 || !hasFresh) {
		if s.pacer != nil && !s.pacer.Allow() {
			return nil
		}
		s.resendTurn = 0
		out := s.resendQ[0]
		s.resendQ = s.resendQ[1:]
		return out
	}
	s.resendTurn++
	if len(s.unacked) >= MaxUnacked && len(s.pending) == 0 {
		return nil // window full: retransmits/front above still drain
	}
	if len(s.pending) > 0 {
		if s.pacer != nil && !s.pacer.Allow() {
			return nil
		}
		out := s.pending[0]
		s.pending = s.pending[1:]
		return out
	}
	q := s.popLocked()
	if q == nil {
		// FEC tail flush: a burst ending mid-group would otherwise
		// leave its last frames without parity until more data
		// arrives; flush after a short idle gap.
		if s.fec != nil && len(s.fec.members) > 0 && time.Since(s.fecAt) > 200*time.Millisecond {
			if parity := s.fec.flush(); parity != nil {
				parity.Seq = s.seq
				s.seq++
				if s.recv != nil {
					parity.Ack, parity.Sack = s.recv.AckState()
				}
				if s.queuedLocked() {
					parity.Flags |= FlagMoreData
				}
				wire := s.codec.Seal(*parity)
				// Track parity like data: it consumes a global seq,
				// so a lost parity frame otherwise leaves a permanent
				// hole in the receiver's in-order delivery and every
				// stream stalls forever (local CAA died ~1min in,
				// public TXT never started).
				s.unacked[parity.Seq] = unackedFrame{wire: wire, sentAt: time.Now()}
				s.pending = append(s.pending, wire)
			}
		}
		return nil
	}
	// Resize to the CURRENT chunk: queued payloads were chunked at
	// write time, but the resolver budget (hence chunk) can change
	// mid-session. Split oversize, merge same-stream undersize, so
	// every frame fills the current answer budget.
	limit := s.maxPayload
	if s.v2 && limit > 4 {
		limit -= 4 // stream-seq prefix rides inside the chunk budget
	}
	if s.maxPayload > 0 && !q.fin {
		if len(q.payload) > limit {
			// Copy both halves: sharing the underlying array let a
			// later coalesce/merge append overwrite the rest bytes
			// (name-carrier chunk64 corruption in e2e).
			rest := queued{stream: q.stream, priority: q.priority,
				payload: append([]byte(nil), q.payload[limit:]...)}
			q.payload = append([]byte(nil), q.payload[:limit]...)
			s.queues[q.priority] = append([]queued{rest}, s.queues[q.priority]...)
		} else {
			// Merge only CONSECUTIVE head items of the same stream:
			// scanning past an intervening item reorders stream
			// bytes (84/30/84/30 queue merged the two 30s around
			// the second 84 — e2e corruption at small chunks).
			for len(s.queues[q.priority]) > 0 {
				item := s.queues[q.priority][0]
				if item.stream != q.stream || item.fin ||
					len(q.payload)+len(item.payload) > limit {
					break
				}
				merged := make([]byte, 0, len(q.payload)+len(item.payload))
				q.payload = append(append(merged, q.payload...), item.payload...)
				s.queues[q.priority] = s.queues[q.priority][1:]
			}
		}
	}
	if s.pacer != nil && !s.pacer.Allow() {
		s.queues[q.priority] = append([]queued{*q}, s.queues[q.priority]...)
		return nil
	}
	payload := q.payload
	if s.v2 {
		// Per-stream sequence prefix (FIN = high bit, so an
		// FEC-recovered FIN keeps its meaning). Assigned at seal
		// time, after split/merge resize, so frame count changes
		// never leave stream-seq gaps.
		if s.streamSeq == nil {
			s.streamSeq = map[uint8]uint32{}
		}
		ss := s.streamSeq[q.stream]
		s.streamSeq[q.stream] = ss + 1
		if q.fin {
			ss |= 0x80000000
		}
		payload = make([]byte, 4+len(q.payload))
		binary.BigEndian.PutUint32(payload, ss)
		copy(payload[4:], q.payload)
	}
	f := Frame{Type: TypeData, StreamID: q.stream, Seq: s.seq, Payload: payload}
	if q.fin {
		f.Flags |= FlagFin
	}
	s.seq++
	if s.queuedLocked() {
		f.Flags |= FlagMoreData
	}
	if q.priority == PriorityBulk {
		f.Flags |= FlagPriorityBulk
	}
	if s.recv != nil {
		f.Ack, f.Sack = s.recv.AckState()
	}
	if s.fec != nil {
		s.fecAt = time.Now()
		if parity := s.fec.add(f); parity != nil {
			parity.Seq = s.seq
			s.seq++
			if s.recv != nil {
				parity.Ack, parity.Sack = s.recv.AckState()
			}
			if s.queuedLocked() {
				parity.Flags |= FlagMoreData
			}
			wire := s.codec.Seal(*parity)
			s.unacked[parity.Seq] = unackedFrame{wire: wire, sentAt: time.Now()}
			s.pending = append(s.pending, wire)
		}
	}
	wire := s.codec.Seal(f)
	s.unacked[f.Seq] = unackedFrame{wire: wire, sentAt: time.Now()}
	return wire
}

// OnAck prunes retransmission state from a peer frame's piggyback
// ACK+SACK. Ack is low-16 cumulative; resolve against unacked seqs.
func (s *Sender) OnAck(ack uint16, sack uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ack == 0xFFFF && len(s.unacked) > 0 {
		// sentinel or real 0xFFFF; only prune if a seq wraps there
	}
	now := time.Now()
	pruned := false
	for seq, u := range s.unacked {
		_ = u
		// cumulative: seq <= ack in low-16 space, within window
		diff := int32(int16(uint16(seq) - ack)) // signed: uint16 wrap made diff always >=0, so only seq==ack ever pruned
		if diff <= 0 && diff > -32768 {
			if u.tries == 0 {
				rtt := now.Sub(u.sentAt)
				if s.srtt == 0 {
					s.srtt = rtt
				} else {
					s.srtt = s.srtt*7/8 + rtt/8
				}
			}
			delete(s.unacked, seq)
			s.ackedWin++
			pruned = true
			continue
		}
		// SACK bit i-1 => seq == ack+1+i received
		for i := uint32(1); i <= 8; i++ {
			if sack&(1<<(i-1)) != 0 && uint16(seq) == ack+uint16(1+i) {
				delete(s.unacked, seq)
				pruned = true
			}
		}
	}
	if pruned {
		s.lastAck = now
		s.adaptFEClLocked()
	}
	// Fast retransmit: SACK proves later frames arrived while the
	// gap frame (ack+1) is missing. Delivery is globally in-order,
	// so that one lost frame stalls EVERY stream until RTO; resend
	// it now instead (rate-limited per frame).
	if sack != 0 {
		for seq, u := range s.unacked {
			if uint16(seq) == ack+1 && now.Sub(u.sentAt) > 60*time.Millisecond && len(s.resendQ) < 256 {
				s.resendQ = append(s.resendQ, u.wire)
				u.sentAt = now
				u.tries++
				s.lostWin++
				s.retransmits++
				s.unacked[seq] = u
			}
		}
	}
}

// QueueRetransmits moves RTO-expired unacked frames to the resend
// queue (identical wire bytes; receiver dedups). Returns count.
func (s *Sender) QueueRetransmits(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	rto := s.rtoLocked()
	// Oldest first, capped per scan (8, not 32: scans run every
	// 50ms, so 32/scan allowed 640 duplicate resends/s — device
	// client retransmits hit 100-200/s sustained, eating the
	// query budget that should carry fresh data/polls): with
	// cumulative ACK stuck at
	// one lost gap frame, EVERY later frame expires together and
	// the old scan queued up to 256 duplicates of frames the
	// receiver already buffered (device journal: ~285 server
	// retransmits/s, responses full of duplicates, useful
	// payload ~310B/query at 1000 qps). Extended SACK in poll
	// payloads prunes buffered frames; this cap bounds the rest.
	seqs := make([]uint32, 0, len(s.unacked))
	for seq := range s.unacked {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for _, seq := range seqs {
		if n >= 8 {
			break
		}
		u := s.unacked[seq]
		// Never delete an unacked frame: delivery is globally
		// in-order, so deleting the gap frame stalls every stream
		// permanently. After many tries just resend slowly
		// (4s cap below + interleave + pacer prevent flooding);
		// the session watchdog reconnects if the path is dead.
		wait := rto << min(u.tries, 2)
		if wait > 4*time.Second {
			wait = 4 * time.Second
		}
		if now.Sub(u.sentAt) >= wait && len(s.resendQ) < 256 {
			s.resendQ = append(s.resendQ, u.wire)
			u.sentAt = now
			u.tries++
			s.lostWin++
			s.retransmits++
			s.unacked[seq] = u
			n++
		}
	}
	return n
}

func (s *Sender) streamQueuedLocked(stream uint8) int {
	n := 0
	for _, q := range s.queues {
		for _, item := range q {
			if item.stream == stream {
				n++
			}
		}
	}
	return n
}

func (s *Sender) Unacked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.unacked)
}

// QueuedBytes is payload bytes waiting to transmit (AQM input).
func (s *Sender) QueuedBytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, q := range s.queues {
		for _, item := range q {
			n += len(item.payload)
		}
	}
	for _, f := range s.pending {
		n += len(f)
	}
	for _, f := range s.resendQ {
		n += len(f)
	}
	for _, f := range s.front {
		n += len(f)
	}
	return n
}

func (s *Sender) SRTT() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.srtt
}

func (s *Sender) LastAck() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAck
}

func (s *Sender) Queued() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.pending) + len(s.resendQ) + len(s.front)
	for _, q := range s.queues {
		n += len(q)
	}
	return n
}

// QueueFin queues a stream FIN behind all already-queued data of
// that stream. FIN used to queue at high priority and overtake bulk
// data: receiver delivered FIN, closed the stream, and discarded
// the download tail (harness: 32KB of 256KB arrived).
func (s *Sender) QueueFin(stream uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queues[PriorityBulk] = append(s.queues[PriorityBulk], queued{stream: stream, priority: PriorityBulk, fin: true})
}

func (s *Sender) popLocked() *queued {
	s.slots++
	order := []Priority{PriorityHigh, PriorityNormal, PriorityBulk}
	if s.slots%8 == 0 {
		order = []Priority{PriorityBulk, PriorityHigh, PriorityNormal}
	}
	for _, p := range order {
		if len(s.queues[p]) == 0 {
			continue
		}
		// Round-robin across streams within a priority: one stream's
		// 32KB write is ~290 upstream frames; strict FIFO let it
		// head-of-line block every other stream (DNS included) for
		// seconds at carrier qps.
		idx := -1
		for i, q := range s.queues[p] {
			if q.fin && s.streamQueuedLocked(q.stream) > 1 {
				continue // data of this stream still queued ahead
			}
			if q.stream != s.lastStream[p] {
				idx = i
				break
			}
			if idx < 0 {
				idx = i
			}
		}
		if idx < 0 {
			continue
		}
		q := s.queues[p][idx]
		s.queues[p] = append(s.queues[p][:idx], s.queues[p][idx+1:]...)
		s.lastStream[p] = q.stream
		return &q
	}
	return nil
}

// TryPollFrame is PollFrame drawing from the same pacing budget as
// data: polls used to bypass the pacer (200/s on top of 1200 qps
// data), pushing total queries past the carrier cap and getting the
// whole session throttled. Nil when budget is exhausted.
func (s *Sender) TryPollFrame() []byte {
	s.mu.Lock()
	pacer := s.pacer
	s.mu.Unlock()
	if pacer != nil && !pacer.Allow() {
		return nil
	}
	return s.PollFrame()
}

// PollFrame builds an ACK-only frame. Callers should only send it when
// downstream data is expected; it still costs one query from the budget.
func (s *Sender) PollFrame() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pollSeq++
	f := Frame{Type: TypePoll, Seq: 0x800000 | (s.pollSeq & 0x7FFFFF)}
	if s.recv != nil {
		f.Ack, f.Sack = s.recv.AckState()
		// Extended SACK in the (otherwise empty) poll payload:
		// header SACK covers only 8 seqs, so one lost downstream
		// frame left hundreds of receiver-buffered frames
		// unacked at the sender, which RTO-resent them all as
		// duplicates. Bitmap covers the next ~384 seqs.
		n := s.extSackBytes
		if n == 0 {
			n = 64 // 512 seqs = MaxUnacked window
		}
		f.Payload = s.recv.extSackPayload(n)
	}
	if s.queuedLocked() {
		f.Flags |= FlagMoreData
	}
	return s.codec.Seal(f)
}

// Receiver reorders, deduplicates, FEC-recovers, and tracks ACK/SACK.
// v1 delivers globally in-order (one lost frame stalls all streams);
// v2 delivers per-stream in-order — a gap stalls only its own
// stream, other streams (and the exit reads feeding them) keep
// flowing. Global seq still drives ACK/SACK/retransmit/FEC.
type Receiver struct {
	mu         sync.Mutex
	next       uint32 // next expected global seq (ACK state)
	buffered   map[uint32]Frame
	seen       map[uint32][]byte // recent payloads for FEC
	v2         bool
	streamNext map[uint8]uint32
	streamPend map[uint8]map[uint32]Frame
}

func NewReceiver() *Receiver {
	return &Receiver{buffered: map[uint32]Frame{}, seen: map[uint32][]byte{}}
}

// Accept feeds one authenticated frame and returns payloads that became
// deliverable in order (streamID, payload).
func (r *Receiver) Accept(f Frame) []Frame {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Frame
	if f.Type == TypeParity {
		if seq, payload, err := fecRecover(f.Payload, r.seen); err == nil && seq >= r.next {
			if _, dup := r.buffered[seq]; !dup {
				stream := fecRecoverStream(f.Payload, seq)
				rec := Frame{Type: TypeData, StreamID: stream, Seq: seq, Payload: payload}
				r.buffered[seq] = rec
				r.seen[seq] = payload
				out = append(out, r.deliverLocked(rec)...)
			}
		}
		// Parity consumes a seq; mark it skippable so ACK state
		// does not stall waiting for it as data.
		if f.Seq >= r.next {
			r.buffered[f.Seq] = Frame{Type: TypeParity, Seq: f.Seq}
		}
		out = append(out, r.advanceLocked()...)
		return out
	}
	if f.Type != TypeData || f.Seq < r.next {
		return nil // poll/duplicate
	}
	if _, dup := r.buffered[f.Seq]; dup {
		return nil
	}
	if f.Seq > r.next+4096 {
		return nil // gap too large; retransmit will recover it later
	}
	r.buffered[f.Seq] = f
	r.seen[f.Seq] = append([]byte(nil), f.Payload...)
	out = append(out, r.deliverLocked(f)...)
	out = append(out, r.advanceLocked()...)
	// Bound FEC memory: keep only the last 64 payloads.
	if len(r.seen) > 128 {
		seqs := make([]int, 0, len(r.seen))
		for s := range r.seen {
			seqs = append(seqs, int(s))
		}
		sort.Ints(seqs)
		for _, s := range seqs[:len(seqs)-64] {
			delete(r.seen, uint32(s))
		}
	}
	return out
}

// advanceLocked moves cumulative ACK state over contiguous global
// seqs. In v1 it also delivers; in v2 delivery already happened
// per-stream in deliverLocked, this only prunes ACK bookkeeping.
func (r *Receiver) advanceLocked() []Frame {
	var out []Frame
	for {
		next, ok := r.buffered[r.next]
		if !ok {
			break
		}
		delete(r.buffered, r.next)
		if !r.v2 && next.Type == TypeData {
			out = append(out, next)
		}
		r.next++
	}
	return out
}

// deliverLocked: v2 per-stream in-order delivery. A lost frame
// stalls only its stream; every other stream delivers immediately
// (v1 global ordering starved the whole session behind one gap).
func (r *Receiver) deliverLocked(f Frame) []Frame {
	if !r.v2 {
		return nil // advanceLocked delivers
	}
	if len(f.Payload) < 4 {
		return nil
	}
	ss := binary.BigEndian.Uint32(f.Payload)
	fin := ss&0x80000000 != 0
	ss &^= 0x80000000
	if r.streamNext == nil {
		r.streamNext = map[uint8]uint32{}
		r.streamPend = map[uint8]map[uint32]Frame{}
	}
	next := r.streamNext[f.StreamID]
	if ss < next {
		return nil // duplicate already delivered
	}
	d := Frame{Type: TypeData, StreamID: f.StreamID, Seq: f.Seq, Payload: f.Payload[4:]}
	if fin {
		d.Flags |= FlagFin
	}
	pend := r.streamPend[f.StreamID]
	if pend == nil {
		pend = map[uint32]Frame{}
		r.streamPend[f.StreamID] = pend
	}
	pend[ss] = d
	var out []Frame
	for {
		fr, ok := pend[r.streamNext[f.StreamID]]
		if !ok {
			break
		}
		delete(pend, r.streamNext[f.StreamID])
		r.streamNext[f.StreamID]++
		out = append(out, fr)
	}
	return out
}

// HasGap reports buffered frames beyond a missing seq. While a gap
// exists the peer's unacked window fills with frames we already
// hold; only an ext-SACK poll can prune them (header SACK covers
// 8 seqs). Polls must therefore be forced during data flow, not
// just when idle — otherwise window-full stalls the ACK clock,
// exit data starves to ACK-only answers, then bursts when a poll
// finally slips through (device v0.8.43: 500B burst / 95B starve
// cycle, upstream retransmits at the 160/s RTO cap).
func (r *Receiver) HasGap() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buffered) > 0
}

// AckState returns the cumulative ACK and SACK bitmap to piggyback.
func (r *Receiver) AckState() (uint16, uint8) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ack := r.next - 1
	if r.next == 0 {
		ack = 0xFFFFFF // nothing received yet; low bits all-ones sentinel
	}
	var sack uint8
	for i := uint32(1); i <= 8; i++ {
		if _, ok := r.buffered[r.next+i]; ok { // bit i-1 = seq ack+2+i-1, gap is next
			sack |= 1 << (i - 1)
		}
	}
	return uint16(ack), sack
}

// extSackPayload: 'S' + next(4B BE) + bitmap; bit i set means
// seq next+i is buffered at the receiver (delivered once the gap
// fills), so the sender must not retransmit it. Old peers ignore
// poll payloads, so this is wire-compatible both ways.
func (r *Receiver) extSackPayload(n int) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]byte, 5+n)
	out[0] = 'S'
	binary.BigEndian.PutUint32(out[1:5], r.next)
	for i := 0; i < n*8; i++ {
		if _, ok := r.buffered[r.next+uint32(i)]; ok {
			out[5+i/8] |= 1 << (uint(i) % 8)
		}
	}
	return out
}

// OnExtSack prunes unacked frames the receiver already buffers.
func (s *Sender) OnExtSack(next uint32, bitmap []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := false
	for seq := range s.unacked {
		if seq < next {
			delete(s.unacked, seq)
			s.ackedWin++
			pruned = true
			continue
		}
		i := seq - next
		if int(i/8) < len(bitmap) && bitmap[i/8]&(1<<(i%8)) != 0 {
			delete(s.unacked, seq)
			s.ackedWin++
			pruned = true
		}
	}
	if pruned {
		s.lastAck = time.Now()
		s.adaptFEClLocked()
	}
}
