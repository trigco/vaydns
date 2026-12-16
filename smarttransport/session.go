package smarttransport

import (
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
	burst := qps / 10
	if burst < 1 {
		burst = 1
	}
	return &Pacer{qps: qps, burst: burst, tokens: burst, last: time.Now(), now: time.Now}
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
}

// Sender assigns sequence numbers, piggybacks ACK+SACK on every frame,
// schedules streams by priority, and appends FEC parity downstream.
type Sender struct {
	mu      sync.Mutex
	codec   *Codec
	pacer   *Pacer
	seq     uint32
	queues  [3][]queued
	fec     *fecEncoder // nil = no FEC (upstream)
	recv    *Receiver   // for piggyback ACK state
	pending [][]byte    // sealed parity waiting for pacing budget
}

func NewSender(codec *Codec, pacer *Pacer, fecGroup int, recv *Receiver) *Sender {
	s := &Sender{codec: codec, pacer: pacer, recv: recv}
	if fecGroup > 0 {
		s.fec = newFECEncoder(fecGroup)
	}
	return s
}

func (s *Sender) Queue(stream uint8, prio Priority, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]byte(nil), payload...)
	s.queues[prio] = append(s.queues[prio], queued{stream, prio, cp})
}

// Next returns the next sealed frame to transmit, or nil if the pacing
// budget is exhausted or nothing is queued. High priority drains first,
// but bulk still gets 1 in 8 slots so downloads never starve.
func (s *Sender) Next() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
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
		return nil
	}
	if s.pacer != nil && !s.pacer.Allow() {
		s.queues[q.priority] = append([]queued{*q}, s.queues[q.priority]...)
		return nil
	}
	f := Frame{Type: TypeData, StreamID: q.stream, Seq: s.seq, Payload: q.payload}
	s.seq++
	switch q.priority {
	case PriorityHigh:
		f.Flags |= FlagPriorityHigh
	case PriorityBulk:
		f.Flags |= FlagPriorityBulk
	}
	if s.recv != nil {
		f.Ack, f.Sack = s.recv.AckState()
	}
	if s.fec != nil {
		if parity := s.fec.add(f); parity != nil {
			parity.Seq = s.seq
			s.seq++
			if s.recv != nil {
				parity.Ack, parity.Sack = s.recv.AckState()
			}
			s.pending = append(s.pending, s.codec.Seal(*parity))
		}
	}
	return s.codec.Seal(f)
}

var slotCounter int

func (s *Sender) popLocked() *queued {
	slotCounter++
	order := []Priority{PriorityHigh, PriorityNormal, PriorityBulk}
	if slotCounter%8 == 0 {
		order = []Priority{PriorityBulk, PriorityHigh, PriorityNormal}
	}
	for _, p := range order {
		if len(s.queues[p]) > 0 {
			q := s.queues[p][0]
			s.queues[p] = s.queues[p][1:]
			return &q
		}
	}
	return nil
}

// PollFrame builds an ACK-only frame. Callers should only send it when
// downstream data is expected; it still costs one query from the budget.
func (s *Sender) PollFrame() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := Frame{Type: TypePoll, Seq: s.seq}
	s.seq++
	if s.recv != nil {
		f.Ack, f.Sack = s.recv.AckState()
	}
	return s.codec.Seal(f)
}

// Receiver reorders, deduplicates, FEC-recovers, and tracks ACK/SACK.
type Receiver struct {
	mu       sync.Mutex
	next     uint32 // next expected seq
	buffered map[uint32]Frame
	seen     map[uint32][]byte // recent payloads for FEC
}

func NewReceiver() *Receiver {
	return &Receiver{buffered: map[uint32]Frame{}, seen: map[uint32][]byte{}}
}

// Accept feeds one authenticated frame and returns payloads that became
// deliverable in order (streamID, payload).
func (r *Receiver) Accept(f Frame) []Frame {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f.Type == TypeParity {
		if seq, payload, err := fecRecover(f.Payload, r.seen); err == nil {
			stream := fecRecoverStream(f.Payload, seq)
			f = Frame{Type: TypeData, StreamID: stream, Seq: seq, Payload: payload}
		} else {
			return nil
		}
	}
	if f.Type != TypeData || f.Seq < r.next {
		return nil // poll/duplicate
	}
	if _, dup := r.buffered[f.Seq]; dup {
		return nil
	}
	r.buffered[f.Seq] = f
	r.seen[f.Seq] = f.Payload
	var out []Frame
	for {
		next, ok := r.buffered[r.next]
		if !ok {
			break
		}
		delete(r.buffered, r.next)
		out = append(out, next)
		r.next++
	}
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
