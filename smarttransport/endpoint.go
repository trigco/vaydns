package smarttransport

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Endpoint is one side of a smart-transport session: stream mux over
// Sender/Receiver with retransmission. Stream payload protocol: the
// first payload on a stream is the SOCKS5 request bytes (client ->
// server) / SOCKS5 reply (server -> client); after that, raw TCP
// bytes. This reuses the existing SOCKS exit (microsocks) unchanged.
type Endpoint struct {
	codec  *Codec
	sender *Sender
	recv   *Receiver

	mu         sync.Mutex
	streams    map[uint8]*Stream
	nextID     uint8
	serverSide bool
	closedIDs  map[uint8]time.Time // stream-ID reuse quarantine
	// OnNewStream (server side) is called for a stream opened by peer.
	OnNewStream        func(*Stream)
	closed             bool
	chunk              int // default Write chunk (upstream query payload)
	bytesUp            int64
	bytesDown          int64
	lastRetransmitScan atomic.Int64
	moreDataUntil      atomic.Int64 // server signalled queued downstream
}

func NewEndpoint(key []byte, serverSide bool, qps float64) (*Endpoint, error) {
	codec, err := NewCodec(key, serverSide)
	if err != nil {
		return nil, err
	}
	recv := NewReceiver()
	fecGroup := 0
	if serverSide {
		fecGroup = DefaultGroupSize // downstream FEC only
	}
	var pacer *Pacer
	if qps > 0 {
		pacer = NewPacer(qps)
	}
	snd := NewSender(codec, pacer, fecGroup, recv)
	if serverSide {
		// ExtSACK must cover the whole in-flight window both ways:
		// 16B (128 seqs) vs a 512-frame window left upstream frames
		// beyond gap+128 unpruned, RTO-resent as duplicates at
		// 100+/s on device while answers went ACK-only.
		snd.extSackBytes = 64
	}
	return &Endpoint{
		codec: codec, recv: recv, serverSide: serverSide,
		sender:  snd,
		streams: map[uint8]*Stream{}, nextID: 1, chunk: 100,
		closedIDs: map[uint8]time.Time{},
	}, nil
}

// HandleWire authenticates one inbound frame, prunes retransmission
// state from its piggyback ACK, delivers in-order payloads to streams.
func (e *Endpoint) HandleWire(wire []byte) error {
	f, err := e.codec.Open(wire)
	if err != nil {
		return err
	}
	if f.Flags&FlagMoreData != 0 {
		// Server has more queued: keep polling at full rate.
		// Timestamp (not bool) because 256 workers' responses
		// arrive out of order; a stale clear must not stop polls.
		e.moreDataUntil.Store(time.Now().Add(600 * time.Millisecond).UnixNano())
	}
	e.sender.OnAck(f.Ack, f.Sack)
	if f.Type == TypePoll && len(f.Payload) > 5 && f.Payload[0] == 'S' {
		next := uint32(f.Payload[1])<<24 | uint32(f.Payload[2])<<16 |
			uint32(f.Payload[3])<<8 | uint32(f.Payload[4])
		e.sender.OnExtSack(next, f.Payload[5:])
	}
	for _, d := range e.recv.Accept(f) {
		e.deliver(d)
	}
	return nil
}

// Stats returns cumulative stream payload bytes (diagnostics UI;
// without these the app showed DOWN/UP as dashes in smart mode).
func (e *Endpoint) Stats() (up, down int64, activeStreams int) {
	e.mu.Lock()
	activeStreams = len(e.streams)
	e.mu.Unlock()
	return atomic.LoadInt64(&e.bytesUp), atomic.LoadInt64(&e.bytesDown), activeStreams
}

// RequeueFront puts a sealed frame back at the head of the send
// queue (it did not fit the current response budget; dropping it
// would stall the stream until RTO retransmit).
func (e *Endpoint) RequeueFront(wire []byte) {
	e.sender.mu.Lock()
	e.sender.front = append([][]byte{wire}, e.sender.front...)
	e.sender.mu.Unlock()
}

func (e *Endpoint) deliver(d Frame) {
	atomic.AddInt64(&e.bytesDown, int64(len(d.Payload)))
	e.mu.Lock()
	st, ok := e.streams[d.StreamID]
	if !ok {
		// Late frame for a closed stream must not create a phantom:
		// client-side unknown IDs are always late data/FIN (streams
		// are opened locally); server-side only a SOCKS CONNECT
		// request opens a stream. Phantom streams ate IDs and a
		// reused ID then received the old stream's FIN = drop.
		if !e.serverSide || len(d.Payload) < 4 || d.Payload[0] != 5 || d.Payload[1] != 1 {
			e.mu.Unlock()
			return
		}
		st = newStream(e, d.StreamID)
		e.streams[d.StreamID] = st
		cb := e.OnNewStream
		e.mu.Unlock()
		if cb != nil {
			go cb(st)
		}
	} else {
		e.mu.Unlock()
	}
	st.inbound(d.Payload, d.Flags&FlagFin != 0 || len(d.Payload) == 0)
}

// OpenStream allocates a client stream ID (1..255, wraps skipping in-use).
func (e *Endpoint) OpenStream() (*Stream, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := 0; i < 255; i++ {
		id := e.nextID
		e.nextID++
		if e.nextID == 0 {
			e.nextID = 1
		}
		if t, closed := e.closedIDs[id]; closed && time.Since(t) < 10*time.Second {
			continue // ID quarantine: late frames of prior stream
		}
		if _, used := e.streams[id]; !used {
			st := newStream(e, id)
			e.streams[id] = st
			return st, nil
		}
	}
	return nil, errors.New("smarttransport: no free stream")
}

// SetV2 enables per-stream ordering (ST2 handshake). Must be set
// before any stream data is queued/delivered.
func (e *Endpoint) SetV2() {
	e.sender.mu.Lock()
	e.sender.v2 = true
	e.sender.mu.Unlock()
	e.recv.mu.Lock()
	e.recv.v2 = true
	e.recv.mu.Unlock()
}

// SetChunk sets the default stream Write chunk size. The client sets
// it from the query-name capacity of its domain (see DNSClient).
func (e *Endpoint) SetChunk(n int) {
	if n >= 32 { // name-based carriers chunk ~52B
		e.chunk = n
		e.sender.mu.Lock()
		e.sender.maxPayload = n
		// Name-based carriers chunk ~64B: a parity frame (130B)
		// costs a whole extra answer and its requeue ordering
		// corrupts recovery; retransmit alone is cheaper there.
		if n < 100 {
			e.sender.fec = nil
		} else if e.serverSide && e.sender.fec == nil {
			e.sender.fec = newFECEncoder(DefaultGroupSize) // chunk grew back
		}
		e.sender.mu.Unlock()
	}
}

// Close marks the endpoint dead and fins all streams (server session
// expiry); blocked readers/writers wake up.
func (e *Endpoint) Close() {
	e.mu.Lock()
	e.closed = true
	streams := make([]*Stream, 0, len(e.streams))
	for _, st := range e.streams {
		streams = append(streams, st)
	}
	e.streams = map[uint8]*Stream{}
	e.mu.Unlock()
	for _, st := range streams {
		st.mu.Lock()
		st.fin = true
		st.cond.Broadcast()
		st.mu.Unlock()
	}
}

func (e *Endpoint) removeStream(id uint8) {
	e.mu.Lock()
	delete(e.streams, id)
	e.closedIDs[id] = time.Now()
	e.mu.Unlock()
}

// SRTT / LastAckProgress expose sender health for pump timeout and
// the session watchdog (upload-heavy sessions make ACK progress
// with almost no downstream payload; that is not a stall).
func (e *Endpoint) SRTT() time.Duration        { return e.sender.SRTT() }
func (e *Endpoint) LastAckProgress() time.Time { return e.sender.LastAck() }

// NextOutbound returns the next sealed frame (data/parity/retransmit),
// queueing RTO retransmits first. Nil when pacing/idle.
func (e *Endpoint) NextOutbound() []byte {
	// 128 pump workers call this in a spin when pacing is exhausted;
	// scanning the unacked map on every call burns CPU. RTO is
	// >=500ms, so a 50ms scan cadence loses nothing.
	now := time.Now().UnixNano()
	last := e.lastRetransmitScan.Load()
	if now-last > int64(50*time.Millisecond) && e.lastRetransmitScan.CompareAndSwap(last, now) {
		e.sender.QueueRetransmits(time.Now())
	}
	return e.sender.Next()
}

// PollFrame is an ACK-only query; send only when downstream expected.
func (e *Endpoint) PollFrame() []byte { return e.sender.PollFrame() }

// TryPollFrame is PollFrame within the pacing budget (client pump).
func (e *Endpoint) TryPollFrame() []byte { return e.sender.TryPollFrame() }

// NeedsSackPoll: receiver gap exists, peer needs our ext-SACK bitmap
// now or its in-flight window fills with already-buffered frames.
func (e *Endpoint) NeedsSackPoll() bool { return e.recv.HasGap() }

// MoreData reports the server recently signalled queued downstream.
func (e *Endpoint) MoreData() bool {
	return time.Now().UnixNano() < e.moreDataUntil.Load()
}

func (e *Endpoint) Queued() int { return e.sender.Queued() }

// QueuedBytes is payload bytes waiting to transmit (hold-to-fill).
func (e *Endpoint) QueuedBytes() int { return e.sender.QueuedBytes() }

// Retransmits is the cumulative fast+RTO retransmit count
// (telemetry: share of queries spent resending old frames).
func (e *Endpoint) Retransmits() int64 {
	e.sender.mu.Lock()
	defer e.sender.mu.Unlock()
	return e.sender.retransmits
}
func (e *Endpoint) Unacked() int { return e.sender.Unacked() }

// Stream is a reliable ordered byte stream (net.Conn-like subset).
type Stream struct {
	ep *Endpoint
	ID uint8

	mu      sync.Mutex
	cond    *sync.Cond
	buf     []byte
	fin     bool
	closed  bool
	prio    Priority
	prioSet bool // explicit priority (DNS) — heuristic must not override
	written int64
}

func newStream(ep *Endpoint, id uint8) *Stream {
	s := &Stream{ep: ep, ID: id, prio: PriorityNormal}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *Stream) SetPriority(p Priority) { s.prio = p; s.prioSet = true }

func (s *Stream) inbound(p []byte, fin bool) {
	s.mu.Lock()
	s.buf = append(s.buf, p...)
	if fin {
		s.fin = true
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.buf) == 0 {
		if s.fin || s.closed {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// Write chunks into upstream-sized payloads (endpoint chunk, sized to
// the query-name capacity; 100B default).
func (s *Stream) Write(p []byte) (int, error) { return s.WriteChunked(p, s.ep.chunk) }

func (s *Stream) WriteChunked(p []byte, chunk int) (int, error) {
	if chunk <= 0 {
		chunk = 100
	}
	total := len(p)
	atomic.AddInt64(&s.ep.bytesUp, int64(total))
	// Small writes are TCP ACKs / requests / DNS: always high
	// priority, never demoted by the bulk heuristic and never
	// AQM-blocked. The old heuristic counted ACK bytes toward
	// 'written', so a download stream's ACKs turned Bulk after
	// 256KB, queued behind upload bulk, and the AQM cap blocked
	// io.Copy — exit TCP window closed, server queue starved,
	// answers went ACK-only (~50B) at 1000 qps on device.
	smallWrite := total <= 512 && !s.prioSet
	// AQM backpressure by queued BYTES, checked per chunk: the old
	// 512-frame cap let ~450KB of downstream queue ahead of the
	// carrier budget = ~1.8s bufferbloat (device loaded latency
	// 1000ms at 2Mbps). Cap near the bandwidth-delay product:
	// downstream ~128KB, upstream ~48KB. Blocking here closes the
	// exit TCP window / pauses tun2socks instead of queueing.
	capBytes := 96 * 1024
	if chunk > 200 {
		capBytes = 192 * 1024
	}
	for len(p) > 0 {
		// Priority heuristic per chunk: first bytes (request,
		// poster) high, bulk demotes mid-write. Explicit priority
		// (DNS) always wins. Thresholds tightened: 32KB-high let
		// every speedtest flow claim high priority.
		s.mu.Lock()
		n := chunk
		if n > len(p) {
			n = len(p)
		}
		s.written += int64(n)
		w := s.written
		s.mu.Unlock()
		if smallWrite {
			s.prio = PriorityHigh
		} else if !s.prioSet {
			switch {
			case w <= 8*1024:
				s.prio = PriorityHigh
			case w > 256*1024:
				s.prio = PriorityBulk
			default:
				s.prio = PriorityNormal
			}
		}
		// Upstream high-priority writes (TCP ACKs, requests) bypass
		// the cap: v0.8.36's 48KB upstream cap blocked ACKs behind
		// upload bulk, stalling the download window (loaded
		// latency 1.2s, FAST 440Kbps). Downstream stays capped.
		if !(smallWrite && chunk <= 200) && !(chunk <= 200 && s.prio == PriorityHigh) {
			for s.ep.sender.QueuedBytes() > capBytes && !s.ep.closed {
				time.Sleep(2 * time.Millisecond)
			}
		}
		s.ep.sender.Queue(s.ID, s.prio, p[:n])
		p = p[n:]
	}
	return total, nil
}

func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
	s.ep.sender.QueueFin(s.ID)
	s.ep.removeStream(s.ID)
	return nil
}

var _ net.Conn = (*streamConn)(nil)

type streamConn struct{ *Stream }

func (c streamConn) LocalAddr() net.Addr                { return dummyAddr{} }
func (c streamConn) RemoteAddr() net.Addr               { return dummyAddr{} }
func (c streamConn) SetDeadline(t time.Time) error      { return nil }
func (c streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c streamConn) SetWriteDeadline(t time.Time) error { return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "smarttransport" }
func (dummyAddr) String() string  { return "smarttransport" }

// Conn wraps the stream as net.Conn for io.Copy with TCP/SOCKS exits.
func (s *Stream) Conn() net.Conn { return streamConn{s} }
