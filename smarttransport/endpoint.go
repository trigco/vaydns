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

	mu      sync.Mutex
	streams map[uint8]*Stream
	nextID  uint8
	// OnNewStream (server side) is called for a stream opened by peer.
	OnNewStream        func(*Stream)
	closed             bool
	chunk              int // default Write chunk (upstream query payload)
	bytesUp            int64
	bytesDown          int64
	lastRetransmitScan atomic.Int64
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
	return &Endpoint{
		codec: codec, recv: recv,
		sender:  NewSender(codec, pacer, fecGroup, recv),
		streams: map[uint8]*Stream{}, nextID: 1, chunk: 100,
	}, nil
}

// HandleWire authenticates one inbound frame, prunes retransmission
// state from its piggyback ACK, delivers in-order payloads to streams.
func (e *Endpoint) HandleWire(wire []byte) error {
	f, err := e.codec.Open(wire)
	if err != nil {
		return err
	}
	e.sender.OnAck(f.Ack, f.Sack)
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
	e.sender.resendQ = append([][]byte{wire}, e.sender.resendQ...)
	e.sender.mu.Unlock()
}

func (e *Endpoint) deliver(d Frame) {
	atomic.AddInt64(&e.bytesDown, int64(len(d.Payload)))
	e.mu.Lock()
	st, ok := e.streams[d.StreamID]
	if !ok {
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
		if _, used := e.streams[id]; !used {
			st := newStream(e, id)
			e.streams[id] = st
			return st, nil
		}
	}
	return nil, errors.New("smarttransport: no free stream")
}

// SetChunk sets the default stream Write chunk size. The client sets
// it from the query-name capacity of its domain (see DNSClient).
func (e *Endpoint) SetChunk(n int) {
	if n >= 64 {
		e.chunk = n
		e.sender.mu.Lock()
		e.sender.maxPayload = n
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
	e.mu.Unlock()
}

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

func (e *Endpoint) Queued() int  { return e.sender.Queued() }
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
	// Backpressure: cap queued frames so a fast exit cannot balloon
	// memory / bufferbloat latency ahead of the qps budget. 512
	// frames is already ~0.5s of carrier budget; 2048 queued
	// upstream frames meant seconds of latency for everything new.
	for s.ep.sender.Queued() > 512 && !s.ep.closed {
		time.Sleep(5 * time.Millisecond)
	}
	// Priority heuristic: a stream's first bytes (request, poster,
	// thumbnail) go high; bulk transfers demote themselves. An
	// explicitly-set priority (DNS lookups) always wins.
	s.mu.Lock()
	s.written += int64(total)
	w := s.written
	s.mu.Unlock()
	if !s.prioSet {
		switch {
		case w <= 32*1024:
			s.prio = PriorityHigh
		case w > 1024*1024:
			s.prio = PriorityBulk
		default:
			s.prio = PriorityNormal
		}
	}
	for len(p) > 0 {
		n := chunk
		if n > len(p) {
			n = len(p)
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
