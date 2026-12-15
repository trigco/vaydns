package mobile

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Persistent multiplexed super-pipe ("QUIC-like" streams over bonded DNS
// pipes). The previous design opened one bonded leg per pipe *per TCP
// connection*: every webpage flow paid up to 12 DNS-tunnel handshakes,
// which killed page-load latency and made multiplexing feel absent.
//
// Now legs are opened once per pipe and kept alive. Every flow is a
// stream (2-byte ID) framed over the shared legs, weighted by pipe MTU,
// reordered per stream at the far end. Opening a flow costs one small
// OPEN frame — no handshake round trip — and data can flow immediately.
// Frame header is 8 bytes per up-to-8KB chunk (<0.1% overhead); the real
// overhead in DNS tunneling is the DNS encoding itself, not framing.
//
// Leg header: "NMUX1" + muxID[16] + mtu/100[1]
// Frame: streamID[2] seq[4] len[2] payload   (len 0xFFFE=OPEN, 0xFFFF=CLOSE)

const (
	frameOpen  = 0xFFFE
	frameClose = 0xFFFF
)

type muxLeg struct {
	conn net.Conn
	mtu  int
	addr string
}

type mux struct {
	balancer *balancer
	id       [16]byte
	mu       sync.Mutex
	legs     map[string]*muxLeg
	credits  map[string]int
	streams  map[uint16]*muxStream
	nextID   uint16
}

var (
	globalMuxMu sync.Mutex
	globalMux   *mux
)

func getMux(b *balancer) *mux {
	globalMuxMu.Lock()
	defer globalMuxMu.Unlock()
	if globalMux == nil || globalMux.balancer != b {
		m := &mux{
			balancer: b,
			legs:     make(map[string]*muxLeg),
			credits:  make(map[string]int),
			streams:  make(map[uint16]*muxStream),
			nextID:   1,
		}
		rand.Read(m.id[:])
		globalMux = m
	}
	return globalMux
}

// ensureLegs dials a persistent leg for every live pipe not yet covered,
// and drops legs whose pipe died.
func (m *mux) ensureLegs() int {
	infos := m.balancer.pool.all()
	live := make(map[string]bool)
	for _, info := range infos {
		live[info.addr] = true
	}
	m.mu.Lock()
	for addr, leg := range m.legs {
		if !live[addr] {
			leg.conn.Close()
			delete(m.legs, addr)
		}
	}
	m.mu.Unlock()
	for _, info := range infos {
		m.mu.Lock()
		_, exists := m.legs[info.addr]
		m.mu.Unlock()
		if exists {
			continue
		}
		leg, err := socksDial(info.addr, []byte(bondAddrRaw))
		if err != nil {
			continue
		}
		hdr := []byte("NMUX1")
		hdr = append(hdr, m.id[:]...)
		hdr = append(hdr, byte(info.mtu/100))
		leg.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := leg.Write(hdr); err != nil {
			leg.Close()
			continue
		}
		var ack [1]byte
		if _, err := io.ReadFull(leg, ack[:]); err != nil || ack[0] != 0 {
			leg.Close()
			continue
		}
		leg.SetDeadline(time.Time{})
		ml := &muxLeg{conn: leg, mtu: info.mtu, addr: info.addr}
		m.mu.Lock()
		m.legs[info.addr] = ml
		m.mu.Unlock()
		go m.readLeg(ml)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.legs)
}

func (m *mux) readLeg(leg *muxLeg) {
	var head [8]byte
	for {
		if _, err := io.ReadFull(leg.conn, head[:]); err != nil {
			m.mu.Lock()
			delete(m.legs, leg.addr)
			m.mu.Unlock()
			return
		}
		streamID := binary.BigEndian.Uint16(head[0:2])
		seq := binary.BigEndian.Uint32(head[2:6])
		length := binary.BigEndian.Uint16(head[6:8])
		var data []byte
		if length != frameClose && length != frameOpen {
			data = make([]byte, length)
			if _, err := io.ReadFull(leg.conn, data); err != nil {
				return
			}
		}
		m.mu.Lock()
		stream := m.streams[streamID]
		m.mu.Unlock()
		if stream == nil {
			continue
		}
		if length == frameClose {
			stream.recv.push(seq, nil)
		} else {
			stream.recv.push(seq, data)
		}
	}
}

// writeFrame schedules a frame on a leg weighted by pipe MTU and returns
// the leg used (for chunk sizing).
func (m *mux) writeFrame(streamID uint16, seq uint32, payload []byte, kind uint16) error {
	frame := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], streamID)
	binary.BigEndian.PutUint32(frame[2:6], seq)
	binary.BigEndian.PutUint16(frame[6:8], kind)
	copy(frame[8:], payload)

	m.mu.Lock()
	if len(m.legs) == 0 {
		m.mu.Unlock()
		return errors.New("mux: no legs")
	}
	var best *muxLeg
	for _, leg := range m.legs {
		m.credits[leg.addr] += leg.mtu
		if best == nil || m.credits[leg.addr] > m.credits[best.addr] {
			best = leg
		}
	}
	m.credits[best.addr] -= 1400
	legs := make([]*muxLeg, 0, len(m.legs))
	legs = append(legs, best)
	for _, leg := range m.legs {
		if leg != best {
			legs = append(legs, leg)
		}
	}
	m.mu.Unlock()

	var err error
	for _, leg := range legs {
		if _, err = leg.conn.Write(frame); err == nil {
			return nil
		}
	}
	return err
}

func (m *mux) chunkSize() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	max := 2048
	for _, leg := range m.legs {
		if s := leg.mtu * 6; s > max {
			max = s
		}
	}
	if max > 8192 {
		max = 8192
	}
	return max
}

func (m *mux) open(target string) (net.Conn, error) {
	if m.ensureLegs() == 0 {
		return nil, errors.New("mux: no live pipes")
	}
	m.mu.Lock()
	id := m.nextID
	m.nextID += 2
	if m.nextID == 0 {
		m.nextID = 1
	}
	stream := &muxStream{mux: m, id: id, recv: newReorder()}
	m.streams[id] = stream
	m.mu.Unlock()
	if err := m.writeFrame(id, 0xFFFFFFFF, []byte(target), uint16(len(target))); err != nil {
		m.mu.Lock()
		delete(m.streams, id)
		m.mu.Unlock()
		return nil, err
	}
	return stream, nil
}

type muxStream struct {
	mux     *mux
	id      uint16
	recv    *reorder
	mu      sync.Mutex
	sendSeq uint32
	closed  bool
}

func (s *muxStream) Read(p []byte) (int, error) { return s.recv.read(p) }

func (s *muxStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	chunkSize := s.mux.chunkSize()
	for len(p) > 0 {
		chunk := p
		if len(chunk) > chunkSize {
			chunk = chunk[:chunkSize]
		}
		if err := s.mux.writeFrame(s.id, s.sendSeq, chunk, uint16(len(chunk))); err != nil {
			return total, err
		}
		s.sendSeq++
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *muxStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	seq := s.sendSeq
	s.mu.Unlock()
	s.mux.writeFrame(s.id, seq, nil, frameClose)
	s.mux.mu.Lock()
	delete(s.mux.streams, s.id)
	s.mux.mu.Unlock()
	s.recv.fail()
	return nil
}

func (s *muxStream) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (s *muxStream) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (s *muxStream) SetDeadline(t time.Time) error      { return nil }
func (s *muxStream) SetReadDeadline(t time.Time) error  { return nil }
func (s *muxStream) SetWriteDeadline(t time.Time) error { return nil }

// muxConnect is the balancer entry point: every flow becomes a stream on
// the persistent super-pipe; falls back to a direct session dial.
func (b *balancer) muxConnect(host string, port int, raw []byte) (net.Conn, error) {
	target := net.JoinHostPort(host, itoa(port))
	conn, err := getMux(b).open(target)
	if err == nil {
		return conn, nil
	}
	return b.dialViaSession(raw)
}
