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

// Bonded streams: one TCP connection split across all live tunnel
// sessions. Without this, round-robin only helps parallel connections —
// a single video/download flow still rides one DNS session and buffers.
// The client opens one leg per session to the bond server on the VPS
// (127.0.0.1:1081, reached through each session's SOCKS upstream),
// frames the byte stream with sequence numbers, and both ends reorder.
//
// Wire format per leg:
//   header: "NBND1" + bondID[16] + targetLen[1] + target "host:port"
//   frame:  seq[4] + len[2] + payload   (len 0xFFFF = EOF)

const bondAddrRaw = "\x01\x7f\x00\x00\x01\x04\x39" // 127.0.0.1:1081

func (b *balancer) bondedConnect(host string, port int, raw []byte) (net.Conn, error) {
	infos := b.pool.all()
	if len(infos) < 2 {
		return b.dialViaSession(raw)
	}
	var bondID [16]byte
	if _, err := rand.Read(bondID[:]); err != nil {
		return b.dialViaSession(raw)
	}
	target := net.JoinHostPort(host, itoa(port))
	var legs []bondLeg
	for _, info := range infos {
		leg, err := socksDial(info.addr, []byte(bondAddrRaw))
		if err != nil {
			continue
		}
		leg.SetDeadline(time.Now().Add(15 * time.Second))
		hdr := []byte("NBND1")
		hdr = append(hdr, bondID[:]...)
		hdr = append(hdr, byte(info.mtu/100))
		hdr = append(hdr, byte(len(target)))
		hdr = append(hdr, target...)
		if _, err := leg.Write(hdr); err != nil {
			leg.Close()
			continue
		}
		// Server replies 1 byte: 0 = upstream connected.
		var ack [1]byte
		if _, err := io.ReadFull(leg, ack[:]); err != nil || ack[0] != 0 {
			leg.Close()
			continue
		}
		leg.SetDeadline(time.Time{})
		legs = append(legs, bondLeg{conn: leg, mtu: info.mtu})
	}
	if len(legs) == 0 {
		return b.dialViaSession(raw)
	}
	return &bondConn{legs: legs, recv: newReorder()}, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

type reorder struct {
	mu      sync.Mutex
	cond    *sync.Cond
	next    uint32
	pending map[uint32][]byte
	eofSeq  int64
	buf     []byte
	closed  bool
}

func newReorder() *reorder {
	r := &reorder{pending: make(map[uint32][]byte), eofSeq: -1}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *reorder) push(seq uint32, data []byte) {
	r.mu.Lock()
	if data == nil {
		r.eofSeq = int64(seq)
	} else {
		r.pending[seq] = data
	}
	for {
		chunk, ok := r.pending[r.next]
		if !ok {
			break
		}
		delete(r.pending, r.next)
		r.next++
		r.buf = append(r.buf, chunk...)
	}
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *reorder) fail() {
	r.mu.Lock()
	r.closed = true
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *reorder) read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.buf) == 0 {
		if r.eofSeq >= 0 && int64(r.next) >= r.eofSeq {
			return 0, io.EOF
		}
		if r.closed {
			return 0, io.EOF
		}
		r.cond.Wait()
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

type bondLeg struct {
	conn net.Conn
	mtu  int
}

type bondConn struct {
	legs    []bondLeg
	credits []int
	recv    *reorder
	once    sync.Once
	sendSeq uint32
	legIdx  int
	mu      sync.Mutex
}

func (c *bondConn) startReaders() {
	for _, l := range c.legs {
		go func(leg net.Conn) {
			var head [6]byte
			for {
				if _, err := io.ReadFull(leg, head[:]); err != nil {
					c.recv.fail()
					return
				}
				seq := binary.BigEndian.Uint32(head[0:4])
				length := binary.BigEndian.Uint16(head[4:6])
				if length == 0xFFFF {
					c.recv.push(seq, nil)
					return
				}
				data := make([]byte, length)
				if _, err := io.ReadFull(leg, data); err != nil {
					c.recv.fail()
					return
				}
				c.recv.push(seq, data)
			}
		}(l.conn)
	}
}

func (c *bondConn) Read(p []byte) (int, error) {
	c.once.Do(c.startReaders)
	return c.recv.read(p)
}

// Write schedules frames weighted by each pipe's MTU: a 1400 pipe gets
// roughly 3x the bytes of a 512 pipe, in proportionally larger chunks,
// so slow pipes never hold up reordering (head-of-line blocking).
func (c *bondConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.credits == nil {
		c.credits = make([]int, len(c.legs))
	}
	total := 0
	for len(p) > 0 {
		// Smooth weighted round-robin pick.
		best := 0
		for i, l := range c.legs {
			c.credits[i] += l.mtu
			if c.credits[i] > c.credits[best] {
				best = i
			}
		}
		leg := c.legs[best]
		c.credits[best] -= 1400
		chunkSize := leg.mtu * 6
		if chunkSize < 2048 {
			chunkSize = 2048
		}
		if chunkSize > 8192 {
			chunkSize = 8192
		}
		chunk := p
		if len(chunk) > chunkSize {
			chunk = chunk[:chunkSize]
		}
		frame := make([]byte, 6+len(chunk))
		binary.BigEndian.PutUint32(frame[0:4], c.sendSeq)
		binary.BigEndian.PutUint16(frame[4:6], uint16(len(chunk)))
		copy(frame[6:], chunk)
		if _, err := leg.conn.Write(frame); err != nil {
			// Retry the same frame on another pipe.
			var err2 error
			for _, other := range c.legs {
				if _, err2 = other.conn.Write(frame); err2 == nil {
					break
				}
			}
			if err2 != nil {
				return total, err2
			}
		}
		c.sendSeq++
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *bondConn) Close() error {
	c.mu.Lock()
	frame := make([]byte, 6)
	binary.BigEndian.PutUint32(frame[0:4], c.sendSeq)
	binary.BigEndian.PutUint16(frame[4:6], 0xFFFF)
	if len(c.legs) > 0 {
		c.legs[0].conn.Write(frame)
	}
	c.mu.Unlock()
	for _, leg := range c.legs {
		leg.conn.Close()
	}
	c.recv.fail()
	return nil
}

func (c *bondConn) LocalAddr() net.Addr  { return c.legs[0].conn.LocalAddr() }
func (c *bondConn) RemoteAddr() net.Addr { return c.legs[0].conn.RemoteAddr() }
func (c *bondConn) SetDeadline(t time.Time) error {
	for _, leg := range c.legs {
		leg.conn.SetDeadline(t)
	}
	return nil
}
func (c *bondConn) SetReadDeadline(t time.Time) error {
	for _, leg := range c.legs {
		leg.conn.SetReadDeadline(t)
	}
	return nil
}
func (c *bondConn) SetWriteDeadline(t time.Time) error {
	for _, leg := range c.legs {
		leg.conn.SetWriteDeadline(t)
	}
	return nil
}

var errBond = errors.New("bond failed")
