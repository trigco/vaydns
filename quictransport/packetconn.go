package quictransport

import (
	"errors"
	"net"
	"sync"
	"time"
)

// PacketConn adapts fragment transport to net.PacketConn for quic-go.
// SendFrag is supplied by the DNS layer (or harness). Sent fragments
// are cached so peer NACKs can retransmit exactly the missing ones.
type PacketConn struct {
	SendFrag func([]byte) error
	Parity   int // RS parity fragments per packet
	reasm    *Reassembler
	seq      uint32
	mu       sync.Mutex
	cache    map[uint32][][]byte
	order    []uint32
	inbox    chan []byte
	closed   chan struct{}
	local    net.Addr
	remote   net.Addr
	fragSize int
}

type Addr string

func (a Addr) Network() string { return "dns-quic" }
func (a Addr) String() string  { return string(a) }

func NewPacketConn(local, remote string, send func([]byte) error, fragSize int) *PacketConn {
	c := &PacketConn{SendFrag: send, Parity: 3, reasm: NewReassembler(),
		cache: map[uint32][][]byte{}, inbox: make(chan []byte, 1024),
		closed: make(chan struct{}), local: Addr(local), remote: Addr(remote), fragSize: fragSize}
	go c.nackLoop()
	return c
}

// nackLoop asks the peer to retransmit missing fragments. Interval
// well under carrier RTT so recovery starts early; Missing() rate
// limits per packet.
func (c *PacketConn) nackLoop() {
	t := time.NewTicker(40 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-t.C:
			if c.SendFrag == nil {
				continue
			}
			if m := c.reasm.Missing(70*time.Millisecond, 16); len(m) > 0 {
				c.SendFrag(NackFragment(m))
			}
		}
	}
}

// Deliver feeds one received fragment (called by DNS layer).
func (c *PacketConn) Deliver(frag []byte) {
	if len(frag) >= FragHeader && frag[6] == KindNack {
		c.mu.Lock()
		var resend [][]byte
		for _, m := range ParseNack(frag) {
			if frags, ok := c.cache[m[0]]; ok && int(m[1]) < len(frags) {
				resend = append(resend, frags[m[1]])
			}
		}
		c.mu.Unlock()
		if c.SendFrag != nil {
			for _, f := range resend {
				c.SendFrag(f)
			}
		}
		return
	}
	if len(frag) >= FragHeader && frag[6] == KindPoll {
		return
	}
	pkt, err := c.reasm.Add(frag)
	if err == nil && pkt != nil {
		select {
		case c.inbox <- pkt:
		case <-c.closed:
		}
	}
}

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.inbox:
		return copy(p, pkt), c.remote, nil
	case <-c.closed:
		return 0, nil, errors.New("closed")
	}
}

func (c *PacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	c.seq++
	seq := c.seq
	frags := Fragment(seq, p, c.fragSize, c.Parity)
	c.cache[seq] = frags
	c.order = append(c.order, seq)
	if len(c.order) > 2048 {
		delete(c.cache, c.order[0])
		c.order = c.order[1:]
	}
	c.mu.Unlock()
	for _, f := range frags {
		if err := c.SendFrag(f); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *PacketConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *PacketConn) LocalAddr() net.Addr                { return c.local }
func (c *PacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *PacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *PacketConn) SetWriteDeadline(t time.Time) error { return nil }
