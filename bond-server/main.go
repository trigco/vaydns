// Bond server: reassembles bonded streams (see mobile/bond.go) arriving
// over several tunnel sessions and forwards them to the real target.
// Listens on 127.0.0.1:1081; reached through the SOCKS upstream, so it
// is not exposed publicly.
package main

import (
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

type bond struct {
	target  net.Conn
	legs    []net.Conn
	legMTUs []int
	credits []int
	mu      sync.Mutex
	// client -> target reordering
	next    uint32
	pending map[uint32][]byte
	eofSeq  int64
	// target -> client framing
	sendSeq uint32
	legIdx  int
	once    sync.Once
}

var (
	bondsMu sync.Mutex
	bonds   = make(map[string]*bond)
)

func main() {
	addr := flag.String("listen", "127.0.0.1:1081", "listen address")
	flag.Parse()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("bond-server listening on %s", *addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go handleLeg(conn)
	}
}

func handleLeg(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	head := make([]byte, 5+16+1)
	if _, err := io.ReadFull(conn, head); err != nil || (string(head[:5]) != "NBND1" && string(head[:5]) != "NMUX1") {
		conn.Close()
		return
	}
	if string(head[:5]) == "NMUX1" {
		mtu := int(head[21]) * 100
		if mtu < 512 {
			mtu = 512
		}
		handleMuxLeg(conn, string(head[5:21]), mtu)
		return
	}
	id := string(head[5:21])
	mtu := int(head[21]) * 100
	if mtu < 512 {
		mtu = 512
	}
	var lb [1]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		conn.Close()
		return
	}
	target := make([]byte, int(lb[0]))
	if _, err := io.ReadFull(conn, target); err != nil {
		conn.Close()
		return
	}

	bondsMu.Lock()
	b, ok := bonds[id]
	if !ok {
		b = &bond{pending: make(map[uint32][]byte), eofSeq: -1}
		bonds[id] = b
	}
	bondsMu.Unlock()

	b.mu.Lock()
	if b.target == nil {
		upstream, err := net.DialTimeout("tcp", string(target), 15*time.Second)
		if err != nil {
			b.mu.Unlock()
			conn.Write([]byte{1})
			conn.Close()
			cleanup(id, b)
			return
		}
		b.target = upstream
		go b.pumpTarget(id)
	}
	b.legs = append(b.legs, conn)
	b.legMTUs = append(b.legMTUs, mtu)
	b.mu.Unlock()

	conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0}); err != nil {
		return
	}
	b.readLeg(id, conn)
}

func cleanup(id string, b *bond) {
	b.once.Do(func() {
		bondsMu.Lock()
		delete(bonds, id)
		bondsMu.Unlock()
		b.mu.Lock()
		if b.target != nil {
			b.target.Close()
		}
		for _, leg := range b.legs {
			leg.Close()
		}
		b.mu.Unlock()
	})
}

// readLeg consumes framed client->target data from one leg, reorders,
// and writes it to the target in sequence.
func (b *bond) readLeg(id string, leg net.Conn) {
	var head [6]byte
	for {
		if _, err := io.ReadFull(leg, head[:]); err != nil {
			return
		}
		seq := binary.BigEndian.Uint32(head[0:4])
		length := binary.BigEndian.Uint16(head[4:6])
		if length == 0xFFFF {
			b.mu.Lock()
			b.eofSeq = int64(seq)
			done := int64(b.next) >= b.eofSeq
			b.mu.Unlock()
			if done {
				cleanup(id, b)
			}
			return
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(leg, data); err != nil {
			return
		}
		b.mu.Lock()
		b.pending[seq] = data
		for {
			chunk, ok := b.pending[b.next]
			if !ok {
				break
			}
			delete(b.pending, b.next)
			b.next++
			if b.target != nil {
				b.target.Write(chunk)
			}
		}
		done := b.eofSeq >= 0 && int64(b.next) >= b.eofSeq
		b.mu.Unlock()
		if done {
			cleanup(id, b)
			return
		}
	}
}

// pumpTarget frames target->client data round-robin across legs.
func (b *bond) pumpTarget(id string) {
	buf := make([]byte, 8192)
	for {
		n, err := b.target.Read(buf)
		if n > 0 {
			b.mu.Lock()
			frame := make([]byte, 6+n)
			binary.BigEndian.PutUint32(frame[0:4], b.sendSeq)
			binary.BigEndian.PutUint16(frame[4:6], uint16(n))
			copy(frame[6:], buf[:n])
			b.sendSeq++
			if len(b.credits) < len(b.legs) {
				b.credits = make([]int, len(b.legs))
			}
			best := 0
			for i := range b.legs {
				b.credits[i] += b.legMTUs[i]
				if b.credits[i] > b.credits[best] {
					best = i
				}
			}
			b.credits[best] -= 1400
			_, werr := b.legs[best].Write(frame)
			if werr != nil {
				for _, leg := range b.legs {
					if _, werr = leg.Write(frame); werr == nil {
						break
					}
				}
			}
			b.mu.Unlock()
			if werr != nil {
				cleanup(id, b)
				return
			}
		}
		if err != nil {
			b.mu.Lock()
			frame := make([]byte, 6)
			binary.BigEndian.PutUint32(frame[0:4], b.sendSeq)
			binary.BigEndian.PutUint16(frame[4:6], 0xFFFF)
			for _, leg := range b.legs {
				leg.Write(frame)
			}
			b.mu.Unlock()
			cleanup(id, b)
			return
		}
	}
}

// --- Persistent mux (NMUX1): streams over shared legs ---

type muxBond struct {
	mu      sync.Mutex
	legs    []net.Conn
	legMTUs []int
	credits []int
	streams map[uint16]*muxStream
}

type muxStream struct {
	target  net.Conn
	next    uint32
	pending map[uint32][]byte
	eofSeq  int64
	sendSeq uint32
}

var (
	muxMu    sync.Mutex
	muxBonds = make(map[string]*muxBond)
)

func handleMuxLeg(conn net.Conn, id string, mtu int) {
	muxMu.Lock()
	mb, ok := muxBonds[id]
	if !ok {
		mb = &muxBond{streams: make(map[uint16]*muxStream)}
		muxBonds[id] = mb
	}
	muxMu.Unlock()
	mb.mu.Lock()
	mb.legs = append(mb.legs, conn)
	mb.legMTUs = append(mb.legMTUs, mtu)
	mb.mu.Unlock()
	conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0}); err != nil {
		return
	}
	var head [8]byte
	for {
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			mb.mu.Lock()
			for i, leg := range mb.legs {
				if leg == conn {
					mb.legs = append(mb.legs[:i], mb.legs[i+1:]...)
					mb.legMTUs = append(mb.legMTUs[:i], mb.legMTUs[i+1:]...)
					break
				}
			}
			mb.mu.Unlock()
			return
		}
		streamID := binary.BigEndian.Uint16(head[0:2])
		seq := binary.BigEndian.Uint32(head[2:6])
		length := binary.BigEndian.Uint16(head[6:8])
		switch {
		case seq == 0xFFFFFFFF: // OPEN, payload = target
			data := make([]byte, length)
			if _, err := io.ReadFull(conn, data); err != nil {
				return
			}
			target, err := net.DialTimeout("tcp", string(data), 15*time.Second)
			if err != nil {
				mb.writeFrame(streamID, 0, nil, 0xFFFF)
				continue
			}
			st := &muxStream{target: target, pending: make(map[uint32][]byte), eofSeq: -1}
			mb.mu.Lock()
			mb.streams[streamID] = st
			mb.mu.Unlock()
			go mb.pumpStream(streamID, st)
		case length == 0xFFFF: // CLOSE
			mb.mu.Lock()
			if st := mb.streams[streamID]; st != nil {
				st.eofSeq = int64(seq)
				if int64(st.next) >= st.eofSeq && st.target != nil {
					st.target.Close()
					delete(mb.streams, streamID)
				}
			}
			mb.mu.Unlock()
		default:
			data := make([]byte, length)
			if _, err := io.ReadFull(conn, data); err != nil {
				return
			}
			mb.deliver(streamID, seq, data)
		}
	}
}

func (mb *muxBond) deliver(streamID uint16, seq uint32, data []byte) {
	mb.mu.Lock()
	st := mb.streams[streamID]
	if st == nil {
		mb.mu.Unlock()
		return
	}
	st.pending[seq] = data
	for {
		chunk, ok := st.pending[st.next]
		if !ok {
			break
		}
		delete(st.pending, st.next)
		st.next++
		if st.target != nil {
			st.target.Write(chunk)
		}
	}
	done := st.eofSeq >= 0 && int64(st.next) >= st.eofSeq
	if done && st.target != nil {
		st.target.Close()
		delete(mb.streams, streamID)
	}
	mb.mu.Unlock()
}

func (mb *muxBond) writeFrame(streamID uint16, seq uint32, payload []byte, kind uint16) {
	frame := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], streamID)
	binary.BigEndian.PutUint32(frame[2:6], seq)
	binary.BigEndian.PutUint16(frame[6:8], kind)
	copy(frame[8:], payload)
	mb.mu.Lock()
	if len(mb.credits) < len(mb.legs) {
		mb.credits = make([]int, len(mb.legs))
	}
	best := -1
	for i := range mb.legs {
		mb.credits[i] += mb.legMTUs[i]
		if best < 0 || mb.credits[i] > mb.credits[best] {
			best = i
		}
	}
	if best < 0 {
		mb.mu.Unlock()
		return
	}
	mb.credits[best] -= 1400
	leg := mb.legs[best]
	mb.mu.Unlock()
	leg.Write(frame)
}

func (mb *muxBond) pumpStream(streamID uint16, st *muxStream) {
	buf := make([]byte, 8192)
	for {
		n, err := st.target.Read(buf)
		if n > 0 {
			mb.mu.Lock()
			seq := st.sendSeq
			st.sendSeq++
			mb.mu.Unlock()
			mb.writeFrame(streamID, seq, buf[:n], uint16(n))
		}
		if err != nil {
			mb.mu.Lock()
			seq := st.sendSeq
			delete(mb.streams, streamID)
			mb.mu.Unlock()
			mb.writeFrame(streamID, seq, nil, 0xFFFF)
			return
		}
	}
}
