package quictransport

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// QUIC packets (~1200B) do not fit one DNS query upstream (~109B
// payload) or one TXT answer downstream (~900B), so the DNS layer
// fragments packets. One lost fragment must not kill the packet:
// every packet carries one XOR parity fragment (recovers any single
// loss instantly) and the receiver NACKs missing fragments for
// retransmit (recovers multi-loss after ~1 RTT).
//
// Header: seq u32 | idx u8 | count u8 | kind u8 | pktLen u16 | rsvd u8
const FragHeader = 10
const UpstreamPayload = 120
const DownstreamPayload = 850

const (
	KindData   = 0
	KindParity = 1
	KindNack   = 2
	KindPoll   = 3
)

func fragHeader(seq uint32, idx, count, kind int, pktLen int) []byte {
	f := make([]byte, FragHeader)
	binary.BigEndian.PutUint32(f, seq)
	f[4], f[5], f[6] = byte(idx), byte(count), byte(kind)
	binary.BigEndian.PutUint16(f[7:], uint16(pktLen))
	return f
}

func Fragment(seq uint32, pkt []byte, size int, parityCount int) [][]byte {
	n := (len(pkt) + size - 1) / size
	if n == 0 {
		n = 1
	}
	out := make([][]byte, 0, n+1)
	for i := 0; i < n; i++ {
		lo, hi := i*size, (i+1)*size
		if hi > len(pkt) {
			hi = len(pkt)
		}
		out = append(out, append(fragHeader(seq, i, n, KindData, len(pkt)), pkt[lo:hi]...))
	}
	if parityCount > 0 && n >= 2 {
		data := make([][]byte, n)
		for i, f := range out {
			data[i] = f[FragHeader:]
		}
		for j, par := range rsEncodeParity(data, size, parityCount) {
			out = append(out, append(fragHeader(seq, n+j, n, KindParity, len(pkt)), par...))
		}
	}
	return out
}

func NackFragment(missing [][2]uint32) []byte {
	f := fragHeader(0, 0, 0, KindNack, 0)
	for _, m := range missing {
		var e [5]byte
		binary.BigEndian.PutUint32(e[:], m[0])
		e[4] = byte(m[1])
		f = append(f, e[:]...)
	}
	return f
}

func ParseNack(f []byte) [][2]uint32 {
	var out [][2]uint32
	for i := FragHeader; i+5 <= len(f); i += 5 {
		out = append(out, [2]uint32{binary.BigEndian.Uint32(f[i:]), uint32(f[i+4])})
	}
	return out
}

func PollFragment() []byte { return fragHeader(0, 0, 0, KindPoll, 0) }

type partial struct {
	parts   [][]byte
	parity  map[int][]byte
	got     int
	count   int
	pktLen  int
	first   time.Time
	lastNak time.Time
}

type Reassembler struct {
	mu    sync.Mutex
	parts map[uint32]*partial
	done  map[uint32]bool
	order []uint32
}

func NewReassembler() *Reassembler {
	return &Reassembler{parts: map[uint32]*partial{}, done: map[uint32]bool{}}
}

var ErrBadFrag = errors.New("bad fragment")

func (r *Reassembler) Add(f []byte) ([]byte, error) {
	if len(f) < FragHeader {
		return nil, ErrBadFrag
	}
	seq := binary.BigEndian.Uint32(f)
	idx, count, kind := int(f[4]), int(f[5]), f[6]
	pktLen := int(binary.BigEndian.Uint16(f[7:]))
	if count == 0 || pktLen == 0 {
		return nil, ErrBadFrag
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done[seq] {
		return nil, nil
	}
	p, ok := r.parts[seq]
	if !ok {
		if len(r.parts) > 1024 {
			return nil, nil
		}
		p = &partial{parts: make([][]byte, count), count: count, pktLen: pktLen, first: time.Now()}
		r.parts[seq] = p
	}
	switch kind {
	case KindData:
		if idx >= count {
			return nil, ErrBadFrag
		}
		if p.parts[idx] == nil {
			p.parts[idx] = append([]byte(nil), f[FragHeader:]...)
			p.got++
		}
	case KindParity:
		if p.parity == nil {
			p.parity = map[int][]byte{}
		}
		if _, ok := p.parity[idx]; !ok {
			p.parity[idx] = append([]byte(nil), f[FragHeader:]...)
		}
	default:
		return nil, nil
	}
	if p.got == p.count {
		return r.finish(seq, p), nil
	}
	if len(p.parity) > 0 && p.got+len(p.parity) >= p.count {
		shards := map[int][]byte{}
		size := 0
		for i, c := range p.parts {
			if c != nil {
				shards[i] = c
				if len(c) > size {
					size = len(c)
				}
			}
		}
		for idx, par := range p.parity {
			shards[idx] = par
			size = len(par)
		}
		if decoded := rsDecode(shards, p.count, size); decoded != nil {
			p.parts = decoded
			p.got = p.count
			return r.finish(seq, p), nil
		}
	}
	return nil, nil
}

func (r *Reassembler) finish(seq uint32, p *partial) []byte {
	var out []byte
	for _, c := range p.parts {
		out = append(out, c...)
	}
	delete(r.parts, seq)
	r.done[seq] = true
	r.order = append(r.order, seq)
	if len(r.order) > 4096 {
		delete(r.done, r.order[0])
		r.order = r.order[1:]
	}
	if len(out) > p.pktLen {
		out = out[:p.pktLen]
	}
	return out
}

func (r *Reassembler) Missing(minAge time.Duration, max int) [][2]uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	var out [][2]uint32
	for seq, p := range r.parts {
		if now.Sub(p.first) > 10*time.Second {
			delete(r.parts, seq)
			continue
		}
		if now.Sub(p.first) < minAge || now.Sub(p.lastNak) < minAge {
			continue
		}
		p.lastNak = now
		for i, c := range p.parts {
			if c == nil && len(out) < max {
				out = append(out, [2]uint32{seq, uint32(i)})
			}
		}
		if len(out) >= max {
			break
		}
	}
	return out
}
