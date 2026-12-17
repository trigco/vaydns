package smarttransport

import (
	"encoding/binary"
	"errors"
)

// Downstream XOR FEC: one parity packet per group of up to GroupSize data
// packets. A single loss in the group is recovered locally instead of
// costing a retransmission round trip (the measured ~1.85x duplicate
// waste in the KCP path). Upstream gets no FEC: queries are too small.
//
// Parity payload layout (inside the AEAD):
//
//	[0:3]  first sequence number of the group (24-bit)
//	[3]    packet count in group
//	[4:6]  padded length of each member
//	[6:6+2*count] original length of each member
//	rest   XOR of members zero-padded to the padded length
const DefaultGroupSize = 12

type fecEncoder struct {
	groupSize int
	members   []Frame
}

func newFECEncoder(groupSize int) *fecEncoder {
	if groupSize <= 0 {
		groupSize = DefaultGroupSize
	}
	return &fecEncoder{groupSize: groupSize}
}

// add buffers a data frame; when the group is full it returns the parity
// frame to send after the data frames.
func (e *fecEncoder) add(f Frame) *Frame {
	// Copy: sender queue coalescing/resize may append into the
	// payload's underlying array after this frame is sealed.
	f.Payload = append([]byte(nil), f.Payload...)
	e.members = append(e.members, f)
	if len(e.members) < e.groupSize {
		return nil
	}
	return e.flush()
}

func (e *fecEncoder) flush() *Frame {
	if len(e.members) == 0 {
		return nil
	}
	members := e.members
	e.members = nil
	maxLen := 0
	for _, m := range members {
		if len(m.Payload) > maxLen {
			maxLen = len(m.Payload)
		}
	}
	payload := make([]byte, 6+3*len(members)+maxLen)
	first := members[0].Seq
	payload[0], payload[1], payload[2] = byte(first>>16), byte(first>>8), byte(first)
	payload[3] = byte(len(members))
	binary.BigEndian.PutUint16(payload[4:6], uint16(maxLen))
	xor := payload[6+3*len(members):]
	for i, m := range members {
		binary.BigEndian.PutUint16(payload[6+2*i:8+2*i], uint16(len(m.Payload)))
		payload[6+2*len(members)+i] = m.StreamID
		for j, b := range m.Payload {
			xor[j] ^= b
		}
	}
	return &Frame{Type: TypeParity, StreamID: 0, Payload: payload}
}

// recover tries to rebuild the one missing member of a parity group.
// present maps seq -> payload for the members that did arrive.
// Returns the recovered seq and payload.
func fecRecover(parity []byte, present map[uint32][]byte) (uint32, []byte, error) {
	if len(parity) < 6 {
		return 0, nil, errors.New("smarttransport: short parity")
	}
	first := uint32(parity[0])<<16 | uint32(parity[1])<<8 | uint32(parity[2])
	count := int(parity[3])
	maxLen := int(binary.BigEndian.Uint16(parity[4:6]))
	if len(parity) < 6+3*count+maxLen {
		return 0, nil, errors.New("smarttransport: truncated parity")
	}
	xor := make([]byte, maxLen)
	copy(xor, parity[6+3*count:6+3*count+maxLen])
	missing := -1
	for i := 0; i < count; i++ {
		p, ok := present[first+uint32(i)]
		if !ok {
			if missing >= 0 {
				return 0, nil, errors.New("smarttransport: more than one loss in group")
			}
			missing = i
			continue
		}
		for j, b := range p {
			xor[j] ^= b
		}
	}
	if missing < 0 {
		return 0, nil, errors.New("smarttransport: nothing missing")
	}
	origLen := int(binary.BigEndian.Uint16(parity[6+2*missing : 8+2*missing]))
	if origLen > maxLen {
		return 0, nil, errors.New("smarttransport: bad member length")
	}
	return first + uint32(missing), xor[:origLen], nil // stream via fecRecoverStream
}

// fecRecoverStream returns the stream ID recorded for a group member.
func fecRecoverStream(parity []byte, seq uint32) uint8 {
	if len(parity) < 6 {
		return 0
	}
	first := uint32(parity[0])<<16 | uint32(parity[1])<<8 | uint32(parity[2])
	count := int(parity[3])
	idx := int(seq - first)
	if idx < 0 || idx >= count || len(parity) < 6+3*count {
		return 0
	}
	return parity[6+2*count+idx]
}
