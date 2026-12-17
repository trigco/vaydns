// Package smarttransport is a Phase-1 prototype of a DNS-native transport
// intended to replace the KCP+smux+Noise stack for Nitrogen Tunnel.
//
// It is deliberately isolated: nothing in the proven client/server path
// imports this package yet, so the existing engine cannot regress.
//
// Wire format (8-byte header; the session is already identified by the
// DNS query name / client ID, so it is not repeated per packet):
//
//	byte 0: version(2 bits) | type(3 bits) | flags(3 bits)
//	byte 1: stream ID (0 = control, 1..255 = data streams)
//	byte 2..4: sequence number (24-bit, per direction)
//	byte 5..6: cumulative ACK (low 16 bits of peer sequence)
//	byte 7: SACK bitmap for ACK+1 .. ACK+8
//
// Payloads are sealed with ChaCha20-Poly1305 (proven AEAD from
// golang.org/x/crypto); the 8-byte header is the additional data, so any
// header tampering fails authentication. The nonce is derived from the
// sequence number and direction, so it is never transmitted.
package smarttransport

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	HeaderSize = 8
	// TagSize is the Poly1305 tag appended by the AEAD.
	TagSize = chacha20poly1305.Overhead
	// Overhead is the total per-packet cost on the wire.
	Overhead = HeaderSize + TagSize

	version = 1
)

type FrameType uint8

const (
	TypeData FrameType = iota
	TypeParity
	TypePoll // ACK-only / downstream poll
	TypeHandshake
	TypeClose
)

const (
	// FlagMoreData: sender still has queued frames behind this one.
	// DNS server cannot push; client polls immediately (no tiered
	// backoff) while this flag keeps arriving. Reuses the old
	// priority-high bit, which the receiver never consumed, so
	// older clients simply ignore it.
	FlagMoreData uint8 = 1 << iota
	FlagPriorityBulk
	FlagFin
)

// FlagPriorityHigh is kept for source compatibility; the bit now
// carries FlagMoreData on the wire.
const FlagPriorityHigh = FlagMoreData

type Frame struct {
	Type     FrameType
	Flags    uint8
	StreamID uint8
	Seq      uint32 // 24-bit on the wire
	Ack      uint16 // low 16 bits of cumulative ACK
	Sack     uint8  // bitmap for Ack+1..Ack+8
	Payload  []byte
}

func (f Frame) marshalHeader() [HeaderSize]byte {
	var h [HeaderSize]byte
	h[0] = version<<6 | uint8(f.Type&0x7)<<3 | (f.Flags & 0x7)
	h[1] = f.StreamID
	h[2] = byte(f.Seq >> 16)
	h[3] = byte(f.Seq >> 8)
	h[4] = byte(f.Seq)
	binary.BigEndian.PutUint16(h[5:7], f.Ack)
	h[7] = f.Sack
	return h
}

func parseHeader(h []byte) (Frame, error) {
	if len(h) < HeaderSize {
		return Frame{}, errors.New("smarttransport: short header")
	}
	if h[0]>>6 != version {
		return Frame{}, fmt.Errorf("smarttransport: bad version %d", h[0]>>6)
	}
	return Frame{
		Type:     FrameType(h[0] >> 3 & 0x7),
		Flags:    h[0] & 0x7,
		StreamID: h[1],
		Seq:      uint32(h[2])<<16 | uint32(h[3])<<8 | uint32(h[4]),
		Ack:      binary.BigEndian.Uint16(h[5:7]),
		Sack:     h[7],
	}, nil
}

// Codec seals/opens frames for one direction pair. The same 32-byte
// session key is used both ways; the direction byte in the nonce keeps
// the two nonce spaces disjoint.
type Codec struct {
	aead      cipher.AEAD
	direction byte // 0 = client->server, 1 = server->client (for sealing)
}

func NewCodec(key []byte, serverSide bool) (*Codec, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	c := &Codec{aead: aead}
	if serverSide {
		c.direction = 1
	}
	return c, nil
}

// nonce includes the frame type: poll/handshake frames use seq ranges
// outside the data sequence, and without the type byte a data frame
// reaching the same seq would reuse an AEAD nonce under the same key.
func nonce(direction byte, typ FrameType, seq uint32) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	n[0] = direction
	n[1] = byte(typ)
	binary.BigEndian.PutUint32(n[8:], seq)
	return n
}

// Seal encodes one frame: header || AEAD(payload).
func (c *Codec) Seal(f Frame) []byte {
	h := f.marshalHeader()
	out := make([]byte, 0, HeaderSize+len(f.Payload)+TagSize)
	out = append(out, h[:]...)
	return c.aead.Seal(out, nonce(c.direction, f.Type, f.Seq), f.Payload, h[:])
}

// Open decodes and authenticates one frame from the peer direction.
func (c *Codec) Open(wire []byte) (Frame, error) {
	f, err := parseHeader(wire)
	if err != nil {
		return Frame{}, err
	}
	pt, err := c.aead.Open(nil, nonce(c.direction^1, f.Type, f.Seq), wire[HeaderSize:], wire[:HeaderSize])
	if err != nil {
		return Frame{}, fmt.Errorf("smarttransport: authenticate: %w", err)
	}
	f.Payload = pt
	return f, nil
}
