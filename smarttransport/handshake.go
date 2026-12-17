package smarttransport

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// Handshake: Noise-NK-like key exchange reusing the profile's existing
// server static X25519 keypair (same key as legacy engine, so no new
// profile field). Client sends ephemeral pubkey + random client ID;
// both sides derive session key = HKDF(X25519(eph, static), salt=
// clientID||ephPub). Server proves possession by sealing its hello
// (TypeHandshake response) with the derived key; client verifies.
// Replay: fresh ephemeral per session => fresh key; server keeps a
// short seen-ephemeral cache in DNSServer.

const ClientIDSize = 8

type ClientHello struct {
	ClientID [ClientIDSize]byte
	EphPub   [32]byte
	ephPriv  [32]byte
}

// MarshalClientHello: magic "ST2" || clientID || ephPub (43 bytes,
// fits one upstream query payload). ST2 = per-stream ordering
// (4-byte stream-seq prefix on data payloads, FIN in its high bit):
// global in-order delivery meant one lost downstream frame stalled
// EVERY stream behind it — exit reads starved, answers went
// ACK-only (~50B/response at 1000 qps, device CAA 180 Kbps) while
// retransmits flooded. Old servers reject ST2 (handshake fails,
// app falls back to legacy); deploy server before app. ST1 clients
// keep global ordering against a new server.
func (h *ClientHello) Marshal() []byte {
	out := []byte{'S', 'T', '2'}
	out = append(out, h.ClientID[:]...)
	out = append(out, h.EphPub[:]...)
	return out
}

// ParseClientHello returns clientID, ephPub and protocol version
// (1 = global ordering, 2 = per-stream ordering).
func ParseClientHello(p []byte) (clientID [ClientIDSize]byte, ephPub [32]byte, version int, err error) {
	if len(p) != 3+ClientIDSize+32 || p[0] != 'S' || p[1] != 'T' ||
		(p[2] != '1' && p[2] != '2') {
		return clientID, ephPub, 0, errors.New("smarttransport: bad client hello")
	}
	copy(clientID[:], p[3:3+ClientIDSize])
	copy(ephPub[:], p[3+ClientIDSize:])
	return clientID, ephPub, int(p[2] - '0'), nil
}

func NewClientHello() (*ClientHello, error) {
	h := &ClientHello{}
	if _, err := rand.Read(h.ClientID[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(h.ephPriv[:]); err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(h.ephPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(h.EphPub[:], pub)
	return h, nil
}

func deriveKey(shared, clientID, ephPub []byte) ([]byte, error) {
	salt := append(append([]byte{}, clientID...), ephPub...)
	return hkdf.Key(sha256.New, shared, salt, "nitrogen-smarttransport-v1", 32)
}

// ClientSessionKey derives the session key on the client from the
// server static public key (profile publicKey, 32 bytes).
func (h *ClientHello) ClientSessionKey(serverPub []byte) ([]byte, error) {
	if len(serverPub) != 32 {
		return nil, fmt.Errorf("smarttransport: server public key %d bytes", len(serverPub))
	}
	shared, err := curve25519.X25519(h.ephPriv[:], serverPub)
	if err != nil {
		return nil, err
	}
	return deriveKey(shared, h.ClientID[:], h.EphPub[:])
}

// ServerSessionKey derives the same key on the server from its static
// private key (same file the legacy instances use).
func ServerSessionKey(serverPriv, clientID, ephPub []byte) ([]byte, error) {
	if len(serverPriv) != 32 {
		return nil, fmt.Errorf("smarttransport: server private key %d bytes", len(serverPriv))
	}
	shared, err := curve25519.X25519(serverPriv, ephPub)
	if err != nil {
		return nil, err
	}
	return deriveKey(shared, clientID, ephPub)
}

// ServerHello is a sealed TypeHandshake frame with payload
// "ST<version>-OK"; only the real server (static private key
// holder) can produce it.
func SealServerHello(key []byte, version int) ([]byte, error) {
	c, err := NewCodec(key, true)
	if err != nil {
		return nil, err
	}
	payload := []byte{'S', 'T', byte('0' + version), '-', 'O', 'K'}
	return c.Seal(Frame{Type: TypeHandshake, Seq: 0xFFFFFE, Payload: payload}), nil
}

// VerifyServerHello returns the negotiated protocol version.
func VerifyServerHello(key, wire []byte) (int, error) {
	c, err := NewCodec(key, false)
	if err != nil {
		return 0, err
	}
	f, err := c.Open(wire)
	if err != nil {
		return 0, err
	}
	if f.Type != TypeHandshake || len(f.Payload) != 6 ||
		string(f.Payload[:2]) != "ST" || string(f.Payload[3:]) != "-OK" ||
		(f.Payload[2] != '1' && f.Payload[2] != '2') {
		return 0, errors.New("smarttransport: bad server hello")
	}
	return int(f.Payload[2] - '0'), nil
}
