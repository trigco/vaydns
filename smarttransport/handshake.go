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

// MarshalClientHello: magic "ST1" || clientID || ephPub (43 bytes,
// fits one upstream query payload).
func (h *ClientHello) Marshal() []byte {
	out := []byte{'S', 'T', '1'}
	out = append(out, h.ClientID[:]...)
	out = append(out, h.EphPub[:]...)
	return out
}

func ParseClientHello(p []byte) (clientID [ClientIDSize]byte, ephPub [32]byte, err error) {
	if len(p) != 3+ClientIDSize+32 || string(p[:3]) != "ST1" {
		return clientID, ephPub, errors.New("smarttransport: bad client hello")
	}
	copy(clientID[:], p[3:3+ClientIDSize])
	copy(ephPub[:], p[3+ClientIDSize:])
	return clientID, ephPub, nil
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

// ServerHello is a sealed TypeHandshake frame with payload "ST1-OK";
// only the real server (static private key holder) can produce it.
func SealServerHello(key []byte) ([]byte, error) {
	c, err := NewCodec(key, true)
	if err != nil {
		return nil, err
	}
	return c.Seal(Frame{Type: TypeHandshake, Seq: 0xFFFFFE, Payload: []byte("ST1-OK")}), nil
}

func VerifyServerHello(key, wire []byte) error {
	c, err := NewCodec(key, false)
	if err != nil {
		return err
	}
	f, err := c.Open(wire)
	if err != nil {
		return err
	}
	if f.Type != TypeHandshake || string(f.Payload) != "ST1-OK" {
		return errors.New("smarttransport: bad server hello")
	}
	return nil
}
