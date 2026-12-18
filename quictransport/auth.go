package quictransport

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

// Exit auth with the profile's existing X25519 key (same key Smart
// uses): server sends a nonce on the first stream, client answers
// HMAC-SHA256(ECDH(ephemeral, serverPub), nonce). No auth = no exit,
// so the QUIC server is never an open proxy. TLS is self-signed;
// this challenge is the real authentication.

func Authenticate(ctx context.Context, conn *quic.Conn, serverPubHex string) error {
	pubBytes, err := hex.DecodeString(strings.TrimSpace(serverPubHex))
	if err != nil {
		return fmt.Errorf("quic key: %w", err)
	}
	curve := ecdh.X25519()
	serverPub, err := curve.NewPublicKey(pubBytes)
	if err != nil {
		return fmt.Errorf("quic key: %w", err)
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	shared, err := eph.ECDH(serverPub)
	if err != nil {
		return err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(30 * time.Second))
	// Client writes first: an opened-but-unwritten QUIC stream
	// sends nothing, so waiting for the nonce first deadlocks.
	fmt.Fprintf(stream, "%s\n", hex.EncodeToString(eph.PublicKey().Bytes()))
	r := bufio.NewReader(stream)
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	nonce, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil {
		return fmt.Errorf("quic auth challenge")
	}
	mac := hmac.New(sha256.New, shared)
	mac.Write([]byte("nitrogen-quic-v1"))
	mac.Write(nonce)
	fmt.Fprintf(stream, "%s\n", hex.EncodeToString(mac.Sum(nil)))
	ok, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(ok) != "OK" {
		return fmt.Errorf("quic auth rejected")
	}
	return nil
}

// verifyAuth runs server-side on the first stream of a connection.
func verifyAuth(stream *quic.Stream, serverPriv *ecdh.PrivateKey) bool {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(stream)
	line, err := r.ReadString('\n')
	if err != nil {
		return false
	}
	ephBytes, err1 := hex.DecodeString(strings.TrimSpace(line))
	var nonce [16]byte
	rand.Read(nonce[:])
	fmt.Fprintf(stream, "%s\n", hex.EncodeToString(nonce[:]))
	line, err = r.ReadString('\n')
	if err != nil {
		return false
	}
	got, err2 := hex.DecodeString(strings.TrimSpace(line))
	if err1 != nil || err2 != nil {
		return false
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephBytes)
	if err != nil {
		return false
	}
	shared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, shared)
	mac.Write([]byte("nitrogen-quic-v1"))
	mac.Write(nonce[:])
	if !hmac.Equal(mac.Sum(nil), got) {
		fmt.Fprintf(stream, "NO\n")
		return false
	}
	fmt.Fprintf(stream, "OK\n")
	return true
}
