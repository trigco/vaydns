package smarttransport

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Full loopback: DNSServer (direct exit) + DNSClient + SOCKS listener
// + TCP echo target. Proves handshake, DNS wire, stream mux, SOCKS.
func TestE2ELoopback(t *testing.T) {
	var priv [32]byte
	rand.Read(priv[:])
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	// echo target
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	srv, err := NewDNSServer("st.example.bond", priv[:], "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := NewDNSClientWithRoundTrip("st.example.bond", pub, 1200, srv.HandleQuery)
	if err != nil {
		t.Fatal(err)
	}
	go client.Run(ctx)
	go ServeSocks(ctx, "127.0.0.1:11080", client.Endpoint())
	time.Sleep(100 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:11080", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(echo.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal("socks reply:", err)
	}
	if reply[1] != 0 {
		t.Fatalf("socks reply code %d", reply[1])
	}
	msg := []byte("hello smart transport, this payload crosses DNS queries in both directions!!")
	conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("echo read:", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo mismatch %q", got)
	}
}

// Same loopback over CAA answers (base64 value) instead of TXT.
func TestE2ELoopbackCAA(t *testing.T) {
	var priv [32]byte
	rand.Read(priv[:])
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	srv, err := NewDNSServer("st.example.bond", priv[:], "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := NewDNSClientWithRoundTripRecord("st.example.bond", pub, 1200, "caa", srv.HandleQuery)
	if err != nil {
		t.Fatal(err)
	}
	go client.Run(ctx)
	go ServeSocks(ctx, "127.0.0.1:11081", client.Endpoint())
	time.Sleep(100 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:11081", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(echo.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal("socks reply:", err)
	}
	if reply[1] != 0 {
		t.Fatalf("socks reply code %d", reply[1])
	}
	msg := []byte("hello smart transport over CAA answers, base64 value and all!!")
	conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("echo read:", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo mismatch %q", got)
	}
}
