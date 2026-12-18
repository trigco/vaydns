package quictransport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

// setupWire builds client+server over in-process DNS wire with
// auth, returning the QUIC conn and a SOCKS listener address.
// dnsPort overrides the DNS-over-TCP trigger port for tests
// (cannot bind :53 unprivileged).
func setupWire(t *testing.T, dnsPort int) (string, *socksServer, *SocksStats, func()) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ServerConfig{
		Domain: "quic.test",
		OnSession: func(pc *PacketConn) {
			ln, err := Listen(pc)
			if err == nil {
				ServeExitListener(ln, priv)
			}
		},
	})
	client, err := NewClient(ClientConfig{
		Domain: "quic.test", Record: "TXT",
		Resolvers: []string{"in-process"},
		QPS:       2000, Workers: 32,
		QueryFunc: func(_ string, q []byte) ([]byte, error) {
			ans := srv.HandleBytes(q)
			if ans == nil {
				return nil, io.EOF
			}
			return ans, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := Dial(ctx, client.PC, Addr("server"))
	if err != nil {
		t.Fatal("dial: ", err)
	}
	if err := Authenticate(ctx, conn, hex.EncodeToString(priv.PublicKey().Bytes())); err != nil {
		t.Fatal("auth: ", err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stats := &SocksStats{}
	s := &socksServer{conn: conn, stats: stats, dnsPort: dnsPort, byTgt: map[string]*udpAssoc{}}
	go s.serve(socksLn)
	return socksLn.Addr().String(), s, stats, func() { socksLn.Close(); client.Close() }
}

// Device regression (v0.8.45): DNS via UDP ASSOCIATE never
// returned — datagram replies raced between associates and
// carried a fake 0.0.0.0:53 source Android drops. DNS must ride
// a stream and the reply header must echo the resolver address.
func TestSocksUDPDNSAssociate(t *testing.T) {
	// Fake resolver: DNS-over-TCP echo with QR bit set.
	dnsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsLn.Close()
	go func() {
		for {
			c, err := dnsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				q[2] |= 0x80 // QR
				c.Write(append(lb[:], q...))
			}()
		}
	}()
	dnsPort := dnsLn.Addr().(*net.TCPAddr).Port

	_, srv, stats, done := setupWire(t, dnsPort)
	defer done()

	// Sandbox blocks UDP loopback sendto, so inject packets at
	// the handler and capture replies via the assoc hook. The
	// real UDP associate socket path is verified on the VPS.
	replies := make(chan []byte, 8)
	assoc := &udpAssoc{reply: func(p []byte) { replies <- p }}
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	header := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(dnsPort >> 8), byte(dnsPort)}
	for i := 0; i < 3; i++ {
		srv.handleUDPPacket(assoc, append(append([]byte(nil), header...), query...))
		select {
		case buf := <-replies:
			if len(buf) < len(header)+len(query) {
				t.Fatalf("short reply %d bytes", len(buf))
			}
			for j := range header {
				if buf[j] != header[j] {
					t.Fatalf("reply header byte %d = %d want %d (source must echo resolver)", j, buf[j], header[j])
				}
			}
			resp := buf[len(header):]
			if resp[0] != 0x12 || resp[1] != 0x34 || resp[2]&0x80 == 0 {
				t.Fatalf("bad dns response % x", resp[:4])
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("dns reply %d timeout", i)
		}
	}
	if stats.DNSQueries.Load() < 1 || stats.BytesDown.Load() == 0 {
		t.Fatalf("stats dns=%d down=%d", stats.DNSQueries.Load(), stats.BytesDown.Load())
	}
}

// Pipelined greeting+request+payload in one write must not lose
// bytes (exact reads, not one big Read).
func TestSocksPipelinedConnect(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	socksAddr, _, _, done := setupWire(t, 53)
	defer done()
	c, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	ta := echoLn.Addr().(*net.TCPAddr)
	payload := []byte("hello-quic-pipeline")
	var pkt []byte
	pkt = append(pkt, 5, 1, 0)                                                   // greeting
	pkt = append(pkt, 5, 1, 0, 1, 127, 0, 0, 1, byte(ta.Port>>8), byte(ta.Port)) // CONNECT
	pkt = append(pkt, payload...)
	if _, err := c.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2+10+len(payload))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf[12:]) != string(payload) {
		t.Fatalf("echo = %q want %q", buf[12:], payload)
	}
}

// Idle polling must stay near zero (v0.8.45 burned ~700 qps idle).
func TestIdlePollGate(t *testing.T) {
	srv := NewServer(ServerConfig{Domain: "quic.test"})
	client, err := NewClient(ClientConfig{
		Domain: "quic.test", Record: "TXT",
		Resolvers: []string{"in-process"},
		QPS:       1000, Workers: 128,
		QueryFunc: func(_ string, q []byte) ([]byte, error) {
			ans := srv.HandleBytes(q)
			if ans == nil {
				return nil, io.EOF
			}
			return ans, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	time.Sleep(600 * time.Millisecond)
	sent, _, _ := client.Stats()
	_, polls := client.PayloadStats()
	t.Logf("idle 600ms sent=%d polls=%d", sent, polls)
	if sent > 120 {
		t.Fatalf("idle sent %d queries in 600ms, poll gate not working", sent)
	}
}

// Domain CONNECT (atyp 3, curl --socks5-hostname / tun2socks
// domain form) must parse exact bytes and echo.
func TestSocksDomainConnect(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	socksAddr, _, _, done := setupWire(t, 53)
	defer done()
	c, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	c.Write([]byte{5, 2, 0, 1}) // greeting, 2 methods like curl
	buf := make([]byte, 64)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		t.Fatal(err)
	}
	ta := echoLn.Addr().(*net.TCPAddr)
	req := []byte{5, 1, 0, 3, 9}
	req = append(req, []byte("localhost")...)
	req = append(req, byte(ta.Port>>8), byte(ta.Port))
	c.Write(req)
	if _, err := io.ReadFull(c, buf[:10]); err != nil {
		t.Fatal("domain connect reply: ", err)
	}
	if buf[1] != 0 {
		t.Fatalf("reply code %d", buf[1])
	}
	c.Write([]byte("domain-ok"))
	if _, err := io.ReadFull(c, buf[:9]); err != nil {
		t.Fatal(err)
	}
	if string(buf[:9]) != "domain-ok" {
		t.Fatalf("echo %q", buf[:9])
	}
}
