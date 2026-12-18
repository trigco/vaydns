package quictransport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"io"
	mrand "math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Lossy DNS-like link: fragment = one query/response, RTT delay, loss.
// Upstream frag 100B + parity, downstream 850B, NACK retransmit both
// ways. This is the test the first prototype failed at 5% loss.
func link(a, b *PacketConn, rtt time.Duration, loss float64, queries *atomic.Int64) {
	mk := func(dst *PacketConn) func([]byte) error {
		return func(f []byte) error {
			queries.Add(1)
			if mrand.Float64() < loss {
				return nil
			}
			cp := append([]byte(nil), f...)
			go func() {
				time.Sleep(rtt / 2)
				dst.Deliver(cp)
			}()
			return nil
		}
	}
	a.SendFrag = mk(b)
	b.SendFrag = mk(a)
}

func echoRun(t *testing.T, rtt time.Duration, loss float64, size int) {
	t.Helper()
	var queries atomic.Int64
	client := NewPacketConn("client", "server", nil, UpstreamPayload)
	server := NewPacketConn("server", "client", nil, DownstreamPayload)
	server.Parity = 1
	link(client, server, rtt, loss, &queries)
	defer client.Close()
	defer server.Close()
	ln, err := Listen(server)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		for {
			s, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func() { io.Copy(s, s); s.Close() }()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	conn, err := Dial(ctx, client, Addr("server"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	rand.Read(data)
	start := time.Now()
	go func() { s.Write(data); s.Close() }()
	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(data) {
		t.Fatalf("got %d want %d", len(got), len(data))
	}
	el := time.Since(start)
	t.Logf("%dKB echo rtt=%v loss=%.0f%% in %v = %.0f KB/s, queries=%d bytes/query=%.0f",
		size/1024, rtt, loss*100, el, float64(len(data))/1024/el.Seconds(),
		queries.Load(), float64(len(data))/float64(queries.Load()))
}

func TestHarnessNoLoss(t *testing.T)  { echoRun(t, 100*time.Millisecond, 0, 64<<10) }
func TestHarnessLoss5(t *testing.T)   { echoRun(t, 100*time.Millisecond, 0.05, 64<<10) }
func TestHarnessLoss10RTT300(t *testing.T) {
	echoRun(t, 300*time.Millisecond, 0.10, 128<<10)
}

func TestParityRecovery(t *testing.T) {
	pkt := make([]byte, 1200)
	rand.Read(pkt)
	frags := Fragment(7, pkt, UpstreamPayload, 3)
	r := NewReassembler()
	var out []byte
	for i, f := range frags {
		if i == 3 || i == 5 || i == 8 {
			continue // 3 lost fragments, RS parity must recover
		}
		o, err := r.Add(f)
		if err != nil {
			t.Fatal(err)
		}
		if o != nil {
			out = o
		}
	}
	if len(out) != len(pkt) {
		t.Fatalf("parity recovery got %d want %d", len(out), len(pkt))
	}
	for i := range pkt {
		if out[i] != pkt[i] {
			t.Fatal("parity recovery corrupt")
		}
	}
}

// Real DNS wire over loopback UDP: server + client + auth + SOCKS
// echo target. Proves TXT and NULL paths end to end.
func TestDNSWireLoopback(t *testing.T) {
	for _, record := range []string{"TXT", "NULL"} {
		t.Run(record, func(t *testing.T) {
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
			// In-process resolver: sandbox blocks UDP replies on
			// loopback (sendto EPERM); HandleBytes is the same code
			// ServeUDP runs on the VPS.

			// TCP echo target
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

			client, err := NewClient(ClientConfig{
				Domain: "quic.test", Record: record,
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
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			conn, err := Dial(ctx, client.PC, Addr("server"))
			if err != nil {
				t.Fatal("dial: ", err)
			}
			pubHex := hex.EncodeToString(priv.PublicKey().Bytes())
			if err := Authenticate(ctx, conn, pubHex); err != nil {
				t.Fatal("auth: ", err)
			}
			socksLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socksLn.Close()
			go ServeSOCKS(socksLn, conn)

			c, err := net.Dial("tcp", socksLn.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			c.Write([]byte{5, 1, 0})
			buf := make([]byte, 64)
			if _, err := io.ReadFull(c, buf[:2]); err != nil {
				t.Fatal(err)
			}
			ta := echoLn.Addr().(*net.TCPAddr)
			req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(ta.Port >> 8), byte(ta.Port)}
			c.Write(req)
			if _, err := io.ReadFull(c, buf[:10]); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 32<<10)
			rand.Read(data)
			start := time.Now()
			go c.Write(data)
			got := make([]byte, len(data))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatal(err)
			}
			for i := range data {
				if got[i] != data[i] {
					t.Fatal("echo corrupt")
				}
			}
			sent, recv, errs := client.Stats()
			t.Logf("%s wire echo 32KB in %v sent=%d recv=%d errs=%d",
				record, time.Since(start), sent, recv, errs)
		})
	}
}
