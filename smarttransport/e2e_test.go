package smarttransport

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync/atomic"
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

// CAA with a payload far larger than one answer budget: regression
// test for the fixed-900B downstream chunk that made every CAA frame
// exceed the 700B budget and vanish (Connected, zero traffic).
func TestE2ELoopbackCAALarge(t *testing.T) {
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
	go ServeSocks(ctx, "127.0.0.1:11082", client.Endpoint())
	time.Sleep(100 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:11082", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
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
	msg := make([]byte, 16384)
	rand.Read(msg)
	go conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("large CAA echo read:", err)
	}
	for i := range msg {
		if got[i] != msg[i] {
			t.Fatalf("large CAA echo mismatch at %d", i)
		}
	}
}

// UDP ASSOCIATE DNS: app DNS arrives as UDP via TUN/tun2socks; the
// smart SOCKS must answer it (DNS-over-TCP through a stream) or
// nothing resolves. Fake DNS-over-TCP server on 127.0.0.1:53.
func TestE2EUDPAssociateDNS(t *testing.T) {
	// Some sandboxes block loopback UDP sendto (EPERM); the handler
	// logic is still exercised in CI/device there.
	if pc, err := net.ListenPacket("udp", "127.0.0.1:0"); err == nil {
		_, werr := pc.WriteTo([]byte{0}, pc.LocalAddr())
		pc.Close()
		if werr != nil {
			t.Skip("loopback UDP blocked:", werr)
		}
	}
	dnsTCP, err := net.Listen("tcp", "127.0.0.1:53")
	if err != nil {
		t.Skip("cannot bind :53:", err)
	}
	defer dnsTCP.Close()
	go func() {
		for {
			c, err := dnsTCP.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				lb := make([]byte, 2)
				if _, err := io.ReadFull(c, lb); err != nil {
					return
				}
				q := make([]byte, int(lb[0])<<8|int(lb[1]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := append([]byte(nil), q...)
				resp[2] |= 0x80 // QR bit: pretend answer
				c.Write([]byte{byte(len(resp) >> 8), byte(len(resp))})
				c.Write(resp)
			}(c)
		}
	}()

	var priv [32]byte
	rand.Read(priv[:])
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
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
	go ServeSocks(ctx, "127.0.0.1:11083", client.Endpoint())
	time.Sleep(100 * time.Millisecond)

	ctrl, err := net.DialTimeout("tcp", "127.0.0.1:11083", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	ctrl.SetDeadline(time.Now().Add(15 * time.Second))
	ctrl.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, greet); err != nil {
		t.Fatal(err)
	}
	ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}) // UDP ASSOCIATE
	reply := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, reply); err != nil {
		t.Fatal("udp associate reply:", err)
	}
	if reply[1] != 0 {
		t.Fatalf("udp associate code %d", reply[1])
	}
	udpPort := int(reply[8])<<8 | int(reply[9])
	udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(15 * time.Second))
	// DNS query for example.com A, wrapped in SOCKS UDP header to 127.0.0.1:53
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	pkt := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53}, query...)
	if _, err := udp.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatal("dns udp read:", err)
	}
	if n < 10+12 || buf[10] != 0x12 || buf[11] != 0x34 || buf[12]&0x80 == 0 {
		t.Fatalf("bad dns response % x", buf[:n])
	}
}

// Lossy path: every 7th DNS response is dropped (data and parity
// frames alike). Session must recover via FEC/retransmit, not stall
// permanently at the first lost parity/gap seq — the on-device
// "works ~1min then 0 B/s" and "public resolver never flows" bugs.
func TestE2ELossyPath(t *testing.T) {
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
	var calls int
	lossy := func(wire []byte) []byte {
		calls++
		resp := srv.HandleQuery(wire)
		if calls > 3 && calls%7 == 0 {
			return nil // dropped response
		}
		return resp
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := NewDNSClientWithRoundTrip("st.example.bond", pub, 1200, lossy)
	if err != nil {
		t.Fatal(err)
	}
	go client.Run(ctx)
	go ServeSocks(ctx, "127.0.0.1:11082", client.Endpoint())
	time.Sleep(100 * time.Millisecond)
	conn, err := net.DialTimeout("tcp", "127.0.0.1:11082", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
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
	msg := make([]byte, 32768)
	rand.Read(msg)
	go conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal("lossy echo read:", err)
	}
	for i := range msg {
		if got[i] != msg[i] {
			t.Fatalf("lossy echo mismatch at %d", i)
		}
	}
}

// Lossy+RTT harness: 100ms one-way delay, every 20th response
// dropped, concurrent workers. Measures downstream goodput of a
// 256KB download — the device failure mode (poll gate + worker
// ceiling capped Smart at ~35KB/s while legacy did ~375KB/s).
func TestE2ELossyRTTThroughput(t *testing.T) {
	var priv [32]byte
	rand.Read(priv[:])
	pub, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
	payload := make([]byte, 512*1024)
	rand.Read(payload)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.Write(payload); c.Close() }(c)
		}
	}()
	srv, err := NewDNSServer("st.example.bond", priv[:], "")
	if err != nil {
		t.Fatal(err)
	}
	var count int64
	rt := func(wire []byte) []byte {
		n := atomic.AddInt64(&count, 1)
		time.Sleep(300 * time.Millisecond) // device resolver RTT
		if n%10 == 0 {
			// Lost response: worker parks until query timeout
			// (~700ms total). Pre-fix timeout reached 2.5s.
			time.Sleep(400 * time.Millisecond)
			return nil
		} // 10% loss
		return srv.HandleQuery(wire)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := NewDNSClientWithRoundTrip("st.example.bond", pub, 1000, rt)
	if err != nil {
		t.Fatal(err)
	}
	client.rtConcurrent = true
	go client.Run(ctx)
	go ServeSocks(ctx, "127.0.0.1:11081", client.Endpoint())
	time.Sleep(100 * time.Millisecond)
	conn, err := net.DialTimeout("tcp", "127.0.0.1:11081", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	conn.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	io.ReadFull(conn, greet)
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	start := time.Now()
	conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal("socks reply:", err)
	}
	got, err := io.ReadAll(conn)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(payload) {
		t.Fatalf("got %d of %d bytes", len(got), len(payload))
	}
	kbps := float64(len(got)) / elapsed.Seconds() / 1024
	t.Logf("512KB download: %v, %.0f KB/s, %d queries", elapsed, kbps, count)
	if kbps < 200 {
		t.Fatalf("throughput %.0f KB/s below 200 KB/s floor (poll/worker ceiling regression)", kbps)
	}
}

// Every Smart record type end-to-end (owner: Smart record picked on
// main Records page): handshake + 2KB echo per type. Name-based
// carriers are slow (~69B chunk) but must not stall.
func TestE2EAllSmartRecords(t *testing.T) {
	for i, rec := range SmartRecords {
		t.Run(rec, func(t *testing.T) {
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
			client, err := NewDNSClientWithRoundTripRecord(
				"st.example.bond", pub, 5000, rec, srv.HandleQuery)
			if err != nil {
				t.Fatal(err)
			}
			go client.Run(ctx)
			addr := net.JoinHostPort("127.0.0.1",
				string(rune('0'+0))+itoa(11100+i))
			go ServeSocks(ctx, addr, client.Endpoint())
			time.Sleep(50 * time.Millisecond)
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			conn.Write([]byte{5, 1, 0})
			if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
				t.Fatal(err)
			}
			_, portStr, _ := net.SplitHostPort(echo.Addr().String())
			var port int
			for _, ch := range portStr {
				port = port*10 + int(ch-'0')
			}
			conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1,
				byte(port >> 8), byte(port)})
			reply := make([]byte, 10)
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatal("socks reply:", err)
			}
			msg := make([]byte, 2048)
			for j := range msg {
				msg[j] = byte(j % 251)
			}
			go conn.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal("echo read:", err)
			}
			for j := range msg {
				if got[j] != msg[j] {
					t.Fatalf("echo mismatch at %d got %v want %v", j, got[max(0, j-10):j+20], msg[max(0, j-10):j+20])
				}
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
