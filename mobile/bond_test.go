package mobile

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"os/exec"
	"testing"
	"time"
)

// miniSocks is a tiny SOCKS5 CONNECT server for tests.
func miniSocks(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				conn.Write([]byte{0x05, 0x00})
				var req [3]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				host, port, _, err := readSocksTarget(conn)
				if err != nil {
					return
				}
				upstream, err := net.Dial("tcp", net.JoinHostPort(host, itoa(port)))
				if err != nil {
					socksReply(conn, 0x05, nil)
					return
				}
				defer upstream.Close()
				socksReply(conn, 0x00, upstream.LocalAddr())
				relay(conn, upstream)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestBondedStream(t *testing.T) {
	// Echo target.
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

	// Bond server binary on 127.0.0.1:1081.
	cmd := exec.Command("go", "run", "../bond-server")
	if err := cmd.Start(); err != nil {
		t.Skipf("bond-server start: %v", err)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(20 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:1081", time.Second)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Skip("bond-server did not start")
		}
		time.Sleep(200 * time.Millisecond)
	}

	pool := newSessionPool(nil)
	for i := 0; i < 3; i++ {
		pool.add(combo{recordType: "txt", resolver: resolverEntry{label: itoa(i)}}, miniSocks(t), 512+i*400)
	}
	b := &balancer{pool: pool}
	host, portStr, _ := net.SplitHostPort(echo.Addr().String())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	conn, err := b.muxConnect(host, port, nil)
	if err != nil {
		t.Fatalf("bondedConnect: %v", err)
	}
	defer conn.Close()
	if _, ok := conn.(*muxStream); !ok {
		t.Fatalf("expected muxStream, got %T", conn)
	}
	// Second stream reuses the same persistent legs.
	conn2, err := b.muxConnect(host, port, nil)
	if err != nil {
		t.Fatalf("second muxConnect: %v", err)
	}
	defer conn2.Close()
	conn2.Write([]byte("ping"))
	buf2 := make([]byte, 4)
	conn2.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(conn2, buf2); err != nil || string(buf2) != "ping" {
		t.Fatalf("second stream echo: %v %q", err, buf2)
	}
	data := make([]byte, 300000)
	rand.Read(data)
	go conn.Write(data)
	got := make([]byte, len(data))
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(data, got) {
		t.Fatal("echo data mismatch")
	}
}
