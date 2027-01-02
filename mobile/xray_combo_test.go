package mobile

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Local interop matrix for combo dialer + embedded Xray + WireGuard
// keypair. No external network, no credentials.

func echoServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// front101 answers any HTTP-looking payload with 101 then echoes.
func front101(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				_, _ = io.Copy(c, br)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func testSocksDial(t *testing.T, socksAddr, target string) net.Conn {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	_, _ = c.Write(req)
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0 {
		t.Fatalf("socks connect status %d", head[1])
	}
	skip := 0
	switch head[3] {
	case 1:
		skip = 4
	case 3:
		lb := make([]byte, 1)
		_, _ = io.ReadFull(c, lb)
		skip = int(lb[0])
	case 4:
		skip = 16
	}
	_, _ = io.CopyN(io.Discard, c, int64(skip+2))
	_ = c.SetDeadline(time.Time{})
	return c
}

func assertEcho(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "nitrogen-ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 13)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "nitrogen-ping" {
		t.Fatalf("echo mismatch %q", buf)
	}
}

func TestComboDirectPayload101(t *testing.T) {
	target, closeFn := front101(t)
	defer closeFn()
	cfg := `{"mode":"direct-payload","payload":"GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]","sni":"example.com","listenAddr":"127.0.0.1:18082"}`
	if err := StartComboDialer(cfg); err != nil {
		t.Fatal(err)
	}
	defer StopComboDialer()
	assertEcho(t, testSocksDial(t, "127.0.0.1:18082", target))
}

func TestComboSplitPayload(t *testing.T) {
	target, closeFn := front101(t)
	defer closeFn()
	cfg := `{"mode":"direct-payload","payload":"GET / HTTP/1.1[crlf][split]Host: [host][crlf][delay_split]Upgrade: websocket[crlf][crlf]","splitDelayMs":10,"listenAddr":"127.0.0.1:18083"}`
	if err := StartComboDialer(cfg); err != nil {
		t.Fatal(err)
	}
	defer StopComboDialer()
	assertEcho(t, testSocksDial(t, "127.0.0.1:18083", target))
}

func TestComboHTTPConnectProxy(t *testing.T) {
	target, closeFn := echoServer(t)
	defer closeFn()
	// Minimal CONNECT proxy.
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
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				var first string
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if first == "" {
						first = line
					}
					if line == "\r\n" {
						break
					}
				}
				parts := strings.Fields(first)
				if len(parts) < 2 || parts[0] != "CONNECT" {
					_, _ = io.WriteString(c, "HTTP/1.1 405 Nope\r\n\r\n")
					return
				}
				up, err := net.Dial("tcp", parts[1])
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	proxyHost, proxyPort, _ := net.SplitHostPort(ln.Addr().String())
	cfg := fmt.Sprintf(`{"mode":"http-connect","proxyHost":%q,"proxyPort":%s,"listenAddr":"127.0.0.1:18084"}`, proxyHost, proxyPort)
	if err := StartComboDialer(cfg); err != nil {
		t.Fatal(err)
	}
	defer StopComboDialer()
	assertEcho(t, testSocksDial(t, "127.0.0.1:18084", target))
}

func TestPayloadExpand(t *testing.T) {
	cfg := comboConfig{Sni: "cdn.example.com", ProxyUser: "u", ProxyPass: "p"}
	out := expandPayload("GET / HTTP/1.1[crlf]Host: [sni][crlf][auth][crlf][crlf]", cfg, "srv.example.com", 443)
	if !strings.Contains(out, "Host: cdn.example.com\r\n") {
		t.Fatalf("sni expand failed: %q", out)
	}
	if !strings.Contains(out, "Proxy-Authorization: Basic ") {
		t.Fatalf("auth expand failed: %q", out)
	}
}

func TestXrayStartFreedomAndVersion(t *testing.T) {
	if XrayVersion() == "" {
		t.Fatal("empty xray version")
	}
	target, closeFn := echoServer(t)
	defer closeFn()
	// Generated-config only: structured profile, inbound generated.
	cfg := `{"protocol":"freedom","socksPort":18080}`
	if err := StartXray(cfg, nil); err != nil {
		t.Fatal(err)
	}
	defer StopXray()
	if !IsXrayRunning() {
		t.Fatal("xray not running")
	}
	assertEcho(t, testSocksDial(t, "127.0.0.1:18080", target))
	if totals := XrayByteTotals(); totals == "" {
		t.Fatal("empty byte totals")
	}
}

func TestWireGuardKeypair(t *testing.T) {
	s, err := GenerateWireGuardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(s, ",")
	if len(parts) != 2 || len(parts[0]) != 64 || len(parts[1]) != 64 {
		t.Fatalf("bad keypair shape")
	}
	if parts[0] == parts[1] {
		t.Fatal("priv == pub")
	}
}

// Raw mode (Xray over DNSTT/SlowDNS): bytes must reach the
// fixed upstream untouched — no SOCKS greeting in front.
func TestComboRawPassthrough(t *testing.T) {
	addr, closeFn := echoServer(t)
	defer closeFn()
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	cfg := comboConfig{Mode: "raw", ProxyHost: host, ProxyPort: port}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	c, err := comboDial(cfg, "example.invalid", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := "GET /vless HTTP/1.1\r\nHost: x\r\n\r\n"
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("raw stream altered: %q", buf)
	}
}
