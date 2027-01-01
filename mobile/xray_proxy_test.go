package mobile

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// Plain-proxy protocols (socks5/socks4/http/https) as the single
// Xray outbound: generated-config shape, validation, and real
// bytes through fake local proxies. Synthetic credentials only.

func splitAddr(t *testing.T, addr string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

// fakeSocks5: username/password auth, CONNECT to IPv4/domain.
func fakeSocks5(t *testing.T, user, pass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if user != "" {
					_, _ = c.Write([]byte{5, 2})
					ah := make([]byte, 2)
					if _, err := io.ReadFull(c, ah); err != nil {
						return
					}
					ub := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(c, ub); err != nil {
						return
					}
					pl := make([]byte, 1)
					if _, err := io.ReadFull(c, pl); err != nil {
						return
					}
					pb := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(c, pb); err != nil {
						return
					}
					if string(ub) != user || string(pb) != pass {
						_, _ = c.Write([]byte{1, 1})
						return
					}
					_, _ = c.Write([]byte{1, 0})
				} else {
					_, _ = c.Write([]byte{5, 0})
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1:
					b := make([]byte, 4)
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 3:
					lb := make([]byte, 1)
					if _, err := io.ReadFull(c, lb); err != nil {
						return
					}
					b := make([]byte, int(lb[0]))
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					host = string(b)
				default:
					return
				}
				pb := make([]byte, 2)
				if _, err := io.ReadFull(c, pb); err != nil {
					return
				}
				port := int(pb[0])<<8 | int(pb[1])
				up, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				_ = c.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// fakeSocks4: CONNECT (0x5A granted), userid ignored.
func fakeSocks4(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				req := make([]byte, 8)
				if _, err := io.ReadFull(c, req); err != nil || req[0] != 4 || req[1] != 1 {
					return
				}
				// userid, NUL-terminated (socks4a domain follows
				// when IP is 0.0.0.x).
				br := bufio.NewReader(c)
				if _, err := br.ReadString(0); err != nil {
					return
				}
				host := net.IP(req[4:8]).String()
				if req[4] == 0 && req[5] == 0 && req[6] == 0 && req[7] != 0 {
					dom, err := br.ReadString(0)
					if err != nil {
						return
					}
					host = strings.TrimRight(dom, "\x00")
				}
				port := int(req[2])<<8 | int(req[3])
				up, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(port)))
				if err != nil {
					_, _ = c.Write([]byte{0, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{0, 0x5A, req[2], req[3], req[4], req[5], req[6], req[7]})
				_ = c.SetDeadline(time.Time{})
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func connectProxyHandler(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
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
	_ = c.SetDeadline(time.Time{})
	go func() { _, _ = io.Copy(up, br) }()
	_, _ = io.Copy(c, up)
}

func fakeHttpProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go connectProxyHandler(c)
		}
	}()
	return ln.Addr().String()
}

func fakeHttpsProxy(t *testing.T) (addr, pinHex string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pinHex = hex.EncodeToString(sum[:])
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go connectProxyHandler(c)
		}
	}()
	return ln.Addr().String(), pinHex
}

func TestXrayProxyProtocolsEcho(t *testing.T) {
	target, closeFn := echoServer(t)
	defer closeFn()

	socks5Addr := fakeSocks5(t, "user", "pass")
	h, p := splitAddr(t, socks5Addr)
	cases := []struct {
		name string
		cfg  string
		port int
	}{
		{"socks5-auth", fmt.Sprintf(
			`{"protocol":"socks","address":%q,"port":%s,"username":"user","password":"pass","transport":"tcp","security":"none","socksPort":18101}`, h, p), 18101},
	}
	socks4Addr := fakeSocks4(t)
	h, p = splitAddr(t, socks4Addr)
	cases = append(cases, struct {
		name string
		cfg  string
		port int
	}{"socks4", fmt.Sprintf(
		`{"protocol":"socks4","address":%q,"port":%s,"username":"userid","transport":"tcp","security":"none","socksPort":18102}`, h, p), 18102})

	httpAddr := fakeHttpProxy(t)
	h, p = splitAddr(t, httpAddr)
	cases = append(cases, struct {
		name string
		cfg  string
		port int
	}{"http", fmt.Sprintf(
		`{"protocol":"http","address":%q,"port":%s,"username":"user","password":"pass","transport":"tcp","security":"none","socksPort":18103}`, h, p), 18103})

	httpsAddr, pin := fakeHttpsProxy(t)
	h, p = splitAddr(t, httpsAddr)
	cases = append(cases, struct {
		name string
		cfg  string
		port int
	}{"https-pin", fmt.Sprintf(
		`{"protocol":"http","address":%q,"port":%s,"username":"user","password":"pass","transport":"tcp","security":"tls","serverName":"127.0.0.1","pinnedPeerCertSha256":%q,"socksPort":18104}`, h, p, pin), 18104})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := StartXray(tc.cfg, nil); err != nil {
				t.Fatal(err)
			}
			defer StopXray()
			assertEcho(t, testSocksDial(t,
				fmt.Sprintf("127.0.0.1:%d", tc.port), target))
		})
	}
}

func TestXrayProxyValidation(t *testing.T) {
	bad := []string{
		`{"protocol":"http","address":"proxy.example.com","port":8080,"password":"pass"}`,
		`{"protocol":"socks","address":"proxy.example.com","port":1080,"password":"pass"}`,
		`{"protocol":"socks4","address":"proxy.example.com","port":1080,"username":"u","password":"p"}`,
		`{"protocol":"socks4","address":"proxy.example.com","port":1080,"security":"tls"}`,
		`{"protocol":"http","address":"proxy.example.com","port":8080,"security":"reality","publicKey":"x"}`,
		`{"protocol":"socks","address":"proxy.example.com","port":1080,"transport":"ws"}`,
		`{"protocol":"http","address":"proxy.example.com","port":8080,"combo":{"mode":"socks5","proxyHost":"127.0.0.1","proxyPort":1080}}`,
	}
	for _, cfg := range bad {
		if _, err := parseXrayProfile(cfg); err == nil {
			t.Fatalf("expected error: %s", cfg)
		}
	}
	good := []string{
		`{"protocol":"socks","address":"proxy.example.com","port":1080}`,
		`{"protocol":"socks4","address":"proxy.example.com","port":1080,"username":"userid"}`,
		`{"protocol":"http","address":"proxy.example.com","port":8443,"security":"tls","serverName":"proxy.example.com"}`,
	}
	for _, cfg := range good {
		prof, err := parseXrayProfile(cfg)
		if err != nil {
			t.Fatalf("good profile rejected: %s: %v", cfg, err)
		}
		gen, err := buildXrayConfig(prof)
		if err != nil {
			t.Fatal(err)
		}
		outbounds := gen["outbounds"].([]any)
		proxy := outbounds[0].(map[string]any)
		want := prof.Protocol
		if want == "socks4" {
			want = "freedom"
		}
		if proxy["protocol"] != want {
			t.Fatalf("%s: outbound protocol %v want %s", cfg, proxy["protocol"], want)
		}
	}
}
