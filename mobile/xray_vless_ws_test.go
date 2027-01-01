package mobile

// Fake VLESS-over-WS-over-TLS server (xray-core inbound in-process)
// regression tests for the v0.8.69 false-CONNECTED bug: the SOCKS
// inbound writes its success reply before the outbound dials, and
// the VLESS header/auth is only sent with the first payload, so a
// CONNECT-only probe passed with a wrong UUID/path and zero data.
// These tests pin the contract the Kotlin probe relies on: only a
// real payload round-trip proves the outbound, and TUN DNS (:53)
// resolves as DNS-over-TCP through the proxy outbound.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	_ "github.com/xtls/xray-core/proxy/vless/inbound"
)

const (
	testUUID      = "123e4567-e89b-12d3-a456-426614174000"
	testWrongUUID = "123e4567-e89b-12d3-a456-426614174999"
)

func testFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// selfSigned returns PEM cert/key for localhost plus the SHA-256
// pin (hex of DER) a pcs/pinnedPeerCertSha256 link would carry.
func selfSigned(t *testing.T) (certPEM, keyPEM, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		hex.EncodeToString(sum[:])
}

func pemLines(s string) []string {
	return strings.Split(strings.TrimSpace(s), "\n")
}

// startFakeVlessWsServer runs a VLESS inbound (ws path /ws, TLS)
// with a freedom outbound; returns its port and cert pin.
func startFakeVlessWsServer(t *testing.T) (port int, pin string) {
	t.Helper()
	certPEM, keyPEM, pin := selfSigned(t)
	port = testFreePort(t)
	cfgJSON, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": testUUID}},
				"decryption": "none",
			},
			"streamSettings": map[string]any{
				"network":  "ws",
				"security": "tls",
				"tlsSettings": map[string]any{
					"certificates": []any{map[string]any{
						"certificate": pemLines(certPEM),
						"key":         pemLines(keyPEM),
					}},
				},
				"wsSettings": map[string]any{
					"path": "/ws",
					"host": "localhost",
				},
			},
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	var cfg conf.Config
	if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
		t.Fatal(err)
	}
	built, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := xcore.New(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return port, pin
}

func startHttpTarget(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("nitrogen-probe-ok"))
		})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

// fakeDnsTcp answers one A query over TCP with 1.2.3.4.
func fakeDnsTcp(t *testing.T) int {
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				n := int(head[0])<<8 | int(head[1])
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil || n < 12 {
					return
				}
				// Response: same id/question, flags 0x8180,
				// one answer A 1.2.3.4 ttl 60.
				resp := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
				resp = append(resp, q[12:]...)
				resp = append(resp,
					0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
				_, _ = c.Write([]byte{byte(len(resp) >> 8), byte(len(resp))})
				_, _ = c.Write(resp)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func clientProfile(serverPort, socksPort, dnsPort int, pin, uuid, path string) string {
	b, _ := json.Marshal(map[string]any{
		"protocol": "vless", "address": "127.0.0.1", "port": serverPort,
		"id": uuid, "transport": "ws", "security": "tls",
		"serverName": "localhost", "host": "localhost", "path": path,
		"fingerprint":          "chrome",
		"pinnedPeerCertSha256": pin,
		"socksPort":            socksPort,
		"dnsServer":            "127.0.0.1",
		"dnsPort":              dnsPort,
	})
	return string(b)
}

// socksConnect dials the client SOCKS inbound and CONNECTs to
// 127.0.0.1:targetPort. A nil error here proves almost nothing —
// that is the bug — callers must exchange payload.
func socksConnect(t *testing.T, socksPort, targetPort int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp",
		fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[1] != 0 {
		t.Fatalf("socks greeting: %v %v", greet, err)
	}
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1,
		byte(targetPort >> 8), byte(targetPort)}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("socks connect reply: %v", err)
	}
	if resp[1] != 0 {
		t.Fatalf("socks connect status %d", resp[1])
	}
	return c
}

func httpThroughSocks(t *testing.T, socksPort, targetPort int) (string, error) {
	t.Helper()
	c := socksConnect(t, socksPort, targetPort)
	defer c.Close()
	if _, err := fmt.Fprintf(c,
		"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return "", err
	}
	body, err := io.ReadAll(c)
	return string(body), err
}

func TestVlessWsTlsPayloadAndDnsThroughProxy(t *testing.T) {
	serverPort, pin := startFakeVlessWsServer(t)
	httpPort := startHttpTarget(t)
	dnsPort := fakeDnsTcp(t)
	socksPort := testFreePort(t)

	profile := clientProfile(serverPort, socksPort, dnsPort, pin, testUUID, "/ws")
	if err := StartXray(profile, nil); err != nil {
		t.Fatal(err)
	}
	defer StopXray()

	// Real payload round-trip through VLESS/WS/TLS + pin.
	body, err := httpThroughSocks(t, socksPort, httpPort)
	if err != nil || !strings.Contains(body, "nitrogen-probe-ok") {
		t.Fatalf("http through vless-ws: err=%v body=%q", err, body)
	}

	// TUN-style DNS: SOCKS UDP associate + query to 8.8.8.8:53.
	// Generated routing sends inbound UDP :53 to the forwarder
	// (asserted in TestGeneratedConfigDnsRoutingAndWsTlsFields);
	// here we associate with the forwarder directly because this
	// VM blocks unconnected UDP sendto, which is how Xray's
	// SOCKS inbound would write the reply back to a UDP client
	// (tun2socks on Android is unaffected). The forwarder relays
	// DNS-over-TCP through the proxy to the fake resolver.
	answer := dnsQueryViaSocksUdp(t, DnsFwdPort)
	if answer != "1.2.3.4" {
		t.Fatalf("dns through proxy answer = %q, want 1.2.3.4", answer)
	}

	// Byte totals move only after real traffic.
	if totals := XrayByteTotals(); totals == "" || totals == "0,0" {
		t.Fatalf("byte totals after traffic = %q", totals)
	}
}

func TestVlessWsWrongUuidOrPathFailsPayloadAudit(t *testing.T) {
	serverPort, pin := startFakeVlessWsServer(t)
	httpPort := startHttpTarget(t)
	dnsPort := fakeDnsTcp(t)

	for _, tc := range []struct{ name, uuid, path string }{
		{"wrong uuid", testWrongUUID, "/ws"},
		{"wrong path", testUUID, "/not-the-path"},
	} {
		socksPort := testFreePort(t)
		profile := clientProfile(
			serverPort, socksPort, dnsPort, pin, tc.uuid, tc.path)
		if err := StartXray(profile, nil); err != nil {
			t.Fatalf("%s: StartXray: %v", tc.name, err)
		}
		// SOCKS CONNECT still replies success (the v0.8.69
		// false-CONNECTED); the payload must fail, which is
		// what the Kotlin probe now requires.
		body, err := httpThroughSocks(t, socksPort, httpPort)
		StopXray()
		if err == nil && strings.Contains(body, "nitrogen-probe-ok") {
			t.Fatalf("%s: payload unexpectedly succeeded", tc.name)
		}
	}
}

func TestGeneratedConfigDnsRoutingAndWsTlsFieldsAudit(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	out := generatedJSON(t, fmt.Sprintf(`{"protocol":"vless",
		"address":"srv.example.com","port":443,
		"id":%q,"transport":"ws","security":"tls",
		"serverName":"sni.example.com","host":"host.example.com",
		"path":"/ws-path","fingerprint":"chrome",
		"pinnedPeerCertSha256":%q}`, testUUID, pin))
	for _, want := range []string{
		`"network":"ws"`, `"security":"tls"`,
		`"serverName":"sni.example.com"`,
		`"host":"host.example.com"`, `"path":"/ws-path"`,
		`"fingerprint":"chrome"`,
		`"pinnedPeerCertSha256":"` + pin + `"`,
		// UDP :53 -> local DNS forwarder, which relays
		// DNS-over-TCP through the proxy outbound.
		`"tag":"dns-fwd"`, `"protocol":"socks"`,
		`"port":1083`,
		`"outboundTag":"dns-fwd"`, `"port":"53"`,
		`"network":"udp"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("generated config missing %s: %s", want, out)
		}
	}
	// Direct fallback: DoH servers, no chain through proxy.
	out = generatedJSON(t, fmt.Sprintf(`{"protocol":"vless",
		"address":"srv.example.com","port":443,"id":%q,
		"transport":"ws","security":"tls","dnsMode":"direct"}`, testUUID))
	if !strings.Contains(out, "https://1.1.1.1/dns-query") ||
		!strings.Contains(out, `"tag":"dns-out"`) ||
		strings.Contains(out, `"tag":"dns-fwd"`) {
		t.Fatalf("direct dns mode wrong: %s", out)
	}
	if _, err := parseXrayProfile(
		`{"protocol":"vless","address":"a","port":443,"id":"x","dnsMode":"bogus"}`,
	); err == nil {
		t.Fatal("bogus dnsMode accepted")
	}
}

// dnsQueryViaSocksUdp sends an A query for example.com to
// 8.8.8.8:53 through a SOCKS UDP association and returns the
// first answer IP.
func dnsQueryViaSocksUdp(t *testing.T, socksPort int) string {
	t.Helper()
	ctrl, err := net.DialTimeout("tcp",
		fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := ctrl.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, greet); err != nil {
		t.Fatal(err)
	}
	// UDP ASSOCIATE 0.0.0.0:0
	if _, err := ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, resp); err != nil || resp[1] != 0 {
		t.Fatalf("udp associate: %v %v", resp, err)
	}
	relayPort := int(resp[8])<<8 | int(resp[9])
	udp, err := net.DialUDP("udp", nil,
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: relayPort})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(6 * time.Second))

	// DNS query id 0x1234, A example.com.
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, 0, 1}
	pkt := []byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53}
	pkt = append(pkt, query...)
	if _, err := udp.Write(pkt); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatalf("dns udp read: %v", err)
	}
	// Strip SOCKS UDP header (10 bytes for IPv4 target), then
	// the answer RDATA is the last 4 bytes of our fake reply.
	if n < 10+12 {
		t.Fatalf("short dns reply %d bytes", n)
	}
	dns := buf[10:n]
	if dns[0] != 0x12 || dns[1] != 0x34 || dns[3]&0x0f != 0 {
		t.Fatalf("bad dns reply header % x", dns[:12])
	}
	return net.IP(dns[len(dns)-4:]).String()
}
