package mobile

// Data-path regression tests for the v0.8.69 "Connected <1s, DOWN
// 0 B/s" bug (VLESS WS TLS Direct). Root cause: the TUN hands apps
// resolver 8.8.8.8 (NitrogenVpnService.addDnsServer), tun2socks
// turns that into SOCKS UDP to :53, and the generated config had
// no dns outbound / routing at all — UDP :53 fell through to the
// VLESS/WS proxy outbound as XUDP. A WS server that does not carry
// UDP (CDN-fronted, UDP disabled, non-Xray server) silently drops
// it: TCP works (the Kotlin probe CONNECTs 1.1.1.1:53 over TCP and
// the SOCKS inbound replies success before the outbound even
// dials, hence "Connected <1s"), but no app can resolve a name,
// so no data ever flows.
//
// The fake server below models exactly that server: freedom for
// TCP, blackhole for UDP. The fix (buildXrayConfig) routes inbound
// :53 to a dns outbound whose built-in client queries
// DNS-over-TCP through the proxy outbound, so resolution rides
// the TCP transport that demonstrably works.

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
	dpTestUUID      = "123e4567-e89b-12d3-a456-426614174000"
	dpTestWrongUUID = "123e4567-e89b-12d3-a456-426614174999"
)

func dpFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// dpSelfSigned returns PEM cert/key for localhost plus the SHA-256
// pin (hex of DER) a pcs/pinnedPeerCertSha256 link would carry.
func dpSelfSigned(t *testing.T) (certPEM, keyPEM, pin string) {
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

func dpPemLines(s string) []string {
	return strings.Split(strings.TrimSpace(s), "\n")
}

// dpStartVlessWsServer runs a VLESS inbound (ws path /ws, TLS)
// whose UDP egress is blackholed — Md's server shape. TCP egress
// is freedom. Returns its port and cert pin.
func dpStartVlessWsServer(t *testing.T) (port int, pin string) {
	t.Helper()
	certPEM, keyPEM, pin := dpSelfSigned(t)
	port = dpFreePort(t)
	cfgJSON, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{map[string]any{
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": dpTestUUID}},
				"decryption": "none",
			},
			"streamSettings": map[string]any{
				"network":  "ws",
				"security": "tls",
				"tlsSettings": map[string]any{
					"certificates": []any{map[string]any{
						"certificate": dpPemLines(certPEM),
						"key":         dpPemLines(keyPEM),
					}},
				},
				"wsSettings": map[string]any{
					"path": "/ws",
					"host": "localhost",
				},
			},
		}},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"rules": []any{map[string]any{
				"type": "field", "network": "udp", "outboundTag": "block",
			}},
		},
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

func dpStartHttpTarget(t *testing.T) int {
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

// dpFakeDnsTcp answers A queries over TCP with 1.2.3.4. It only
// speaks TCP, like the resolver the fixed config must reach
// through the proxy outbound.
func dpFakeDnsTcp(t *testing.T) int {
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
				for {
					head := make([]byte, 2)
					if _, err := io.ReadFull(c, head); err != nil {
						return
					}
					n := int(head[0])<<8 | int(head[1])
					q := make([]byte, n)
					if _, err := io.ReadFull(c, q); err != nil || n < 12 {
						return
					}
					// Echo only the question (built-in
					// client adds EDNS OPT after it);
					// A gets 1.2.3.4, AAAA gets empty
					// NOERROR.
					qEnd := 12
					for qEnd < len(q) && q[qEnd] != 0 {
						qEnd += int(q[qEnd]) + 1
					}
					qEnd += 5 // root label + qtype + qclass
					if qEnd > len(q) {
						return
					}
					qType := int(q[qEnd-4])<<8 | int(q[qEnd-3])
					anCount := byte(0)
					if qType == 1 {
						anCount = 1
					}
					resp := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, anCount, 0, 0, 0, 0}
					resp = append(resp, q[12:qEnd]...)
					if qType == 1 {
						resp = append(resp,
							0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
					}
					if _, err := c.Write([]byte{byte(len(resp) >> 8), byte(len(resp))}); err != nil {
						return
					}
					if _, err := c.Write(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func dpClientProfile(serverPort, socksPort, dnsPort int, pin, uuid, path string) string {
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

// dpSocksConnect dials the client SOCKS inbound and CONNECTs to
// 127.0.0.1:targetPort. A nil error here proves almost nothing —
// the inbound replies success before the outbound dials, which is
// how the bug showed "Connected <1s" — callers must exchange
// payload.
func dpSocksConnect(t *testing.T, socksPort, targetPort int) net.Conn {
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

func dpHttpThroughSocks(t *testing.T, socksPort, targetPort int) (string, error) {
	t.Helper()
	c := dpSocksConnect(t, socksPort, targetPort)
	defer c.Close()
	if _, err := fmt.Fprintf(c,
		"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return "", err
	}
	body, err := io.ReadAll(c)
	return string(body), err
}

func TestVlessWsTlsDataPathDnsThroughProxy(t *testing.T) {
	serverPort, pin := dpStartVlessWsServer(t)
	httpPort := dpStartHttpTarget(t)
	dnsPort := dpFakeDnsTcp(t)
	socksPort := dpFreePort(t)

	profile := dpClientProfile(serverPort, socksPort, dnsPort, pin, dpTestUUID, "/ws")
	if err := StartXray(profile, nil); err != nil {
		t.Fatal(err)
	}
	defer StopXray()

	// Real payload round-trip through VLESS/WS/TLS + pin. This
	// already worked pre-fix; it is not the bug.
	body, err := dpHttpThroughSocks(t, socksPort, httpPort)
	if err != nil || !strings.Contains(body, "nitrogen-probe-ok") {
		t.Fatalf("http through vless-ws: err=%v body=%q", err, body)
	}

	// TUN-style DNS: A query to 8.8.8.8:53 (what Android sends
	// into the TUN). The server blackholes UDP, so this only
	// answers if generated routing sends :53 to the dns
	// outbound and the built-in client queries DNS-over-TCP
	// through the proxy to the fake resolver.
	if answer := dpDnsQueryViaSocksTcp(t, socksPort); answer != "1.2.3.4" {
		t.Fatalf("dns tcp through proxy answer = %q, want 1.2.3.4", answer)
	}
	// Same over SOCKS UDP associate — the actual TUN path.
	// This VM's sandbox blocks unconnected UDP sendto (EPERM),
	// so Xray's UDP reply cannot leave here; assert it only
	// where loopback UDP echo works (CI/Android do).
	if dpLoopbackUdpWorks(t) {
		if answer := dpDnsQueryViaSocksUdp(t, socksPort); answer != "1.2.3.4" {
			t.Fatalf("dns udp through proxy answer = %q, want 1.2.3.4", answer)
		}
	} else {
		t.Log("loopback UDP sendto blocked in this sandbox; " +
			"UDP-associate DNS assertion skipped (TCP :53 path asserted)")
	}

	// Byte totals move only after real traffic (DOWN 0 B/s was
	// the symptom; counters must not be stuck at zero now).
	if totals := XrayByteTotals(); totals == "" || totals == "0,0" {
		t.Fatalf("byte totals after traffic = %q", totals)
	}
}

func TestVlessWsWrongUuidOrPathFailsPayload(t *testing.T) {
	serverPort, pin := dpStartVlessWsServer(t)
	httpPort := dpStartHttpTarget(t)
	dnsPort := dpFakeDnsTcp(t)

	for _, tc := range []struct{ name, uuid, path string }{
		{"wrong uuid", dpTestWrongUUID, "/ws"},
		{"wrong path", dpTestUUID, "/not-the-path"},
	} {
		socksPort := dpFreePort(t)
		profile := dpClientProfile(
			serverPort, socksPort, dnsPort, pin, tc.uuid, tc.path)
		if err := StartXray(profile, nil); err != nil {
			t.Fatalf("%s: StartXray: %v", tc.name, err)
		}
		// SOCKS CONNECT still replies success (the false
		// CONNECTED); the payload must fail, which is what a
		// correct Kotlin probe has to require.
		body, err := dpHttpThroughSocks(t, socksPort, httpPort)
		StopXray()
		if err == nil && strings.Contains(body, "nitrogen-probe-ok") {
			t.Fatalf("%s: payload unexpectedly succeeded", tc.name)
		}
	}
}

func TestGeneratedConfigDnsRoutingAndWsTlsFields(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	out := generatedJSON(t, fmt.Sprintf(`{"protocol":"vless",
		"address":"srv.example.com","port":443,
		"id":%q,"transport":"ws","security":"tls",
		"serverName":"sni.example.com","host":"host.example.com",
		"path":"/ws-path","fingerprint":"chrome",
		"pinnedPeerCertSha256":%q}`, dpTestUUID, pin))
	for _, want := range []string{
		// SOCKS inbound matches tun2socks target 1080.
		`"listen":"127.0.0.1"`, `"port":1080`, `"udp":true`,
		// WS host/path, TLS SNI/fingerprint/pin verbatim.
		`"network":"ws"`, `"security":"tls"`,
		`"serverName":"sni.example.com"`,
		`"host":"host.example.com"`, `"path":"/ws-path"`,
		`"fingerprint":"chrome"`,
		`"pinnedPeerCertSha256":"` + pin + `"`,
		// :53 -> dns outbound; built-in client queries
		// DNS-over-TCP (tag-routed through proxy), DoH fallback.
		`"tag":"dns-out"`, `"protocol":"dns"`,
		`"outboundTag":"dns-out"`, `"port":"53"`,
		`"address":"tcp://8.8.8.8:53"`, `"tag":"dns-query"`,
		`"inboundTag":["dns-query"]`, `"outboundTag":"proxy"`,
		`"address":"https://1.1.1.1/dns-query"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("generated config missing %s: %s", want, out)
		}
	}
	// Custom resolver replaces both defaults (tests / panel).
	out = generatedJSON(t, fmt.Sprintf(`{"protocol":"vless",
		"address":"srv.example.com","port":443,"id":%q,
		"transport":"ws","security":"tls",
		"dnsServer":"9.9.9.9","dnsPort":5353}`, dpTestUUID))
	if !strings.Contains(out, `"address":"tcp://9.9.9.9:5353"`) ||
		strings.Contains(out, "dns-query") && strings.Contains(out, "1.1.1.1") {
		t.Fatalf("custom dns resolver wrong: %s", out)
	}
	if _, err := parseXrayProfile(
		`{"protocol":"vless","address":"a","port":443,"id":"x","dnsServer":"not-an-ip"}`,
	); err == nil {
		t.Fatal("non-IP dnsServer accepted")
	}
	// Freedom (direct) needs no dns routing.
	out = generatedJSON(t, `{"protocol":"freedom"}`)
	if strings.Contains(out, `"tag":"dns-out"`) {
		t.Fatalf("freedom config gained dns outbound: %s", out)
	}
}

// dpDnsQueryViaSocksUdp sends an A query for example.com to
// 8.8.8.8:53 through a SOCKS UDP association and returns the
// first answer IP.
func dpDnsQueryViaSocksUdp(t *testing.T, socksPort int) string {
	t.Helper()
	ctrl, err := net.DialTimeout("tcp",
		fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(time.Now().Add(8 * time.Second))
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
	_ = udp.SetDeadline(time.Now().Add(8 * time.Second))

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
	// Strip SOCKS UDP header (10 bytes for IPv4 target); the
	// answer RDATA is the last 4 bytes of the fake reply.
	if n < 10+12 {
		t.Fatalf("short dns reply %d bytes", n)
	}
	dns := buf[10:n]
	if dns[0] != 0x12 || dns[1] != 0x34 || dns[3]&0x0f != 0 {
		t.Fatalf("bad dns reply header % x", dns[:12])
	}
	return net.IP(dns[len(dns)-4:]).String()
}

// dpLoopbackUdpWorks reports whether unconnected UDP sendto works
// here (some sandboxes EPERM it, which also blocks Xray's SOCKS
// UDP replies through no fault of the config).
func dpLoopbackUdpWorks(t *testing.T) bool {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return false
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 64)
		if n, src, err := srv.ReadFromUDP(buf); err == nil {
			_, _ = srv.WriteToUDP(buf[:n], src)
		}
	}()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.WriteToUDP([]byte("ping"), srv.LocalAddr().(*net.UDPAddr)); err != nil {
		return false
	}
	_, _, err = c.ReadFromUDP(make([]byte, 64))
	return err == nil
}

// dpDnsQueryViaSocksTcp sends an A query for example.com as
// DNS-over-TCP to :53 through a SOCKS CONNECT and returns
// the first answer IP. Routing must send TCP :53 to dns-out too.
func dpDnsQueryViaSocksTcp(t *testing.T, socksPort int) string {
	t.Helper()
	c := dpSocksConnect(t, socksPort, 53)
	defer c.Close()
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, 0, 1}
	if _, err := c.Write(append([]byte{0, byte(len(query))}, query...)); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("dns tcp read length: %v", err)
	}
	n := int(head[0])<<8 | int(head[1])
	resp := make([]byte, n)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("dns tcp read body: %v", err)
	}
	if n < 12 || resp[0] != 0x12 || resp[1] != 0x34 || resp[3]&0x0f != 0 {
		t.Fatalf("bad dns tcp reply % x", resp)
	}
	return net.IP(resp[len(resp)-4:]).String()
}
