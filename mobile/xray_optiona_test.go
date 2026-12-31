package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.zx2c4.com/wireguard/conn"
)

// Option A: generated-config only, allowInsecure translation, combo
// pre-dialer, unified ports, WireGuard protect-before-first-packet.

func TestXrayRawConfigRejected(t *testing.T) {
	for _, raw := range []string{
		`{"inbounds":[],"outbounds":[{"protocol":"freedom"}]}`,
		`{"protocol":"freedom","routing":{"rules":[]}}`,
		`{"protocol":"freedom","log":{"loglevel":"debug"}}`,
		`{"protocol":"freedom","bogusField":1}`,
	} {
		if err := StartXray(raw, nil); err == nil {
			t.Fatalf("raw/unknown config accepted: %s", raw)
		}
	}
	if IsXrayRunning() {
		t.Fatal("xray running after rejected configs")
	}
}

func generatedJSON(t *testing.T, profile string) string {
	t.Helper()
	p, err := parseXrayProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := buildXrayConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(gen)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGeneratedConfigPortsAndNoChainPredialer(t *testing.T) {
	// Default inbound is the unified app SOCKS 1080; combo pre-dialer
	// mode generates no dialerProxy chain and no relay outbound.
	out := generatedJSON(t, `{"protocol":"vless","address":"srv.example.com","port":443,
		"id":"123e4567-e89b-12d3-a456-426614174000","transport":"ws","security":"tls",
		"serverName":"cdn.example.com","host":"cdn.example.com","path":"/ws",
		"combo":{"mode":"direct-payload","sni":"cdn.example.com"}}`)
	if !strings.Contains(out, `"port":1080`) {
		t.Fatalf("generated inbound not %d: %s", AppSocksPort, out)
	}
	if strings.Contains(out, "dialerProxy") || strings.Contains(out, "combo-relay") {
		t.Fatalf("predialer mode generated a relay chain: %s", out)
	}
	if strings.Contains(out, "allowInsecure") {
		t.Fatalf("allowInsecure emitted: %s", out)
	}
	// Relay mode: chain to the distinct combo relay port 1082.
	out = generatedJSON(t, `{"protocol":"vless","address":"srv.example.com","port":443,
		"id":"123e4567-e89b-12d3-a456-426614174000","transport":"ws","security":"tls",
		"comboVia":"relay","combo":{"mode":"direct-payload"}}`)
	if !strings.Contains(out, `"dialerProxy":"combo-relay"`) ||
		!strings.Contains(out, fmt.Sprintf(`"port":%d`, ComboRelayPort)) {
		t.Fatalf("relay mode chain missing/wrong port: %s", out)
	}
}

func TestAllowInsecureTranslated(t *testing.T) {
	// Legacy allowInsecure + serverName -> verifyPeerCertByName, no
	// allowInsecure anywhere (upstream hard-errors on it since
	// 2026-06-01).
	out := generatedJSON(t, `{"protocol":"trojan","address":"1.2.3.4","port":443,
		"password":"x","security":"tls","serverName":"cdn.example.com","allowInsecure":true}`)
	if strings.Contains(out, "allowInsecure") {
		t.Fatalf("allowInsecure emitted: %s", out)
	}
	if !strings.Contains(out, `"verifyPeerCertByName":"cdn.example.com"`) {
		t.Fatalf("allowInsecure not translated to vcn: %s", out)
	}
	// Pin honoured as given; no vcn fallback needed.
	pin := strings.Repeat("ab", 32)
	out = generatedJSON(t, fmt.Sprintf(`{"protocol":"trojan","address":"1.2.3.4","port":443,
		"password":"x","security":"tls","allowInsecure":true,"pinnedPeerCertSha256":%q}`, pin))
	if !strings.Contains(out, `"pinnedPeerCertSha256":"`+pin+`"`) {
		t.Fatalf("pin not emitted: %s", out)
	}
	// Bad pin rejected at profile parse.
	if _, err := parseXrayProfile(`{"protocol":"trojan","address":"a","port":443,
		"password":"x","pinnedPeerCertSha256":"xyz"}`); err == nil {
		t.Fatal("bad pin accepted")
	}
}

func TestComboPreDialerInterceptsOnlyServer(t *testing.T) {
	front, closeFront := front101(t)
	defer closeFront()
	echo, closeEcho := echoServer(t)
	defer closeEcho()
	fh, fpStr, _ := net.SplitHostPort(front)
	var fp int
	fmt.Sscanf(fpStr, "%d", &fp)

	cfg := comboConfig{Mode: "direct-payload", Sni: "example.com"}
	d := &comboPreDialer{cfg: &cfg, matchHost: fh, matchPort: fp}

	// Server endpoint: goes through payload/101 combo, then echoes.
	c, err := d.Dial(context.Background(), nil,
		xnet.TCPDestination(xnet.ParseAddress(fh), xnet.Port(fp)), nil)
	if err != nil {
		t.Fatal(err)
	}
	assertEcho(t, c)

	// Other target: direct pass-through, no payload injected.
	eh, epStr, _ := net.SplitHostPort(echo)
	var ep int
	fmt.Sscanf(epStr, "%d", &ep)
	c, err = d.Dial(context.Background(), nil,
		xnet.TCPDestination(xnet.ParseAddress(eh), xnet.Port(ep)), nil)
	if err != nil {
		t.Fatal(err)
	}
	assertEcho(t, c)

	// UDP to the server endpoint fails closed, never leaks direct.
	if _, err := d.Dial(context.Background(), nil,
		xnet.UDPDestination(xnet.ParseAddress(fh), xnet.Port(fp)), nil); err == nil {
		t.Fatal("UDP to combo server not blocked")
	}
}

// fakeBind records event order; implements PeekLookAtSocketFd.
type fakeBind struct {
	mu     sync.Mutex
	events []string
	fd4    int
}

func (f *fakeBind) log(e string) {
	f.mu.Lock()
	f.events = append(f.events, e)
	f.mu.Unlock()
}
func (f *fakeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	f.log("open")
	return nil, 51820, nil
}
func (f *fakeBind) Close() error         { f.log("close"); return nil }
func (f *fakeBind) SetMark(uint32) error { return nil }
func (f *fakeBind) BatchSize() int       { return 1 }
func (f *fakeBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return nil, fmt.Errorf("no endpoint")
}
func (f *fakeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	f.log("send")
	return nil
}
func (f *fakeBind) PeekLookAtSocketFd4() (int, error) { return f.fd4, nil }
func (f *fakeBind) PeekLookAtSocketFd6() (int, error) { return -1, fmt.Errorf("no v6") }

type fakeProtect struct {
	mu    sync.Mutex
	fds   []int
	order *fakeBind
	ok    bool
}

func (p *fakeProtect) Protect(fd int) bool {
	p.mu.Lock()
	p.fds = append(p.fds, fd)
	p.mu.Unlock()
	if p.order != nil {
		p.order.log("protect")
	}
	return p.ok
}

func TestWireGuardProtectBeforeFirstPacket(t *testing.T) {
	inner := &fakeBind{fd4: 42}
	cb := &fakeProtect{order: inner, ok: true}
	SetProtectCallback(cb)
	defer SetProtectCallback(nil)

	b := newProtectBind(inner)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := b.Send([][]byte{{1}}, nil); err != nil {
		t.Fatal(err)
	}
	inner.mu.Lock()
	got := strings.Join(inner.events, ",")
	inner.mu.Unlock()
	if got != "open,protect,send" {
		t.Fatalf("event order = %s, want open,protect,send", got)
	}
	cb.mu.Lock()
	fds := append([]int(nil), cb.fds...)
	cb.mu.Unlock()
	if len(fds) != 1 || fds[0] != 42 {
		t.Fatalf("protected fds = %v", fds)
	}
}

func TestWireGuardProtectFailsClosed(t *testing.T) {
	inner := &fakeBind{fd4: 7}
	SetProtectCallback(&fakeProtect{ok: false})
	defer SetProtectCallback(nil)
	b := newProtectBind(inner)
	if _, _, err := b.Open(0); err == nil {
		t.Fatal("Open succeeded despite protect failure")
	}
	inner.mu.Lock()
	got := strings.Join(inner.events, ",")
	inner.mu.Unlock()
	if got != "open,close" {
		t.Fatalf("events = %s, want open,close (fail closed)", got)
	}
}

func TestWireGuardProtectLateCallback(t *testing.T) {
	inner := &fakeBind{fd4: 9}
	SetProtectCallback(nil)
	b := newProtectBind(inner)
	wgBind.Store(b)
	defer wgBind.Store(nil)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	// Callback arrives after Open: first Send must protect first.
	cb := &fakeProtect{order: inner, ok: true}
	SetProtectCallback(cb)
	defer SetProtectCallback(nil)
	if err := b.Send([][]byte{{1}}, nil); err != nil {
		t.Fatal(err)
	}
	inner.mu.Lock()
	got := strings.Join(inner.events, ",")
	inner.mu.Unlock()
	if got != "open,protect,send" {
		t.Fatalf("event order = %s, want open,protect,send", got)
	}
}
