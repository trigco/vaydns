package mobile

import (
	"encoding/base64"
	"strings"
	"testing"
)

// 3x-ui client slice: HTTP + WireGuard outbounds (both already
// registered in the pinned core; only the structured schema was
// missing). Fake keys only.
func wgKey(b byte) string {
	return base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func TestXrayHttpOutboundBuilds(t *testing.T) {
	gen := buildProfile(t, `{"protocol":"http","address":"proxy.example.com","port":8080,"username":"u","password":"p","headers":{"X-Test":"1"}}`)
	out := gen["outbounds"].([]any)[0].(map[string]any)
	if out["protocol"] != "http" {
		t.Fatalf("protocol=%v", out["protocol"])
	}
	st := out["settings"].(map[string]any)
	if st["user"] != "u" || st["headers"].(map[string]any)["X-Test"] != "1" {
		t.Fatalf("settings=%v", st)
	}
	// HTTPS proxy: tls security over tcp.
	buildProfile(t, `{"protocol":"http","address":"proxy.example.com","port":443,"security":"tls","serverName":"proxy.example.com"}`)
	if _, err := parseXrayProfile(`{"protocol":"http","address":"a","port":8080,"password":"p"}`); err == nil ||
		!strings.Contains(err.Error(), "username") {
		t.Fatalf("pass-without-user must be named, got %v", err)
	}
}

func TestXrayWireGuardOutboundBuilds(t *testing.T) {
	prof := `{"protocol":"wireguard","address":"wg.example.com","port":51820,` +
		`"wgSecretKey":"` + wgKey(1) + `","wgPeerPublicKey":"` + wgKey(2) + `",` +
		`"wgLocalAddress":["172.16.0.2/32"],"wgAllowedIPs":["0.0.0.0/0"],` +
		`"wgReserved":[1,2,3],"wgMtu":1280,"wgKeepAlive":25}`
	gen := buildProfile(t, prof)
	out := gen["outbounds"].([]any)[0].(map[string]any)
	st := out["settings"].(map[string]any)
	if st["noKernelTun"] != true {
		t.Fatalf("noKernelTun must be true on Android: %v", st)
	}
	peer := st["peers"].([]any)[0].(map[string]any)
	if peer["endpoint"] != "wg.example.com:51820" {
		t.Fatalf("endpoint=%v", peer["endpoint"])
	}
	if _, ok := out["streamSettings"]; ok {
		t.Fatalf("wireguard outbound must not carry streamSettings")
	}
	for _, bad := range []string{
		`{"protocol":"wireguard","address":"a","port":51820}`,
		`{"protocol":"wireguard","address":"a","port":51820,"wgSecretKey":"x","wgPeerPublicKey":"y","wgReserved":[1,2]}`,
		`{"protocol":"wireguard","address":"a","port":51820,"wgSecretKey":"x","wgPeerPublicKey":"y","security":"tls"}`,
	} {
		if _, err := parseXrayProfile(bad); err == nil {
			t.Fatalf("bad wireguard profile accepted: %s", bad)
		}
	}
}
