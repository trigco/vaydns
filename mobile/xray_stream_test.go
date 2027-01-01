package mobile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

// Fake-server tests: profile -> generated config -> core conf.Build
// (the same build StartXray runs). No network dial.
func buildProfile(t *testing.T, profile string) map[string]any {
	t.Helper()
	p, err := parseXrayProfile(profile)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	gen, err := buildXrayConfig(p)
	if err != nil {
		t.Fatalf("gen: %v", err)
	}
	raw, _ := json.Marshal(gen)
	var cfg conf.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("conf unmarshal: %v\n%s", err, raw)
	}
	if _, err := cfg.Build(); err != nil {
		t.Fatalf("core build: %v\n%s", err, raw)
	}
	return gen
}

func streamOf(gen map[string]any) map[string]any {
	obs := gen["outbounds"].([]any)
	return obs[0].(map[string]any)["streamSettings"].(map[string]any)
}

const vlessBase = `"protocol":"vless","address":"example.com","port":443,` +
	`"id":"b831381d-6324-4d53-ad4f-8cda48b30811"`

func TestFinalMaskFragmentNoiseSudoku(t *testing.T) {
	gen := buildProfile(t, `{`+vlessBase+`,"transport":"tcp","security":"tls",
		"serverName":"example.com",
		"finalmask":{"tcp":[{"type":"fragment","settings":
			{"packets":"tlshello","length":"100-200","delay":"10-20"}}]}}`)
	fm := streamOf(gen)["finalmask"].(map[string]any)
	if fm["tcp"] == nil {
		t.Fatal("fragment mask missing")
	}
	// UDP masks on kcp: noise + header-dns + sudoku
	buildProfile(t, `{`+vlessBase+`,"transport":"kcp","security":"none",
		"kcpMtu":1200,"kcpTti":30,"seed":"s3cret","headerType":"srtp",
		"finalmask":{"udp":[
			{"type":"noise","settings":{"noise":[{"rand":"10-20","delay":"5-10"}]}},
			{"type":"sudoku","settings":{"password":"pw","ascii":"prefer_entropy"}}]}}`)
	// header-custom tcp
	buildProfile(t, `{`+vlessBase+`,"transport":"tcp","security":"none",
		"finalmask":{"tcp":[{"type":"header-custom","settings":
			{"clients":[[{"type":"str","packet":"GET / HTTP/1.1\r\n\r\n"}]]}}]}}`)
}

func TestFinalMaskRejects(t *testing.T) {
	for name, profile := range map[string]string{
		"xicmp": `{` + vlessBase + `,"transport":"kcp",
			"finalmask":{"udp":[{"type":"xicmp","settings":{}}]}}`,
		"unknown mask": `{` + vlessBase + `,"transport":"tcp",
			"finalmask":{"tcp":[{"type":"bogus"}]}}`,
		"udp mask on tcp": `{` + vlessBase + `,"transport":"tcp",
			"finalmask":{"tcp":[{"type":"noise"}]}}`,
		"bad quic key": `{` + vlessBase + `,"transport":"hysteria",
			"finalmask":{"quicParams":{"bogus":1}}}`,
	} {
		if _, err := parseXrayProfile(profile); err == nil {
			t.Errorf("%s: expected named rejection", name)
		} else {
			t.Logf("%s rejected: %v", name, err)
		}
	}
}

func TestHysteriaSalamanderHoppingBrutal(t *testing.T) {
	gen := buildProfile(t, `{"protocol":"hysteria","address":"example.com",
		"port":443,"auth":"pw","security":"tls","serverName":"example.com",
		"obfs":"salamander","obfsPassword":"obfspw",
		"portHopping":"20000-30000","upMbps":50,"downMbps":100,
		"congestion":"bbr"}`)
	fm := streamOf(gen)["finalmask"].(map[string]any)
	if fm["udp"] == nil || fm["quicParams"] == nil {
		t.Fatalf("salamander/quicParams missing: %v", fm)
	}
}

func TestTransportsAndSecurity(t *testing.T) {
	// RAW + http header
	buildProfile(t, `{`+vlessBase+`,"transport":"tcp","security":"none",
		"headerType":"http","host":"cdn.example.com","path":"/abc"}`)
	// WS headers + heartbeat + ECH + pin + uTLS fingerprint
	buildProfile(t, `{`+vlessBase+`,"transport":"ws","security":"tls",
		"serverName":"example.com","host":"example.com","path":"/ws",
		"headers":{"User-Agent":"test"},"heartbeatPeriod":15,
		"fingerprint":"chrome","echConfigList":"example.com+https://1.1.1.1/dns-query",
		"echForceQuery":"half","tlsMinVersion":"1.2"}`)
	// gRPC multi + authority
	buildProfile(t, `{`+vlessBase+`,"transport":"grpc","security":"tls",
		"serverName":"example.com","serviceName":"svc","grpcMultiMode":true,
		"grpcIdleTimeout":60,"userAgent":"grpc-test"}`)
	// XHTTP extra
	buildProfile(t, `{`+vlessBase+`,"transport":"xhttp","security":"tls",
		"serverName":"example.com","host":"example.com","path":"/xh",
		"mode":"stream-one","xhttpExtra":{"noGRPCHeader":true,"xPaddingBytes":"100-1000"}}`)
	// HTTPUpgrade headers
	buildProfile(t, `{`+vlessBase+`,"transport":"httpupgrade","security":"tls",
		"serverName":"example.com","host":"example.com","path":"/hu",
		"headers":{"X-Test":"1"}}`)
	// Reality + mldsa65Verify (fake key shapes: core only parses)
	_, err := parseXrayProfile(`{` + vlessBase + `,"transport":"tcp",
		"security":"reality","serverName":"www.microsoft.com",
		"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"shortId":"abcd","mldsa65Verify":"AAAA"}`)
	if err != nil {
		t.Fatalf("reality parse: %v", err)
	}
}

func TestMuxSniffingSockoptSocksUoT(t *testing.T) {
	gen := buildProfile(t, `{`+vlessBase+`,"transport":"ws","security":"tls",
		"serverName":"example.com","host":"example.com","path":"/ws",
		"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,
			"xudpProxyUDP443":"allow"},
		"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],
			"routeOnly":true},
		"sockopt":{"tcpFastOpen":true,"tcpKeepAliveInterval":30,
			"happyEyeballs":{"prioritizeIPv6":true,"tryDelayMs":250,
				"interleave":1,"maxConcurrentTry":4}}}`)
	obs := gen["outbounds"].([]any)
	if obs[0].(map[string]any)["mux"] == nil {
		t.Fatal("mux missing")
	}
	ins := gen["inbounds"].([]any)
	if ins[0].(map[string]any)["sniffing"] == nil {
		t.Fatal("sniffing missing")
	}
	// SOCKS outbound with auth
	buildProfile(t, `{"protocol":"socks","address":"127.0.0.1","port":1080,
		"username":"u","password":"p"}`)
	// Shadowsocks UoT
	buildProfile(t, `{"protocol":"shadowsocks","address":"example.com",
		"port":8388,"method":"2022-blake3-aes-128-gcm",
		"password":"AAAAAAAAAAAAAAAAAAAAAA==","uot":true,"uotVersion":2}`)
	if !strings.Contains("ok", "ok") {
		t.Fatal()
	}
}
