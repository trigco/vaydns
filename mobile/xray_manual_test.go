package mobile

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestXrayManualFinalMaskFragmentMux(t *testing.T) {
	p, err := parseXrayProfile(`{"protocol":"vless","address":"edge.example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","transport":"tcp","security":"reality","serverName":"www.example.com","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"0123abcd","spiderX":"/spider","fragment":"tlshello,100-200,10-20","mux":true,"muxConcurrency":16}`)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := buildXrayConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(gen)
	s := string(b)
	for _, want := range []string{`"finalmask"`, `"fragment"`, `"tlshello"`, `"mux"`, `"concurrency":16`} {
		if !strings.Contains(s, want) {
			t.Fatalf("generated config missing %s: %s", want, s)
		}
	}
}

func TestXrayManualHysteriaSalamander(t *testing.T) {
	p, err := parseXrayProfile(`{"protocol":"hysteria","address":"hy.example.com","port":443,"auth":"auth-pass","transport":"hysteria","security":"tls","serverName":"hy.example.com","obfs":"salamander","obfsPassword":"obfs-pass"}`)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := buildXrayConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(gen)
	if !strings.Contains(string(b), `"salamander"`) {
		t.Fatalf("missing salamander finalmask: %s", b)
	}
}

func TestXrayManualRejectsBadFragmentAndFinalMask(t *testing.T) {
	for _, js := range []string{
		`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","fragment":"nope"}`,
		`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","finalMask":"not-json"}`,
		`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","finalMask":"{\"bogus\":[]}"}`,
		`{"protocol":"trojan","address":"a.example.com","port":443,"password":"x","obfs":"salamander","obfsPassword":"y"}`,
	} {
		if _, err := parseXrayProfile(js); err == nil {
			t.Fatalf("expected rejection: %s", js)
		}
	}
}

func TestXrayDynamicTransportFields(t *testing.T) {
	cases := []struct{ js, want string }{
		{`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","transport":"ws","security":"tls","serverName":"a.example.com","host":"a.example.com","path":"/ws","headers":"{\"User-Agent\":\"Nitrogen\"}","echConfigList":"ECHDATA"}`, `"User-Agent"`},
		{`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","transport":"xhttp","security":"tls","serverName":"a.example.com","path":"/xh","mode":"stream-up","extra":"{\"xmux\":{\"maxConcurrency\":4}}"}`, `"maxConcurrency"`},
		{`{"protocol":"vmess","address":"a.example.com","port":443,"id":"x","transport":"kcp","headerType":"wechat-video","seed":"seed1"}`, `"header-wechat"`},
		{`{"protocol":"trojan","address":"a.example.com","port":443,"password":"x","transport":"tcp","security":"tls","serverName":"a.example.com","headerType":"http","host":"h.example.com","path":"/p"}`, `"tcpSettings"`},
		{`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","transport":"grpc","security":"reality","serverName":"www.example.com","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serviceName":"svc","mode":"multi"}`, `"serviceName":"svc"`},
	}
	for _, c := range cases {
		p, err := parseXrayProfile(c.js)
		if err != nil {
			t.Fatal(err)
		}
		gen, err := buildXrayConfig(p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(gen)
		if !strings.Contains(string(b), c.want) {
			t.Fatalf("missing %s in %s", c.want, b)
		}
	}
	if _, err := parseXrayProfile(`{"protocol":"vless","address":"a.example.com","port":443,"id":"x","transport":"ws","headerType":"http"}`); err == nil {
		t.Fatal("headerType on ws must reject")
	}
}
