package mobile

// Trimmed Xray-core client embedded in the same gomobile AAR / Go runtime
// as the VayDNS engine (one libgojni.so). Only client-side features are
// registered: no commander/API, metrics, observatory, reverse, FakeDNS,
// TOML/YAML loaders, or inbound VLESS/VMess servers. This keeps the APK
// delta as small as a full Xray client allows while covering
// VLESS/VMess/Trojan/Shadowsocks(+2022)/WireGuard/Hysteria and plain
// SOCKS5/HTTP(S) proxy outbounds (proxy/socks + proxy/http are already
// registered for the local inbound / combo chain, so no size delta;
// SOCKS4 has no core outbound and rides the combo relay + freedom) over
// TCP/WS/gRPC/XHTTP(splitHTTP)/HTTPUpgrade/mKCP/TLS/Reality/UDP.
//
// GENERATED CONFIG ONLY (Option A): StartXray takes a structured
// profile (fields below), never a raw Xray JSON config. Raw keys
// (inbounds/outbounds/routing/dns/log/stats/policy/api/...) and unknown
// fields are rejected, so a pasted/panel config cannot smuggle in extra
// inbounds, verbose logging (Xray logs print host/UUID/password),
// dialerProxy chains to arbitrary hosts, or allowInsecure. The config
// is generated here: SOCKS inbound on AppSocksAddr (127.0.0.1:1080, see
// ports.go), one "proxy" outbound, warning log, stats+policy counters.
//
// TLS verification: allowInsecure is never emitted (upstream removed it
// 2026-06-01; it now hard-errors). A legacy profile carrying
// allowInsecure:true is translated: pinnedPeerCertSha256 /
// verifyPeerCertByName are honoured as given; if neither is set,
// verifyPeerCertByName falls back to serverName/host/address so a
// valid cert for that name still verifies against system roots, while
// a self-signed cert fails unless its SHA-256 pin is supplied.
//
// Combo: profile.combo + comboVia:"predialer" (default) installs the
// combo pre-dialer (combo.go) via UseAlternativeSystemDialer for the
// life of the instance; comboVia:"relay" instead starts the combo
// relay on ComboRelayAddr (127.0.0.1:1082) and generates a chained
// SOCKS outbound + sockopt.dialerProxy. Xray-over-DNS is the same
// shape with the DNS engine owning a distinct local SOCKS — not raw
// JSON either; it needs its own generated profile field when wired.
//
// Profile JSON fields (all optional except as validated):
//
//	protocol   vless|vmess|trojan|shadowsocks|hysteria|socks|socks4|http|wireguard|freedom
//	address, port
//	id         vless/vmess UUID
//	password   trojan/shadowsocks; socks/http proxy password
//	username   socks/socks4/http proxy user (socks4: user ID only)
//	method     shadowsocks cipher (incl. 2022-blake3-*)
//	flow, encryption        vless
//	cipher                  vmess security (auto|aes-128-gcm|chacha20-poly1305|none|zero)
//	auth                    hysteria2 auth
//	transport  tcp|ws|grpc|xhttp|httpupgrade|kcp|hysteria (default tcp;
//	           hysteria protocol forces hysteria)
//	security   none|tls|reality (default: tls for trojan/hysteria, else none)
//	serverName, host, path, serviceName, mode (xhttp), alpn (comma list),
//	fingerprint, publicKey, shortId, spiderX (reality)
//	pinnedPeerCertSha256, verifyPeerCertByName, allowInsecure (legacy)
//	combo      comboConfig object (combo.go); comboVia predialer|relay
//	socksPort  app SOCKS port override (tests); default AppSocksPort
//	dnsServer, dnsPort  resolver for TUN DNS (default 8.8.8.8:53)
//
// DNS (v0.8.69 zero-data fix): the TUN hands apps a resolver IP
// (8.8.8.8), tun2socks turns that into SOCKS UDP/TCP to :53, and
// a VLESS/WS-class outbound often cannot carry UDP at all (XUDP
// needs server support; CDN-fronted WS has none) — connected in
// <1s, DOWN 0 B/s, because no app can resolve a name. The
// generated config therefore routes inbound :53 to a dns
// outbound; Xray's built-in DNS client answers A/AAAA by querying
// DNS-over-TCP (tcp://dnsServer:dnsPort, DoH 1.1.1.1 fallback
// when the server blocks :53 egress), and those queries are
// tag-routed (inboundTag "dns-query") through the proxy outbound,
// so resolution rides the TCP transport and stays in the tunnel.
// Non-A/AAAA queries get REFUSED (dns outbound default), which
// resolvers fall back from immediately. No extra listener/port.
//	dnsMode    proxy (default) | direct — how TUN DNS (port 53 from
//	           the SOCKS inbound) resolves; see buildXrayConfig.
//
// DNS: the TUN hands apps a resolver IP, tun2socks turns that into
// SOCKS UDP/TCP to :53, and a VLESS/WS-class outbound often cannot
// carry UDP at all — connected, zero data. The generated config
// therefore routes inbound UDP :53 to the local DNS forwarder
// (dnsfwd.go, 127.0.0.1:1083), which relays each query as
// DNS-over-TCP through the app SOCKS inbound and thus the proxy
// outbound — queries stay inside the tunnel over any TCP
// transport (Xray's own dns outbound would answer A/AAAA over the
// direct dialer). TCP :53 routes straight to the proxy outbound.
// dnsMode=direct is the
// Kotlin probe's fallback when the server blocks :53 egress: the
// built-in DNS client queries DoH 1.1.1.1 (plain 8.8.8.8 second)
// over the protected direct dialer — functional, but queries leave
// the tunnel, so it is never the first choice.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"

	xcore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"

	// Mandatory features.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"

	// Optional features actually used by client configs.
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"

	// Client proxies (outbound) + local inbounds.
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/dns"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/http"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/loopback"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	_ "github.com/xtls/xray-core/proxy/socks"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/proxy/wireguard"

	// Transports.
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/headers/http"
	_ "github.com/xtls/xray-core/transport/internet/headers/noop"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/kcp"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// ProtectCallback lets Android VpnService.protect(fd) run on every socket
// the Go engines dial (Xray outbounds, WireGuard UDP, combo dialer), so
// engine traffic never loops into our own TUN. Set once from Kotlin.
type ProtectCallback interface {
	Protect(fd int) bool
}

var (
	protectMu         sync.RWMutex
	protectCb         ProtectCallback
	protectRegistered bool // dialer controller registered on default dialer
)

// SetProtectCallback registers the VpnService.protect bridge. Safe to call
// repeatedly; the latest callback wins. Registration of Xray's dialer
// controller only works while the default system dialer is installed
// (not during a combo pre-dialer run), so it is retried on every call
// until it succeeds; the pre-dialer and WireGuard bind protect sockets
// themselves regardless (combo.go, wireguard.go). A new callback also
// invalidates any WireGuard protect done for the previous VpnService.
func SetProtectCallback(cb ProtectCallback) {
	protectMu.Lock()
	protectCb = cb
	registered := protectRegistered
	protectMu.Unlock()
	if !registered {
		if err := internet.RegisterDialerController(func(network, address string, c syscall.RawConn) error {
			return protectRawConn(c)
		}); err == nil {
			protectMu.Lock()
			protectRegistered = true
			protectMu.Unlock()
		}
	}
	wgProtectInvalidate()
}

func currentProtectCallback() ProtectCallback {
	protectMu.RLock()
	defer protectMu.RUnlock()
	return protectCb
}

func protectRawConn(c syscall.RawConn) error {
	cb := currentProtectCallback()
	if cb == nil {
		return nil
	}
	var err error
	_ = c.Control(func(fd uintptr) {
		if !cb.Protect(int(fd)) {
			err = errors.New("vpn protect failed")
		}
	})
	return err
}

var (
	xrayMu       sync.Mutex
	xrayInstance *xcore.Instance
	xrayRelay    bool // combo relay started by StartXray (stop with it)
)

// XrayVersion returns the embedded Xray-core version (shown in Settings,
// checked by the update pipeline against the latest upstream release).
// Pinned in go.mod (v1.260327.0); .github/workflows/xray-update.yml
// opens a weekly PR for newer releases and never auto-merges.
func XrayVersion() string {
	return xcore.Version()
}

// xrayProfile is the structured, generated-config-only input.
type xrayProfile struct {
	Protocol   string `json:"protocol"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ID         string `json:"id"`
	Password   string `json:"password"`
	Method     string `json:"method"`
	Flow       string `json:"flow"`
	Encryption string `json:"encryption"`
	Cipher     string `json:"cipher"`
	Auth       string `json:"auth"`

	Transport   string `json:"transport"`
	Security    string `json:"security"`
	ServerName  string `json:"serverName"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	ServiceName string `json:"serviceName"`
	Mode        string `json:"mode"`
	ALPN        string `json:"alpn"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	SpiderX     string `json:"spiderX"`

	// FinalMask is a raw finalmask JSON object (validated,
	// emitted as streamSettings.finalmask); Fragment is the
	// "packets,length,delay" shorthand expanded into a
	// finalmask tcp fragment mask; Obfs/ObfsPassword are the
	// Hysteria2 salamander finalmask udp mask.
	HeadersRaw     string `json:"-"`             // JSON object, ws/httpupgrade/xhttp
	EchConfigList  string `json:"echConfigList"` // tlsSettings.echConfigList
	Extra          string `json:"extra"`         // xhttpSettings.extra JSON object
	HeaderType     string `json:"headerType"`    // tcp http / kcp header type
	Seed           string `json:"seed"`          // kcp seed
	FinalMaskRaw   string `json:"finalMask"`
	Fragment       string `json:"fragment"`
	Obfs           string `json:"obfs"`
	ObfsPassword   string `json:"obfsPassword"`
	MuxEnabled     bool   `json:"muxEnabled"`
	MuxConcurrency int    `json:"muxConcurrency"`

	PinnedPeerCertSha256 string `json:"pinnedPeerCertSha256"`
	VerifyPeerCertByName string `json:"verifyPeerCertByName"`
	AllowInsecure        bool   `json:"allowInsecure"` // legacy; translated, never emitted

	Username                string            `json:"username"`
	ECHForceQuery           string            `json:"echForceQuery"`
	TLSMinVersion           string            `json:"tlsMinVersion"`
	TLSMaxVersion           string            `json:"tlsMaxVersion"`
	CurvePreferences        string            `json:"curvePreferences"`
	EnableSessionResumption bool              `json:"enableSessionResumption"`
	VerifyPeerCertInNames   string            `json:"verifyPeerCertInNames"`
	Mldsa65Verify           string            `json:"mldsa65Verify"`
	Headers                 map[string]string `json:"headers"`
	HeartbeatPeriod         int               `json:"heartbeatPeriod"`
	GrpcMultiMode           bool              `json:"grpcMultiMode"`
	GrpcIdleTimeout         int               `json:"grpcIdleTimeout"`
	GrpcHealthCheckTimeout  int               `json:"grpcHealthCheckTimeout"`
	GrpcPermitWithoutStream bool              `json:"grpcPermitWithoutStream"`
	GrpcInitialWindowsSize  int               `json:"grpcInitialWindowsSize"`
	UserAgent               string            `json:"userAgent"`
	XhttpExtra              json.RawMessage   `json:"xhttpExtra"`
	KcpMtu                  int               `json:"kcpMtu"`
	KcpTti                  int               `json:"kcpTti"`
	KcpUplinkCapacity       int               `json:"kcpUplinkCapacity"`
	KcpDownlinkCapacity     int               `json:"kcpDownlinkCapacity"`
	KcpCongestion           *bool             `json:"kcpCongestion"`
	KcpReadBufferSize       int               `json:"kcpReadBufferSize"`
	KcpWriteBufferSize      int               `json:"kcpWriteBufferSize"`
	PortHopping             string            `json:"portHopping"`
	UpMbps                  int               `json:"upMbps"`
	DownMbps                int               `json:"downMbps"`
	Congestion              string            `json:"congestion"`
	FinalMask               *xrayFinalMask    `json:"finalmask"`
	Mux                     *xrayMux          `json:"mux"`
	Sniffing                *xraySniffing     `json:"sniffing"`
	Sockopt                 *xraySockopt      `json:"sockopt"`
	UoT                     bool              `json:"uot"`
	UoTVersion              int               `json:"uotVersion"`
	WgSecretKey             string            `json:"wgSecretKey"`
	WgPeerPublicKey         string            `json:"wgPeerPublicKey"`
	WgPreSharedKey          string            `json:"wgPreSharedKey"`
	WgLocalAddress          []string          `json:"wgLocalAddress"`
	WgAllowedIPs            []string          `json:"wgAllowedIPs"`
	WgReserved              []int             `json:"wgReserved"`
	WgMtu                   int               `json:"wgMtu"`
	WgKeepAlive             int               `json:"wgKeepAlive"`
	DNSServers              []string          `json:"dnsServers"`
	DNSQueryStrategy        string            `json:"dnsQueryStrategy"`

	Combo     *comboConfig `json:"combo"`
	ComboVia  string       `json:"comboVia"` // predialer (default) | relay
	SocksPort int          `json:"socksPort"`
	DNSServer string       `json:"dnsServer"` // TUN DNS resolver IP (default 8.8.8.8)
	DNSPort   int          `json:"dnsPort"`   // TUN DNS resolver port (default 53)
	DNSMode   string       `json:"dnsMode"`   // proxy (default) | direct
}

// rawXrayKeys are top-level raw-config keys that must never pass through.
var rawXrayKeys = []string{
	"inbounds", "outbounds", "routing", "dns", "log", "stats", "policy",
	"api", "metrics", "observatory", "burstObservatory", "reverse",
	"fakedns", "fakeDns", "streamSettings", "settings",
	"dialerProxy",
}

func parseXrayProfile(profileJSON string) (*xrayProfile, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(profileJSON), &raw); err != nil {
		return nil, fmt.Errorf("xray profile json: %w", err)
	}
	for _, k := range rawXrayKeys {
		if _, ok := raw[k]; ok {
			return nil, fmt.Errorf("xray raw config not accepted (%q): pass a structured profile, config is generated", k)
		}
	}
	// Accept both editor forms: mux bool|object, headers
	// string-JSON|object (Kotlin manual + audit slices).
	if v, ok := raw["mux"]; ok && (string(v) == "true" || string(v) == "false") {
		if string(v) == "true" {
			raw["mux"] = json.RawMessage(`{"enabled":true}`)
		} else {
			delete(raw, "mux")
		}
		profileJSONBytes, _ := json.Marshal(raw)
		profileJSON = string(profileJSONBytes)
	}
	if v, ok := raw["headers"]; ok && len(v) > 0 && v[0] == '"' {
		var s string
		if err := json.Unmarshal(v, &s); err == nil && s != "" {
			raw["headers"] = json.RawMessage(s)
			profileJSONBytes, _ := json.Marshal(raw)
			profileJSON = string(profileJSONBytes)
		}
	}
	var p xrayProfile
	dec := json.NewDecoder(bytes.NewReader([]byte(profileJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("xray profile: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	if err := p.validateStream(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *xrayProfile) validate() error {
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	p.Transport = strings.ToLower(strings.TrimSpace(p.Transport))
	p.Security = strings.ToLower(strings.TrimSpace(p.Security))
	p.ComboVia = strings.ToLower(strings.TrimSpace(p.ComboVia))
	p.DNSMode = strings.ToLower(strings.TrimSpace(p.DNSMode))
	switch p.DNSMode {
	case "", "proxy", "direct":
	default:
		return fmt.Errorf("xray dnsMode %q not supported", p.DNSMode)
	}
	if p.DNSPort != 0 && (p.DNSPort < 1 || p.DNSPort > 65535) {
		return fmt.Errorf("xray dnsPort %d invalid", p.DNSPort)
	}
	if p.DNSServer != "" && net.ParseIP(p.DNSServer) == nil {
		return fmt.Errorf("xray dnsServer %q is not an IP", p.DNSServer)
	}
	switch p.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria", "socks", "socks4", "http", "wireguard", "freedom":
	default:
		return fmt.Errorf("xray protocol %q not supported", p.Protocol)
	}
	if p.Protocol != "freedom" {
		if p.Address == "" || p.Port < 1 || p.Port > 65535 {
			return errors.New("xray address/port required")
		}
	}
	switch p.Protocol {
	case "vless", "vmess":
		if p.ID == "" {
			return fmt.Errorf("xray %s id required", p.Protocol)
		}
	case "trojan":
		if p.Password == "" {
			return errors.New("xray trojan password required")
		}
	case "shadowsocks":
		if p.Password == "" || p.Method == "" {
			return errors.New("xray shadowsocks method/password required")
		}
	case "http":
		// Core flat HTTP client drops pass when user is empty.
		if p.Password != "" && p.Username == "" {
			return errors.New("xray http password needs a username")
		}
	case "wireguard":
		if p.WgSecretKey == "" || p.WgPeerPublicKey == "" {
			return errors.New("xray wireguard secretKey/peer publicKey required")
		}
		if len(p.WgReserved) != 0 && len(p.WgReserved) != 3 {
			return errors.New("xray wireguard reserved must be 3 bytes")
		}
		for _, b := range p.WgReserved {
			if b < 0 || b > 255 {
				return errors.New("xray wireguard reserved byte out of range")
			}
		}
		if p.WgMtu != 0 && (p.WgMtu < 576 || p.WgMtu > 9000) {
			return errors.New("xray wireguard mtu must be 576-9000")
		}
	}
	if p.Transport == "" {
		p.Transport = "tcp"
	}
	if p.Protocol == "hysteria" {
		p.Transport = "hysteria"
	}
	if p.Protocol == "http" || p.Protocol == "wireguard" {
		if p.Transport != "tcp" {
			return fmt.Errorf("xray %s outbound needs tcp transport", p.Protocol)
		}
	}
	if p.Protocol == "wireguard" && p.Security != "" && p.Security != "none" {
		return errors.New("xray wireguard outbound has no tls/reality security")
	}
	switch p.Transport {
	case "tcp", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "kcp", "hysteria":
	default:
		return fmt.Errorf("xray transport %q not supported", p.Transport)
	}
	if p.Security == "" {
		if p.Protocol == "trojan" || p.Protocol == "hysteria" {
			p.Security = "tls"
		} else {
			p.Security = "none"
		}
	}
	switch p.Security {
	case "none", "tls", "reality":
	default:
		return fmt.Errorf("xray security %q not supported", p.Security)
	}
	if p.Security == "reality" && p.PublicKey == "" {
		return errors.New("xray reality publicKey required")
	}
	if p.Protocol == "socks" || p.Protocol == "socks4" || p.Protocol == "http" {
		// Plain proxy IS the server: no transport, no Reality,
		// no combo chain on top of it. Core conf drops a
		// password with no username (flat user/pass gate), so
		// reject that shape instead of silently going no-auth.
		if p.Transport != "tcp" {
			return fmt.Errorf("xray %s proxy has no transport %q", p.Protocol, p.Transport)
		}
		if p.Security == "reality" {
			return fmt.Errorf("xray %s proxy cannot use reality", p.Protocol)
		}
		if p.Password != "" && p.Username == "" {
			return fmt.Errorf("xray %s password needs a username", p.Protocol)
		}
		if p.HeaderType != "" && p.HeaderType != "none" {
			return fmt.Errorf("xray %s proxy has no tcp header", p.Protocol)
		}
		if p.Combo != nil {
			return fmt.Errorf("xray %s is already the proxy: combo cannot chain on it", p.Protocol)
		}
		if p.Protocol != "http" && (len(p.Username) > 255 || len(p.Password) > 255) {
			return fmt.Errorf("xray %s username/password too long (max 255 bytes)", p.Protocol)
		}
		if p.MuxEnabled || p.Mux != nil || p.UoT {
			return fmt.Errorf("xray %s proxy does not support mux/uot", p.Protocol)
		}
	}
	if p.Protocol == "socks4" {
		if p.Security != "none" {
			return errors.New("xray socks4 proxy cannot use TLS")
		}
		if p.Password != "" {
			return errors.New("xray socks4 has no password (user ID only)")
		}
		if p.Fragment != "" || p.FinalMaskRaw != "" || p.FinalMask != nil || p.MuxEnabled || p.Mux != nil {
			return errors.New("xray socks4 proxy does not support fragment/finalmask/mux")
		}
		// Core has no SOCKS4 outbound: freedom outbound chained
		// through the combo relay, which speaks SOCKS4 to the
		// proxy. Protocol stays "socks4" so DNS routing /
		// forwarder (gated on != freedom) still apply.
		p.Combo = &comboConfig{
			Mode: "socks4", ProxyHost: p.Address,
			ProxyPort: p.Port, ProxyUser: p.Username,
		}
		p.ComboVia = "relay"
	}
	for _, jf := range []struct{ name, v string }{
		{"headers", p.HeadersRaw}, {"extra", p.Extra},
	} {
		if jf.v != "" {
			var m map[string]json.RawMessage
			if err := json.Unmarshal([]byte(jf.v), &m); err != nil {
				return fmt.Errorf("xray %s must be a JSON object: %w", jf.name, err)
			}
		}
	}
	if p.HeaderType != "" && p.HeaderType != "none" {
		switch p.Transport {
		case "tcp":
			if p.HeaderType != "http" {
				return fmt.Errorf("xray tcp header %q not supported", p.HeaderType)
			}
		case "kcp":
			switch p.HeaderType {
			case "srtp", "utp", "wechat-video", "dtls", "wireguard":
			default:
				return fmt.Errorf("xray kcp header %q not supported", p.HeaderType)
			}
		default:
			return errors.New("xray headerType needs tcp or kcp transport")
		}
	}
	if p.FinalMaskRaw != "" {
		var fm map[string]json.RawMessage
		if err := json.Unmarshal([]byte(p.FinalMaskRaw), &fm); err != nil {
			return fmt.Errorf("xray finalMask must be a JSON object: %w", err)
		}
		for k := range fm {
			if k != "tcp" && k != "udp" && k != "quicParams" {
				return fmt.Errorf("xray finalMask key %q not supported", k)
			}
		}
	}
	if p.Fragment != "" {
		parts := strings.Split(p.Fragment, ",")
		if len(parts) != 3 || parts[0] == "" {
			return errors.New("xray fragment must be packets,length,delay")
		}
		for _, r := range parts[1:] {
			lo, hi, ok := strings.Cut(r, "-")
			loN, err1 := strconv.Atoi(lo)
			hiN, err2 := loN, error(nil)
			if ok {
				hiN, err2 = strconv.Atoi(hi)
			}
			if err1 != nil || err2 != nil || loN < 0 || hiN < loN {
				return fmt.Errorf("xray fragment range %q invalid", r)
			}
		}
		switch p.Transport {
		case "tcp", "ws", "xhttp", "splithttp", "httpupgrade":
		default:
			return errors.New("xray fragment needs a TCP transport")
		}
	}
	if p.Obfs != "" {
		if p.Protocol != "hysteria" || p.Obfs != "salamander" || p.ObfsPassword == "" {
			return errors.New("xray obfs: only hysteria salamander with password")
		}
	}
	if p.MuxConcurrency < 0 || p.MuxConcurrency > 1024 {
		return errors.New("xray muxConcurrency must be 0-1024")
	}
	if err := validateCertPin(p.PinnedPeerCertSha256); err != nil {
		return err
	}
	if p.Combo != nil {
		if err := p.Combo.validate(); err != nil {
			return err
		}
		if p.ComboVia == "" {
			p.ComboVia = "predialer"
		}
		if p.ComboVia != "predialer" && p.ComboVia != "relay" {
			return fmt.Errorf("xray comboVia %q not supported", p.ComboVia)
		}
		if p.Transport == "hysteria" || p.Transport == "kcp" {
			return errors.New("xray combo requires a TCP transport")
		}
	}
	if p.SocksPort != 0 && (p.SocksPort < 1 || p.SocksPort > 65535) {
		return fmt.Errorf("xray socksPort %d invalid", p.SocksPort)
	}
	if p.SocksPort == ComboRelayPort {
		return fmt.Errorf("xray socksPort must not collide with combo relay %d", ComboRelayPort)
	}
	if p.DNSServer != "" && net.ParseIP(p.DNSServer) == nil {
		return fmt.Errorf("xray dnsServer %q is not an IP", p.DNSServer)
	}
	if p.DNSPort != 0 && (p.DNSPort < 1 || p.DNSPort > 65535) {
		return fmt.Errorf("xray dnsPort %d invalid", p.DNSPort)
	}
	return nil
}

// validateCertPin accepts comma-separated SHA-256 hex (colons allowed,
// OpenSSL style), matching upstream pinnedPeerCertSha256 parsing.
func validateCertPin(pin string) error {
	if strings.TrimSpace(pin) == "" {
		return nil
	}
	for _, v := range strings.Split(pin, ",") {
		v = strings.TrimSpace(strings.ReplaceAll(v, ":", ""))
		if v == "" {
			continue
		}
		b, err := hex.DecodeString(v)
		if err != nil || len(b) != 32 {
			return errors.New("xray pinnedPeerCertSha256 must be SHA-256 hex (64 chars, comma-separated for multiple)")
		}
	}
	return nil
}

// tlsSettings builds generated tlsSettings. allowInsecure is translated
// to pinnedPeerCertSha256/verifyPeerCertByName and never emitted.
func (p *xrayProfile) tlsSettings() map[string]any {
	sni := p.ServerName
	if sni == "" {
		sni = p.Host
	}
	ts := map[string]any{}
	if sni != "" {
		ts["serverName"] = sni
	}
	if p.ALPN != "" {
		var alpn []string
		for _, a := range strings.Split(p.ALPN, ",") {
			if a = strings.TrimSpace(a); a != "" {
				alpn = append(alpn, a)
			}
		}
		if len(alpn) > 0 {
			ts["alpn"] = alpn
		}
	}
	if p.Fingerprint != "" {
		ts["fingerprint"] = p.Fingerprint
	}
	if p.EchConfigList != "" {
		ts["echConfigList"] = p.EchConfigList
	}
	if p.PinnedPeerCertSha256 != "" {
		ts["pinnedPeerCertSha256"] = p.PinnedPeerCertSha256
	}
	vcn := p.VerifyPeerCertByName
	if vcn == "" && p.AllowInsecure && p.PinnedPeerCertSha256 == "" {
		// Legacy allowInsecure: verify against roots for the name the
		// cert is expected to carry instead of skipping verification.
		vcn = sni
		if vcn == "" && net.ParseIP(p.Address) == nil {
			vcn = p.Address
		}
	}
	if vcn != "" {
		ts["verifyPeerCertByName"] = vcn
	}
	return ts
}

// buildXrayConfig generates the full Xray config for a validated
// profile. It is the only config StartXray will run.
func buildXrayConfig(p *xrayProfile) (map[string]any, error) {
	socksPort := p.SocksPort
	if socksPort == 0 {
		socksPort = AppSocksPort
	}
	settings := map[string]any{}
	switch p.Protocol {
	case "freedom":
		// no settings
	case "vless":
		settings["address"] = p.Address
		settings["port"] = p.Port
		settings["id"] = p.ID
		if p.Flow != "" {
			settings["flow"] = p.Flow
		}
		enc := p.Encryption
		if enc == "" {
			enc = "none"
		}
		settings["encryption"] = enc
	case "vmess":
		settings["address"] = p.Address
		settings["port"] = p.Port
		settings["id"] = p.ID
		cipher := p.Cipher
		if cipher == "" {
			cipher = "auto"
		}
		settings["security"] = cipher
	case "trojan":
		settings["address"] = p.Address
		settings["port"] = p.Port
		settings["password"] = p.Password
	case "shadowsocks":
		settings["address"] = p.Address
		settings["port"] = p.Port
		settings["method"] = p.Method
		settings["password"] = p.Password
		if p.UoT {
			settings["uot"] = true
			if p.UoTVersion > 0 {
				settings["UoTVersion"] = p.UoTVersion
			}
		}
	case "socks", "http":
		// Flat shape both core confs accept (address/port/
		// user/pass); https proxy = security tls stream.
		settings["address"] = p.Address
		settings["port"] = p.Port
		if p.Username != "" {
			settings["user"] = p.Username
		}
		if p.Password != "" {
			settings["pass"] = p.Password
		}
		if p.Protocol == "socks" && p.UoT {
			settings["uot"] = true
			if p.UoTVersion > 0 {
				settings["UoTVersion"] = p.UoTVersion
			}
		}
		if p.Protocol == "http" && len(p.Headers) > 0 {
			h := map[string]any{}
			for k, v := range p.Headers {
				h[k] = v
			}
			settings["headers"] = h
		}
	case "socks4":
		// freedom outbound (see validate): no settings, the
		// relay chain below carries every TCP dial via SOCKS4.
		// UDP has no SOCKS4 path and fails in the chain, never
		// leaks direct.
	case "wireguard":
		peer := map[string]any{
			"publicKey": p.WgPeerPublicKey,
			"endpoint":  net.JoinHostPort(p.Address, strconv.Itoa(p.Port)),
		}
		if p.WgPreSharedKey != "" {
			peer["preSharedKey"] = p.WgPreSharedKey
		}
		if p.WgKeepAlive > 0 {
			peer["keepAlive"] = p.WgKeepAlive
		}
		if len(p.WgAllowedIPs) > 0 {
			peer["allowedIPs"] = p.WgAllowedIPs
		}
		settings["secretKey"] = p.WgSecretKey
		settings["noKernelTun"] = true // Android: userspace only
		settings["peers"] = []any{peer}
		if len(p.WgLocalAddress) > 0 {
			settings["address"] = p.WgLocalAddress
		}
		if p.WgMtu > 0 {
			settings["mtu"] = p.WgMtu
		}
		if len(p.WgReserved) == 3 {
			settings["reserved"] = p.WgReserved
		}
	case "hysteria":
		settings["version"] = 2
		settings["address"] = p.Address
		settings["port"] = p.Port
	}

	stream := map[string]any{}
	network := p.Transport
	if network == "xhttp" {
		network = "splithttp"
	}
	if p.Protocol != "freedom" && p.Protocol != "wireguard" {
		stream["network"] = network
		switch p.Transport {
		case "tcp":
			if p.HeaderType == "http" {
				req := map[string]any{"version": "1.1", "method": "GET"}
				if p.Path != "" {
					req["path"] = []any{p.Path}
				}
				if p.Host != "" {
					req["headers"] = map[string]any{
						"Host": []any{p.Host},
					}
				}
				stream["tcpSettings"] = map[string]any{
					"header": map[string]any{
						"type": "http", "request": req,
					},
				}
			}
		case "kcp":
			// header/seed migrated to finalmask udp masks
			// (finalMaskMap); core rejects them in kcpSettings.
			if kcp := p.kcpMap(); len(kcp) > 0 {
				stream["kcpSettings"] = kcp
			}
		case "ws":
			ws := map[string]any{}
			if p.Host != "" {
				ws["host"] = p.Host
			}
			if p.Path != "" {
				ws["path"] = p.Path
			}
			if len(p.Headers) > 0 {
				h := map[string]any{}
				for k, v := range p.Headers {
					h[k] = v
				}
				ws["headers"] = h
			}
			stream["wsSettings"] = ws
		case "httpupgrade":
			hu := map[string]any{}
			if p.Host != "" {
				hu["host"] = p.Host
			}
			if p.Path != "" {
				hu["path"] = p.Path
			}
			if len(p.Headers) > 0 {
				h := map[string]any{}
				for k, v := range p.Headers {
					h[k] = v
				}
				hu["headers"] = h
			}
			stream["httpupgradeSettings"] = hu
		case "grpc":
			grpc := map[string]any{}
			if p.ServiceName != "" {
				grpc["serviceName"] = p.ServiceName
			}
			if p.Host != "" {
				grpc["authority"] = p.Host
			}
			stream["grpcSettings"] = grpc
		case "xhttp", "splithttp":
			xh := map[string]any{}
			if p.Host != "" {
				xh["host"] = p.Host
			}
			if p.Path != "" {
				xh["path"] = p.Path
			}
			if p.Mode != "" {
				xh["mode"] = p.Mode
			}
			if len(p.Headers) > 0 {
				h := map[string]any{}
				for k, v := range p.Headers {
					h[k] = v
				}
				xh["headers"] = h
			}
			if p.Extra != "" {
				var ex map[string]any
				_ = json.Unmarshal([]byte(p.Extra), &ex)
				xh["extra"] = ex
			}
			stream["xhttpSettings"] = xh
		case "hysteria":
			hs := map[string]any{"version": 2}
			if p.Auth != "" {
				hs["auth"] = p.Auth
			}
			stream["hysteriaSettings"] = hs
		}
		switch p.Security {
		case "tls":
			stream["security"] = "tls"
			stream["tlsSettings"] = p.tlsSettings()
		case "reality":
			stream["security"] = "reality"
			rs := map[string]any{
				"publicKey":   p.PublicKey,
				"fingerprint": p.Fingerprint,
			}
			if rs["fingerprint"] == "" {
				rs["fingerprint"] = "chrome"
			}
			sni := p.ServerName
			if sni == "" {
				sni = p.Host
			}
			if sni != "" {
				rs["serverName"] = sni
			}
			if p.ShortID != "" {
				rs["shortId"] = p.ShortID
			}
			if p.SpiderX != "" {
				rs["spiderX"] = p.SpiderX
			}
			stream["realitySettings"] = rs
		}
	}

	// finalmask / fragment / salamander obfs.
	if p.Protocol != "freedom" &&
		(p.FinalMaskRaw != "" || p.FinalMask != nil ||
			p.Fragment != "" || p.Obfs != "" ||
			p.Seed != "" || p.PortHopping != "" ||
			p.UpMbps > 0 || p.DownMbps > 0 ||
			p.Congestion != "" ||
			(p.Transport == "kcp" && p.HeaderType != "" &&
				p.HeaderType != "none")) {
		fm := map[string]any{}
		if typed := p.finalMaskMap(); typed != nil {
			fm = typed
		}
		if p.FinalMaskRaw != "" {
			rawFm := map[string]any{}
			_ = json.Unmarshal([]byte(p.FinalMaskRaw), &rawFm)
			for k, v := range rawFm {
				if _, exists := fm[k]; !exists {
					fm[k] = v
				}
			}
		}
		if p.Fragment != "" {
			parts := strings.Split(p.Fragment, ",")
			tcp, _ := fm["tcp"].([]any)
			fm["tcp"] = append(tcp, map[string]any{
				"type": "fragment",
				"settings": map[string]any{
					"packets": parts[0],
					"length":  parts[1],
					"delay":   parts[2],
				},
			})
		}
		if p.Obfs == "salamander" {
			udp, _ := fm["udp"].([]any)
			fm["udp"] = append(udp, map[string]any{
				"type": "salamander",
				"settings": map[string]any{
					"password": p.ObfsPassword,
				},
			})
		}
		stream["finalmask"] = fm
	}

	outboundProtocol := p.Protocol
	if outboundProtocol == "socks4" {
		outboundProtocol = "freedom"
	}
	proxy := map[string]any{
		"tag":      "proxy",
		"protocol": outboundProtocol,
		"settings": settings,
	}
	if p.Protocol != "freedom" {
		if mux := p.muxMap(); mux != nil {
			if _, ok := mux["concurrency"]; !ok &&
				p.MuxConcurrency > 0 {
				mux["concurrency"] = p.MuxConcurrency
			}
			proxy["mux"] = mux
		} else if p.MuxEnabled {
			mux := map[string]any{"enabled": true}
			if p.MuxConcurrency > 0 {
				mux["concurrency"] = p.MuxConcurrency
			}
			proxy["mux"] = mux
		}
	}
	if sockopt := p.sockoptMap(); sockopt != nil && len(sockopt) > 0 {
		stream["sockopt"] = sockopt
	}
	if len(stream) > 0 {
		proxy["streamSettings"] = stream
	}
	outbounds := []any{proxy}

	if p.Combo != nil && p.ComboVia == "relay" {
		// Relay mode only: chain through combo relay SOCKS on
		// ComboRelayAddr. Pre-dialer mode generates no chain at all.
		stream["sockopt"] = map[string]any{"dialerProxy": "combo-relay"}
		proxy["streamSettings"] = stream
		outbounds = append(outbounds, map[string]any{
			"tag":      "combo-relay",
			"protocol": "socks",
			"settings": map[string]any{
				"address": "127.0.0.1",
				"port":    ComboRelayPort,
			},
		})
	}

	inbound := map[string]any{
		"tag":      "socks-in",
		"listen":   "127.0.0.1",
		"port":     socksPort,
		"protocol": "socks",
		"settings": map[string]any{"udp": true, "auth": "noauth"},
	}
	if sniffing := p.sniffingMap(); sniffing != nil {
		inbound["sniffing"] = sniffing
	}
	gen := map[string]any{
		// Never verbose: Xray logs print host/UUID/password.
		"log":   map[string]any{"loglevel": "warning"},
		"stats": map[string]any{},
		"policy": map[string]any{
			"system": map[string]any{
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"inbounds":  []any{inbound},
		"outbounds": outbounds,
	}
	if p.Protocol != "freedom" {
		// TUN DNS (:53 via tun2socks/SOCKS) must not depend on
		// UDP through a WS-class outbound. Route it to a dns
		// outbound; everything else falls through to "proxy"
		// (first outbound). See dnsMode in the file header.
		dnsOut := map[string]any{
			"tag":      "dns-out",
			"protocol": "dns",
		}
		if p.DNSMode == "direct" {
			// Built-in DNS client over the protected direct
			// dialer: DoH first (carrier cannot tamper),
			// plain second. UseIPv4: a direct AAAA answer
			// would send apps at IPv6 the proxy may not
			// carry, stalling instead of loading.
			dnsOut["settings"] = map[string]any{}
			servers := []any{
				"https://1.1.1.1/dns-query",
				"8.8.8.8",
			}
			if len(p.DNSServers) > 0 {
				servers = servers[:0]
				for _, srv := range p.DNSServers {
					if srv = strings.TrimSpace(srv); srv != "" {
						servers = append(servers, srv)
					}
				}
			}
			strategy := p.DNSQueryStrategy
			if strategy == "" {
				strategy = "UseIPv4"
			}
			gen["dns"] = map[string]any{
				"servers":       servers,
				"queryStrategy": strategy,
			}
		} else {
			// UDP :53 -> local forwarder (dnsfwd.go),
			// which relays DNS-over-TCP through the
			// proxy outbound. TCP :53 falls through to
			// the proxy outbound directly.
			dnsOut = map[string]any{
				"tag":      "dns-fwd",
				"protocol": "socks",
				"settings": map[string]any{
					"address": "127.0.0.1",
					"port":    DnsFwdPort,
				},
			}
		}
		gen["outbounds"] = append(outbounds, dnsOut)
		network := "udp"
		if p.DNSMode == "direct" {
			network = "udp,tcp"
		}
		gen["routing"] = map[string]any{
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []any{"socks-in"},
					"port":        "53",
					"network":     network,
					"outboundTag": dnsOut["tag"],
				},
			},
		}
	}
	return gen, nil
}

// StartXray starts the embedded Xray client from a structured profile
// JSON (see file header); the Xray config is generated, raw JSON
// passthrough is rejected. Any previous instance is closed first. The
// generated SOCKS inbound is AppSocksAddr (127.0.0.1:1080); StartTun
// then forwards TUN traffic through it exactly like the DNS engine.
func StartXray(profileJSON string, cb Callback) error {
	p, err := parseXrayProfile(profileJSON)
	if err != nil {
		return err
	}
	gen, err := buildXrayConfig(p)
	if err != nil {
		return err
	}
	genJSON, err := json.Marshal(gen)
	if err != nil {
		return err
	}
	var cfg conf.Config
	if err := json.Unmarshal(genJSON, &cfg); err != nil {
		return fmt.Errorf("xray generated config: %w", err)
	}
	built, err := cfg.Build()
	if err != nil {
		return fmt.Errorf("xray config build: %w", err)
	}

	xrayMu.Lock()
	defer xrayMu.Unlock()
	stopXrayLocked()

	// DNS forwarder first (dnsMode=proxy): generated routing
	// sends inbound UDP :53 to it. A bind failure is a plain
	// start error, never a silent DNS-less "connected".
	if p.Protocol != "freedom" && p.DNSMode != "direct" {
		socksPort := p.SocksPort
		if socksPort == 0 {
			socksPort = AppSocksPort
		}
		resolver := p.DNSServer
		if resolver == "" {
			resolver = "8.8.8.8"
		}
		resolverPort := p.DNSPort
		if resolverPort == 0 {
			resolverPort = 53
		}
		if err := startDnsForwarder(socksPort, resolver, resolverPort); err != nil {
			return err
		}
	}

	// Install combo routing before the instance can dial. Pre-dialer
	// mode also covers plain profiles (cfg nil = protected
	// pass-through) so protect never depends on whether Xray's
	// dialer controller happened to register on the default dialer.
	var pre *comboPreDialer
	if p.Combo != nil && p.ComboVia == "relay" {
		comboJSON, _ := json.Marshal(p.Combo)
		if err := StartComboDialer(string(comboJSON)); err != nil {
			return err
		}
		xrayRelay = true
		pre = &comboPreDialer{} // relay dial is loopback; still protect others
	} else if p.Combo != nil {
		pre = &comboPreDialer{cfg: p.Combo, matchHost: p.Address, matchPort: p.Port}
	} else {
		pre = &comboPreDialer{}
	}
	internet.UseAlternativeSystemDialer(pre)

	inst, err := xcore.New(built)
	if err != nil {
		internet.UseAlternativeSystemDialer(&comboPreDialer{})
		stopComboRelayLocked()
		stopDnsForwarder()
		return fmt.Errorf("xray new: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		internet.UseAlternativeSystemDialer(&comboPreDialer{})
		stopComboRelayLocked()
		stopDnsForwarder()
		return fmt.Errorf("xray start: %w", err)
	}
	xrayInstance = inst
	if cb != nil {
		cb.OnState(StateConnected, "xray "+xcore.Version(), "")
	}
	return nil
}

// StopXray closes the embedded Xray client and stops a combo relay
// StartXray started. The system dialer is reset to a plain protected
// pass-through, NOT nil: UseAlternativeSystemDialer(nil) installs a
// fresh DefaultSystemDialer and would drop any dialer controller
// registered for VpnService.protect.
func StopXray() {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	stopXrayLocked()
}

func stopXrayLocked() {
	stopDnsForwarder()
	if xrayInstance != nil {
		_ = xrayInstance.Close()
		xrayInstance = nil
	}
	internet.UseAlternativeSystemDialer(&comboPreDialer{})
	stopComboRelayLocked()
}

func stopComboRelayLocked() {
	if xrayRelay {
		StopComboDialer()
		xrayRelay = false
	}
}

// IsXrayRunning reports whether the Xray client is up.
func IsXrayRunning() bool {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	return xrayInstance != nil
}

// XrayByteTotals returns "down,up" cumulative bytes for the main outbound
// (tag "proxy", as generated; chain/combo outbounds excluded),
// or "" when not running.
func XrayByteTotals() string {
	xrayMu.Lock()
	inst := xrayInstance
	xrayMu.Unlock()
	if inst == nil {
		return ""
	}
	mgr, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok || mgr == nil {
		return ""
	}
	var down, up int64
	if c := mgr.GetCounter("outbound>>>proxy>>>traffic>>>downlink"); c != nil {
		down = c.Value()
	}
	if c := mgr.GetCounter("outbound>>>proxy>>>traffic>>>uplink"); c != nil {
		up = c.Value()
	}
	return fmt.Sprintf("%d,%d", down, up)
}
