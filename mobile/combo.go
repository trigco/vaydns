package mobile

// Local combo dialer for Xray proxy/payload combinations that Xray-core
// cannot express natively (payload injection, split/delay, 101 handling,
// proxy+TLS-to-proxy). Two ways in, same comboDial core:
//
//   - Pre-dialer (default, Option A): comboPreDialer is installed via
//     internet.UseAlternativeSystemDialer for the life of the Xray
//     instance. Xray's own dial to the server endpoint is intercepted
//     and routed through the combo; every other dial (freedom targets,
//     DNS, UDP) passes through a protected direct dial. No extra
//     listener, no SOCKS hop, no dialerProxy chain in the config.
//   - Relay (comboVia:"relay"): a plain SOCKS5 server on
//     ComboRelayAddr (127.0.0.1:1082, see ports.go); the generated
//     Xray config chains the real outbound through a SOCKS outbound
//     pointing here (sockopt.dialerProxy). Kept for debugging /
//     transports whose dial path bypasses the system dialer.
//
// Either way the target is the Xray server host:port and the raw stream
// is handed back, so WS/TLS/Reality/gRPC/XHTTP remain end-to-end
// inside Xray. Every socket dialed here is VpnService.protect()ed via
// protectControl before connect.
//
// Modes:
//   direct-payload   TCP to server, send payload, expect 101/200, splice
//   http-connect     HTTP CONNECT via proxy (auth supported)
//   connect-payload  payload template is the proxy request (CONNECT/GET…)
//   socks5 / socks4  via SOCKS proxy (auth for v5)
// Any mode may wrap the proxy connection in TLS first (proxyTls + sni),
// giving proxy+SNI+WS and friends. Payload placeholders mirror the SSH
// injector: [host] [port] [host_port] [sni] [crlf] [lf] [cr] [split]
// [delay_split] [instant_split] [method] [uri] [version] [ua] [auth]
// [protocol]. Payload/credentials are never logged.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type comboConfig struct {
	Mode         string `json:"mode"`
	ProxyHost    string `json:"proxyHost"`
	ProxyPort    int    `json:"proxyPort"`
	ProxyUser    string `json:"proxyUser"`
	ProxyPass    string `json:"proxyPass"`
	ProxyTls     bool   `json:"proxyTls"`
	Sni          string `json:"sni"`
	Payload      string `json:"payload"`
	ExpectStatus int    `json:"expectStatus"` // 0 = accept 101 or 200
	SplitDelayMs int    `json:"splitDelayMs"`
	ListenAddr   string `json:"listenAddr"` // relay only; default ComboRelayAddr
}

// validate checks a combo config (shared by relay and pre-dialer).
func (cfg *comboConfig) validate() error {
	switch cfg.Mode {
	case "direct-payload", "http-connect", "connect-payload", "socks5", "socks4", "raw":
	default:
		return fmt.Errorf("combo mode %q not supported", cfg.Mode)
	}
	if cfg.Mode != "direct-payload" {
		if cfg.ProxyHost == "" || cfg.ProxyPort < 1 || cfg.ProxyPort > 65535 {
			return errors.New("combo proxy host/port required for this mode")
		}
	}
	if cfg.ExpectStatus != 0 && (cfg.ExpectStatus < 100 || cfg.ExpectStatus > 599) {
		return fmt.Errorf("combo expectStatus %d invalid", cfg.ExpectStatus)
	}
	if cfg.SplitDelayMs < 0 || cfg.SplitDelayMs > 10000 {
		return fmt.Errorf("combo splitDelayMs %d invalid", cfg.SplitDelayMs)
	}
	return nil
}

var (
	comboMu       sync.Mutex
	comboListener net.Listener
	comboCfg      comboConfig
)

// StartComboDialer (re)starts the local combo SOCKS relay listener
// (comboVia:"relay" only; the default pre-dialer needs no listener and
// is installed by StartXray). ListenAddr must stay loopback and must
// not collide with AppSocksAddr.
func StartComboDialer(configJSON string) error {
	var cfg comboConfig
	dec := json.NewDecoder(bytes.NewReader([]byte(configJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("combo config: %w", err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ComboRelayAddr
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
		return fmt.Errorf("combo listenAddr %q must be loopback", cfg.ListenAddr)
	}
	if cfg.ListenAddr == AppSocksAddr {
		return fmt.Errorf("combo relay must not use app SOCKS %s (use %s)", AppSocksAddr, ComboRelayAddr)
	}
	comboMu.Lock()
	defer comboMu.Unlock()
	stopComboLocked()
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("combo listen: %w", err)
	}
	comboListener = ln
	comboCfg = cfg
	go comboAcceptLoop(ln, cfg)
	return nil
}

// StopComboDialer closes the combo listener.
func StopComboDialer() {
	comboMu.Lock()
	defer comboMu.Unlock()
	stopComboLocked()
}

func stopComboLocked() {
	if comboListener != nil {
		_ = comboListener.Close()
		comboListener = nil
	}
}

// comboPreDialer is the Option A combo path: an Xray SystemDialer
// installed with internet.UseAlternativeSystemDialer while an Xray
// instance with a combo profile runs (StartXray installs, StopXray
// restores the default dialer).
//
// Only dials to the configured server endpoint (matchHost:matchPort)
// go through the combo. Everything else — freedom/direct targets, DNS
// lookups, UDP — passes through a direct dial that still runs
// protectControl, because installing an alternative dialer disables
// Xray's RegisterDialerController path (it only works on the default
// dialer); protect must therefore happen here, on every socket,
// before connect. The generated config must not set a domainStrategy
// that resolves the server name to an IP before Dial, or the match
// would miss (buildXrayConfig never does).
//
// A UDP dial to the server endpoint with a combo configured fails
// closed instead of leaking direct: combos are TCP stream tricks, so
// UDP transports (Hysteria, mKCP, WG-over-Xray) cannot ride one.
type comboPreDialer struct {
	cfg       *comboConfig // nil = plain protected pass-through
	matchHost string
	matchPort int
}

var _ internet.SystemDialer = (*comboPreDialer)(nil)

func (d *comboPreDialer) DestIpAddress() net.IP { return nil }

func (d *comboPreDialer) matches(dest xnet.Destination) bool {
	if d.cfg == nil || int(dest.Port) != d.matchPort {
		return false
	}
	return strings.EqualFold(dest.Address.String(), d.matchHost)
}

func (d *comboPreDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if d.matches(dest) {
		if dest.Network != xnet.Network_TCP {
			return nil, errors.New("combo requires a TCP transport (UDP to server blocked, not leaked direct)")
		}
		return comboDial(*d.cfg, dest.Address.String(), int(dest.Port))
	}
	return directProtectedDial(ctx, dest)
}

// directProtectedDial mirrors DefaultSystemDialer essentials (16s
// timeout, keepalive, UDP packet-conn wrapper) with protectControl on
// every socket. Sockopt extras (mark/interface/bind) are not generated
// by buildXrayConfig, so they are intentionally not honoured here.
func directProtectedDial(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
	if dest.Network == xnet.Network_UDP {
		// Connected UDP socket, family-matched: an
		// unconnected dual-stack PacketConn sendto an IPv4
		// peer is EPERM on some kernels/sandboxes (seen
		// loopback), and connected also filters replies to
		// the intended peer. Xray's UDP writer/reader only
		// need Write/Read on the conn.
		network := "udp6"
		if ip := dest.Address.IP(); ip != nil && ip.To4() != nil {
			network = "udp4"
		}
		d := &net.Dialer{Timeout: 16 * time.Second, Control: protectControl}
		return d.DialContext(ctx, network,
			net.JoinHostPort(dest.Address.String(), dest.Port.String()))
	}
	d := &net.Dialer{
		Timeout: 16 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second, Count: -1,
		},
		Control: protectControl,
	}
	return d.DialContext(ctx, dest.Network.SystemString(), net.JoinHostPort(dest.Address.String(), dest.Port.String()))
}

func comboAcceptLoop(ln net.Listener, cfg comboConfig) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go comboHandle(c, cfg)
	}
}

// comboHandle speaks just enough SOCKS5 server to receive Xray's chain
// request (no-auth, CONNECT, IPv4/IPv6/domain), dials the target through
// the combo, then splices.
func comboHandle(client net.Conn, cfg comboConfig) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(client)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(br, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb))

	upstream, err := comboDial(cfg, host, port)
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	// Any bytes Xray pipelined after the SOCKS request go first.
	if br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		if _, err := io.ReadFull(br, buf); err == nil {
			if _, err := upstream.Write(buf); err != nil {
				return
			}
		}
	}
	splice(client, upstream)
}

func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

func comboDial(cfg comboConfig, host string, port int) (net.Conn, error) {
	d := &net.Dialer{Timeout: 20 * time.Second, Control: protectControl}
	target := net.JoinHostPort(host, strconv.Itoa(port))

	dialProxy := func() (net.Conn, error) {
		if cfg.ProxyHost == "" || cfg.ProxyPort == 0 {
			return nil, errors.New("combo proxy not set")
		}
		c, err := d.Dial("tcp", net.JoinHostPort(cfg.ProxyHost, strconv.Itoa(cfg.ProxyPort)))
		if err != nil {
			return nil, err
		}
		if cfg.ProxyTls {
			sni := cfg.Sni
			if sni == "" {
				sni = cfg.ProxyHost
			}
			tc := tls.Client(c, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
			_ = tc.SetDeadline(time.Now().Add(20 * time.Second))
			if err := tc.Handshake(); err != nil {
				_ = c.Close()
				return nil, fmt.Errorf("proxy tls: %w", err)
			}
			_ = tc.SetDeadline(time.Time{})
			return tc, nil
		}
		return c, nil
	}

	switch cfg.Mode {
	case "direct-payload":
		c, err := d.Dial("tcp", target)
		if err != nil {
			return nil, err
		}
		if err := sendPayload(c, cfg, host, port); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	case "http-connect", "connect-payload":
		c, err := dialProxy()
		if err != nil {
			return nil, err
		}
		if cfg.Mode == "connect-payload" && strings.TrimSpace(cfg.Payload) != "" {
			if err := sendPayload(c, cfg, host, port); err != nil {
				_ = c.Close()
				return nil, err
			}
			return c, nil
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
		if cfg.ProxyUser != "" {
			auth := base64.StdEncoding.EncodeToString([]byte(cfg.ProxyUser + ":" + cfg.ProxyPass))
			fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", auth)
		}
		sb.WriteString("\r\n")
		if _, err := io.WriteString(c, sb.String()); err != nil {
			_ = c.Close()
			return nil, err
		}
		if err := readHTTPStatus(c, cfg); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	case "socks5":
		c, err := dialProxy()
		if err != nil {
			return nil, err
		}
		if err := socks5Handshake(c, cfg, host, port); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	case "raw":
		// Raw fixed-upstream forward (DNSTT/SlowDNS): the
		// tunnel already lands on the one upstream the
		// provider configured (the Xray listener itself).
		// Return the stream untouched — no SOCKS greeting,
		// no CONNECT; target host/port are the upstream's
		// business, not ours. Speaking SOCKS5 here was why
		// Xray over SlowDNS never connected.
		return dialProxy()
	case "socks4":
		c, err := dialProxy()
		if err != nil {
			return nil, err
		}
		if err := socks4Handshake(c, cfg, host, port); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
	return nil, fmt.Errorf("combo mode %q", cfg.Mode)
}

func protectControl(network, address string, c syscall.RawConn) error {
	return protectRawConn(c)
}

// expandPayload applies injector placeholders. [split]/[delay_split]/
// [instant_split] are returned as segment boundaries by sendPayload.
func expandPayload(tpl string, cfg comboConfig, host string, port int) string {
	sni := cfg.Sni
	if sni == "" {
		sni = host
	}
	auth := ""
	if cfg.ProxyUser != "" {
		auth = "Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(cfg.ProxyUser+":"+cfg.ProxyPass))
	}
	r := strings.NewReplacer(
		"[host_port]", net.JoinHostPort(host, strconv.Itoa(port)),
		"[host]", host,
		"[port]", strconv.Itoa(port),
		"[sni]", sni,
		"[protocol]", "HTTP/1.1",
		"[method]", "GET",
		"[uri]", "/",
		"[version]", "HTTP/1.1",
		"[ua]", "Mozilla/5.0",
		"[auth]", auth,
		"[crlf]", "\r\n",
		"[lf]", "\n",
		"[cr]", "\r",
	)
	return r.Replace(tpl)
}

func sendPayload(c net.Conn, cfg comboConfig, host string, port int) error {
	tpl := cfg.Payload
	if strings.TrimSpace(tpl) == "" {
		// Default 101 upgrade payload (WS front doors).
		tpl = "GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"
	}
	expanded := expandPayload(tpl, cfg, host, port)
	// Split markers survive expansion; send segment by segment.
	parts := splitMarkers(expanded)
	delay := time.Duration(cfg.SplitDelayMs) * time.Millisecond
	if delay <= 0 {
		delay = 120 * time.Millisecond
	}
	for i, p := range parts {
		if p.text != "" {
			if _, err := io.WriteString(c, p.text); err != nil {
				return err
			}
		}
		if p.delay && i < len(parts)-1 {
			time.Sleep(delay)
		}
	}
	return readHTTPStatus(c, cfg)
}

type payloadPart struct {
	text  string
	delay bool
}

func splitMarkers(s string) []payloadPart {
	var out []payloadPart
	for {
		idx, marker, delay := -1, "", false
		for _, m := range []struct {
			name  string
			delay bool
		}{{"[delay_split]", true}, {"[instant_split]", false}, {"[split]", true}} {
			if i := strings.Index(s, m.name); i >= 0 && (idx < 0 || i < idx) {
				idx, marker, delay = i, m.name, m.delay
			}
		}
		if idx < 0 {
			out = append(out, payloadPart{text: s})
			return out
		}
		out = append(out, payloadPart{text: s[:idx], delay: delay})
		s = s[idx+len(marker):]
	}
}

// readHTTPStatus reads one HTTP response head and validates the status
// (101 Switching Protocols / 200 by default). Bytes after the head belong
// to the tunnel stream; a buffered reader would swallow them, so read
// byte-wise up to the header terminator.
func readHTTPStatus(c net.Conn, cfg comboConfig) error {
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	var buf []byte
	one := make([]byte, 1)
	for len(buf) < 16384 {
		n, err := c.Read(one)
		if n == 1 {
			buf = append(buf, one[0])
			if strings.HasSuffix(string(buf), "\r\n\r\n") || strings.HasSuffix(string(buf), "\n\n") {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("combo response: %w", err)
		}
	}
	line := string(buf)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return errors.New("combo response malformed")
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return errors.New("combo response malformed")
	}
	if cfg.ExpectStatus != 0 {
		if code != cfg.ExpectStatus {
			return fmt.Errorf("combo unexpected status %d", code)
		}
		return nil
	}
	if code != 101 && code != 200 {
		return fmt.Errorf("combo unexpected status %d", code)
	}
	return nil
}

func socks5Handshake(c net.Conn, cfg comboConfig, host string, port int) error {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	defer c.SetDeadline(time.Time{})
	if cfg.ProxyUser != "" {
		if _, err := c.Write([]byte{5, 1, 2}); err != nil {
			return err
		}
	} else {
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			return err
		}
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[1] == 2 {
		u, p := cfg.ProxyUser, cfg.ProxyPass
		buf := []byte{1, byte(len(u))}
		buf = append(buf, u...)
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
		if _, err := c.Write(buf); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, resp); err != nil || resp[1] != 0 {
			return errors.New("socks5 auth failed")
		}
	} else if resp[1] != 0 {
		return errors.New("socks5 no acceptable method")
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else if ip != nil {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("socks5 connect status %d", head[1])
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return err
		}
		skip = int(lb[0])
	case 4:
		skip = 16
	}
	_, err := io.CopyN(io.Discard, c, int64(skip+2))
	return err
}

func socks4Handshake(c net.Conn, cfg comboConfig, host string, port int) error {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	defer c.SetDeadline(time.Time{})
	ip := net.ParseIP(host)
	req := []byte{4, 1, byte(port >> 8), byte(port)}
	if ip != nil && ip.To4() != nil {
		req = append(req, ip.To4()...)
		req = append(req, cfg.ProxyUser...)
		req = append(req, 0)
	} else {
		// SOCKS4a: 0.0.0.1 + userid + domain
		req = append(req, 0, 0, 0, 1)
		req = append(req, cfg.ProxyUser...)
		req = append(req, 0)
		req = append(req, host...)
		req = append(req, 0)
	}
	if _, err := c.Write(req); err != nil {
		return err
	}
	resp := make([]byte, 8)
	if _, err := io.ReadFull(c, resp); err != nil {
		return err
	}
	if resp[1] != 90 {
		return fmt.Errorf("socks4 status %d", resp[1])
	}
	return nil
}
