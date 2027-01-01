package mobile

// Full stream-feature extension of the structured Xray profile
// (xray.go). Pinned core v1.260327.0 supports finalmask natively
// (infra/conf transport_internet.go: tcpmaskLoader/udpmaskLoader,
// StreamConfig.FinalMask) — this file exposes it, plus the rest
// of the client stream surface, through validated structured
// fields instead of raw config passthrough:
//
//	finalmask   {tcp:[{type,settings}], udp:[...], quicParams:{...}}
//	            tcp types: header-custom, fragment, sudoku
//	            udp types: header-custom, header-dns, header-dtls,
//	              header-srtp, header-utp, header-wechat,
//	              header-wireguard, mkcp-original, mkcp-aes128gcm,
//	              noise, salamander, sudoku, xdns
//	            xicmp is named unsupported: it needs a raw ICMP
//	            socket, unavailable to an unprivileged Android app.
//	obfs/obfsPassword   hysteria2 salamander -> udp finalmask
//	portHopping         "20000-30000" -> quicParams.udpHop.ports
//	upMbps/downMbps/congestion -> quicParams brutal/congestion
//	seed                mKCP seed -> mkcp-aes128gcm finalmask
//	headerType          tcp "http" -> rawSettings header;
//	                    kcp srtp/utp/wechat-video/dtls/wireguard/dns
//	                    -> header-* udp finalmask (core removed the
//	                    legacy kcp header/seed fields in favour of
//	                    finalmask; this is the migration path)
//	kcp*                mtu/tti/uplink/downlink/congestion/buffers
//	headers             ws/httpupgrade/xhttp extra headers
//	heartbeatPeriod     ws
//	grpc*               multiMode/idle/health/permit/window/UA
//	xhttpExtra          xhttp extra object (validated JSON object)
//	echConfigList/echForceQuery, tlsMinVersion/tlsMaxVersion,
//	curvePreferences, enableSessionResumption,
//	verifyPeerCertInNames, mldsa65Verify (reality)
//	mux                 {enabled,concurrency,xudpConcurrency,
//	                     xudpProxyUDP443}
//	sniffing            {enabled,destOverride,metadataOnly,routeOnly}
//	sockopt             safe subset only (no dialerProxy/tproxy/
//	                    interface/mark/customSockopt — combo owns
//	                    chaining, the rest needs privileges)
//	uot/uotVersion      shadowsocks UDP-over-TCP
//	username            socks outbound user (password in password)
//	dnsServers/dnsQueryStrategy  direct-mode DNS client override
//
// Honest unsupported (named, not silently dropped): xicmp
// finalmask, raw routing rules (a direct/bypass rule would leak
// outside the TUN — only the generated DNS rule exists),
// downloadSettings (second stream), echServerKeys/echSockopt
// (server side), certificates/masterKeyLog, acceptProxyProtocol
// (inbound), masquerade (hysteria server side).

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type xrayMask struct {
	Type     string          `json:"type"`
	Settings json.RawMessage `json:"settings"`
}

type xrayFinalMask struct {
	Tcp        []xrayMask      `json:"tcp"`
	Udp        []xrayMask      `json:"udp"`
	QuicParams json.RawMessage `json:"quicParams"`
}

type xrayMux struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int    `json:"concurrency"`
	XudpConcurrency int    `json:"xudpConcurrency"`
	XudpProxyUDP443 string `json:"xudpProxyUDP443"`
}

type xraySniffing struct {
	Enabled         bool     `json:"enabled"`
	DestOverride    []string `json:"destOverride"`
	MetadataOnly    bool     `json:"metadataOnly"`
	RouteOnly       bool     `json:"routeOnly"`
	DomainsExcluded []string `json:"domainsExcluded"`
}

type xrayHappyEyeballs struct {
	PrioritizeIPv6   bool `json:"prioritizeIPv6"`
	TryDelayMs       int  `json:"tryDelayMs"`
	Interleave       int  `json:"interleave"`
	MaxConcurrentTry int  `json:"maxConcurrentTry"`
}

type xraySockopt struct {
	TCPFastOpen          bool               `json:"tcpFastOpen"`
	TCPKeepAliveInterval int                `json:"tcpKeepAliveInterval"`
	TCPKeepAliveIdle     int                `json:"tcpKeepAliveIdle"`
	TCPCongestion        string             `json:"tcpCongestion"`
	TCPWindowClamp       int                `json:"tcpWindowClamp"`
	TCPMaxSeg            int                `json:"tcpMaxSeg"`
	TCPUserTimeout       int                `json:"tcpUserTimeout"`
	DomainStrategy       string             `json:"domainStrategy"`
	HappyEyeballs        *xrayHappyEyeballs `json:"happyEyeballs"`
}

// Core mask loaders, pinned v1.260327.0 infra/conf.
var (
	xrayTCPMasks = map[string]bool{
		"header-custom": true, "fragment": true, "sudoku": true,
	}
	xrayUDPMasks = map[string]bool{
		"header-custom": true, "header-dns": true,
		"header-dtls": true, "header-srtp": true,
		"header-utp": true, "header-wechat": true,
		"header-wireguard": true, "mkcp-original": true,
		"mkcp-aes128gcm": true, "noise": true,
		"salamander": true, "sudoku": true, "xdns": true,
	}
	xrayQuicParamKeys = map[string]bool{
		"congestion": true, "brutalUp": true, "brutalDown": true,
		"udpHop": true, "initStreamReceiveWindow": true,
		"maxStreamReceiveWindow":      true,
		"initConnectionReceiveWindow": true,
		"maxConnectionReceiveWindow":  true,
		"maxIdleTimeout":              true, "keepAlivePeriod": true,
		"disablePathMTUDiscovery": true, "maxIncomingStreams": true,
	}
)

func jsonObject(raw json.RawMessage, what string) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 64*1024 {
		return nil, fmt.Errorf("xray %s too large", what)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, fmt.Errorf("xray %s must be a JSON object", what)
	}
	return m, nil
}

func (p *xrayProfile) validateStream() error {
	p.HeaderType = strings.ToLower(strings.TrimSpace(p.HeaderType))
	p.Obfs = strings.ToLower(strings.TrimSpace(p.Obfs))
	p.Congestion = strings.ToLower(strings.TrimSpace(p.Congestion))
	switch p.ECHForceQuery {
	case "", "none", "half", "full":
	default:
		return fmt.Errorf("xray echForceQuery %q not supported (none|half|full)", p.ECHForceQuery)
	}
	for _, v := range []string{p.TLSMinVersion, p.TLSMaxVersion} {
		switch v {
		case "", "1.0", "1.1", "1.2", "1.3":
		default:
			return fmt.Errorf("xray tls version %q not supported", v)
		}
	}
	if p.Obfs != "" && p.Obfs != "salamander" {
		return fmt.Errorf("xray obfs %q not supported (salamander only)", p.Obfs)
	}
	if p.Obfs != "" && p.Transport != "hysteria" {
		return errors.New("xray obfs requires the hysteria transport")
	}
	switch p.Congestion {
	case "", "brutal", "reno", "bbr", "force-brutal":
	default:
		return fmt.Errorf("xray congestion %q not supported", p.Congestion)
	}
	if p.UpMbps < 0 || p.DownMbps < 0 {
		return errors.New("xray upMbps/downMbps must be >= 0")
	}
	if p.PortHopping != "" {
		if _, err := parsePortHopping(p.PortHopping); err != nil {
			return err
		}
		if p.Transport != "hysteria" {
			return errors.New("xray portHopping requires the hysteria transport")
		}
	}
	for name, v := range map[string]int{
		"kcpMtu": p.KcpMtu, "kcpTti": p.KcpTti,
		"kcpUplinkCapacity":   p.KcpUplinkCapacity,
		"kcpDownlinkCapacity": p.KcpDownlinkCapacity,
		"kcpReadBufferSize":   p.KcpReadBufferSize,
		"kcpWriteBufferSize":  p.KcpWriteBufferSize,
		"heartbeatPeriod":     p.HeartbeatPeriod,
	} {
		if v < 0 {
			return fmt.Errorf("xray %s must be >= 0", name)
		}
	}
	if _, err := jsonObject(p.XhttpExtra, "xhttpExtra"); err != nil {
		return err
	}
	if p.FinalMask != nil {
		if err := p.FinalMask.validate(); err != nil {
			return err
		}
	}
	if p.Mux != nil {
		switch p.Mux.XudpProxyUDP443 {
		case "", "reject", "allow", "skip":
		default:
			return fmt.Errorf("xray mux xudpProxyUDP443 %q not supported", p.Mux.XudpProxyUDP443)
		}
		if p.Mux.Concurrency < -1 || p.Mux.Concurrency > 1024 ||
			p.Mux.XudpConcurrency < -1 || p.Mux.XudpConcurrency > 1024 {
			return errors.New("xray mux concurrency out of range")
		}
	}
	if p.Sniffing != nil {
		for _, d := range p.Sniffing.DestOverride {
			switch strings.ToLower(d) {
			case "http", "tls", "quic", "fakedns", "fakedns+others":
			default:
				return fmt.Errorf("xray sniffing destOverride %q not supported", d)
			}
		}
	}
	if p.Sockopt != nil {
		switch strings.ToLower(p.Sockopt.DomainStrategy) {
		case "", "asis", "useip", "useipv4", "useipv6",
			"useipv4v6", "useipv6v4":
		default:
			return fmt.Errorf("xray sockopt domainStrategy %q not supported", p.Sockopt.DomainStrategy)
		}
	}
	switch p.DNSQueryStrategy {
	case "", "UseIP", "UseIPv4", "UseIPv6", "UseSystem":
	default:
		return fmt.Errorf("xray dnsQueryStrategy %q not supported", p.DNSQueryStrategy)
	}
	switch p.Transport {
	case "tcp":
		switch p.HeaderType {
		case "", "none", "http":
		default:
			return fmt.Errorf("xray tcp headerType %q not supported (http only)", p.HeaderType)
		}
	case "kcp":
		switch p.HeaderType {
		case "", "none", "srtp", "utp", "dtls", "wireguard", "dns", "wechat", "wechat-video":
		default:
			return fmt.Errorf("xray kcp headerType %q not supported", p.HeaderType)
		}
	}
	if p.UoTVersion < 0 || p.UoTVersion > 2 {
		return errors.New("xray uotVersion must be 0-2")
	}
	return nil
}

func (f *xrayFinalMask) validate() error {
	for _, side := range []struct {
		name  string
		masks []xrayMask
		known map[string]bool
	}{
		{"tcp", f.Tcp, xrayTCPMasks},
		{"udp", f.Udp, xrayUDPMasks},
	} {
		if len(side.masks) > 8 {
			return fmt.Errorf("xray finalmask %s: too many masks", side.name)
		}
		for _, m := range side.masks {
			t := strings.ToLower(strings.TrimSpace(m.Type))
			if t == "xicmp" {
				return errors.New("xray finalmask xicmp not supported: raw ICMP socket unavailable on Android")
			}
			if !side.known[t] {
				return fmt.Errorf("xray finalmask %s mask %q not supported by pinned core", side.name, m.Type)
			}
			if _, err := jsonObject(m.Settings, "finalmask settings"); err != nil {
				return err
			}
		}
	}
	qp, err := jsonObject(f.QuicParams, "finalmask quicParams")
	if err != nil {
		return err
	}
	for k := range qp {
		if !xrayQuicParamKeys[k] {
			return fmt.Errorf("xray finalmask quicParams key %q not supported", k)
		}
	}
	return nil
}

// parsePortHopping validates "20000-30000" or "20000,20001-20010"
// and returns the core udpHop ports value (string form accepted
// by conf.PortList).
func parsePortHopping(s string) (string, error) {
	s = strings.TrimSpace(s)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		loN, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil || loN < 1 || loN > 65535 {
			return "", fmt.Errorf("xray portHopping %q invalid", s)
		}
		if isRange {
			hiN, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil || hiN < loN || hiN > 65535 {
				return "", fmt.Errorf("xray portHopping %q invalid", s)
			}
		}
	}
	return s, nil
}

// finalMaskMap merges the explicit finalmask with the convenience
// fields (salamander obfs, kcp seed/header, hysteria
// hopping/brutal/congestion). Explicit masks win: a convenience
// mask is only appended when its type is not already present.
func (p *xrayProfile) finalMaskMap() map[string]any {
	var tcpMasks, udpMasks []any
	quic := map[string]any{}
	hasUDP := map[string]bool{}
	if p.FinalMask != nil {
		for _, m := range p.FinalMask.Tcp {
			tcpMasks = append(tcpMasks, maskMap(m))
		}
		for _, m := range p.FinalMask.Udp {
			udpMasks = append(udpMasks, maskMap(m))
			hasUDP[strings.ToLower(m.Type)] = true
		}
		if qp, _ := jsonObject(p.FinalMask.QuicParams, ""); qp != nil {
			quic = qp
		}
	}
	addUDP := func(t string, settings map[string]any) {
		if hasUDP[t] {
			return
		}
		m := map[string]any{"type": t}
		if settings != nil {
			m["settings"] = settings
		}
		udpMasks = append(udpMasks, m)
		hasUDP[t] = true
	}
	if p.Obfs == "salamander" {
		addUDP("salamander", map[string]any{"password": p.ObfsPassword})
	}
	if p.Transport == "kcp" {
		if p.Seed != "" {
			addUDP("mkcp-aes128gcm", map[string]any{"password": p.Seed})
		}
		switch p.HeaderType {
		case "", "none":
		case "srtp", "utp", "dtls", "wireguard", "dns":
			addUDP("header-"+p.HeaderType, nil)
		case "wechat-video", "wechat":
			addUDP("header-wechat", nil)
		}
	}
	if p.PortHopping != "" {
		if _, ok := quic["udpHop"]; !ok {
			ports, _ := parsePortHopping(p.PortHopping)
			quic["udpHop"] = map[string]any{"ports": ports}
		}
	}
	if p.UpMbps > 0 {
		if _, ok := quic["brutalUp"]; !ok {
			quic["brutalUp"] = fmt.Sprintf("%d mbps", p.UpMbps)
		}
	}
	if p.DownMbps > 0 {
		if _, ok := quic["brutalDown"]; !ok {
			quic["brutalDown"] = fmt.Sprintf("%d mbps", p.DownMbps)
		}
	}
	if p.Congestion != "" {
		if _, ok := quic["congestion"]; !ok {
			quic["congestion"] = p.Congestion
		}
	}
	if len(tcpMasks) == 0 && len(udpMasks) == 0 && len(quic) == 0 {
		return nil
	}
	fm := map[string]any{}
	if len(tcpMasks) > 0 {
		fm["tcp"] = tcpMasks
	}
	if len(udpMasks) > 0 {
		fm["udp"] = udpMasks
	}
	if len(quic) > 0 {
		fm["quicParams"] = quic
	}
	return fm
}

func maskMap(m xrayMask) map[string]any {
	out := map[string]any{"type": strings.ToLower(strings.TrimSpace(m.Type))}
	if s, _ := jsonObject(m.Settings, ""); s != nil {
		out["settings"] = s
	}
	return out
}

func (p *xrayProfile) muxMap() map[string]any {
	if p.Mux == nil {
		return nil
	}
	m := map[string]any{"enabled": p.Mux.Enabled}
	if p.Mux.Concurrency != 0 {
		m["concurrency"] = p.Mux.Concurrency
	}
	if p.Mux.XudpConcurrency != 0 {
		m["xudpConcurrency"] = p.Mux.XudpConcurrency
	}
	if p.Mux.XudpProxyUDP443 != "" {
		m["xudpProxyUDP443"] = p.Mux.XudpProxyUDP443
	}
	return m
}

func (p *xrayProfile) sniffingMap() map[string]any {
	if p.Sniffing == nil {
		return nil
	}
	s := map[string]any{"enabled": p.Sniffing.Enabled}
	if len(p.Sniffing.DestOverride) > 0 {
		s["destOverride"] = p.Sniffing.DestOverride
	}
	if len(p.Sniffing.DomainsExcluded) > 0 {
		s["domainsExcluded"] = p.Sniffing.DomainsExcluded
	}
	if p.Sniffing.MetadataOnly {
		s["metadataOnly"] = true
	}
	if p.Sniffing.RouteOnly {
		s["routeOnly"] = true
	}
	return s
}

func (p *xrayProfile) sockoptMap() map[string]any {
	if p.Sockopt == nil {
		return nil
	}
	s := p.Sockopt
	m := map[string]any{}
	if s.TCPFastOpen {
		m["tcpFastOpen"] = true
	}
	if s.TCPKeepAliveInterval != 0 {
		m["tcpKeepAliveInterval"] = s.TCPKeepAliveInterval
	}
	if s.TCPKeepAliveIdle != 0 {
		m["tcpKeepAliveIdle"] = s.TCPKeepAliveIdle
	}
	if s.TCPCongestion != "" {
		m["tcpCongestion"] = s.TCPCongestion
	}
	if s.TCPWindowClamp != 0 {
		m["tcpWindowClamp"] = s.TCPWindowClamp
	}
	if s.TCPMaxSeg != 0 {
		m["tcpMaxSeg"] = s.TCPMaxSeg
	}
	if s.TCPUserTimeout != 0 {
		m["tcpUserTimeout"] = s.TCPUserTimeout
	}
	if s.DomainStrategy != "" {
		m["domainStrategy"] = s.DomainStrategy
	}
	if s.HappyEyeballs != nil {
		m["happyEyeballs"] = map[string]any{
			"prioritizeIPv6":   s.HappyEyeballs.PrioritizeIPv6,
			"tryDelayMs":       s.HappyEyeballs.TryDelayMs,
			"interleave":       s.HappyEyeballs.Interleave,
			"maxConcurrentTry": s.HappyEyeballs.MaxConcurrentTry,
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// kcpMap emits kcpSettings (mtu/tti/capacities/buffers/congestion).
// Header type and seed are finalmask udp masks now, not kcp fields.
func (p *xrayProfile) kcpMap() map[string]any {
	m := map[string]any{}
	if p.KcpMtu > 0 {
		m["mtu"] = p.KcpMtu
	}
	if p.KcpTti > 0 {
		m["tti"] = p.KcpTti
	}
	if p.KcpUplinkCapacity > 0 {
		m["uplinkCapacity"] = p.KcpUplinkCapacity
	}
	if p.KcpDownlinkCapacity > 0 {
		m["downlinkCapacity"] = p.KcpDownlinkCapacity
	}
	if p.KcpReadBufferSize > 0 {
		m["readBufferSize"] = p.KcpReadBufferSize
	}
	if p.KcpWriteBufferSize > 0 {
		m["writeBufferSize"] = p.KcpWriteBufferSize
	}
	if p.KcpCongestion != nil {
		m["congestion"] = *p.KcpCongestion
	}
	if false {
		m["congestion"] = true
	}
	return m
}
