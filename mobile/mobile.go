// Package mobile is the gomobile-friendly bridge to the VayDNS client,
// built for the Nitrogen Tunnel Android app:
//
//	gomobile bind -target=android -o app/libs/vaydns.aar ./mobile
//
// Only gomobile-bindable types appear in the exported API: strings, bools,
// errors, and the Callback interface. Configuration is passed as a JSON
// string and record type lists as comma-joined strings, since gomobile
// cannot bind slices or arbitrary structs.
//
// Start runs a local TCP listener (socksAddr, default 127.0.0.1:1080) and
// forwards connections through the DNS tunnel. When the server upstream is
// a SOCKS proxy (e.g. microsocks), that listener is the SOCKS endpoint the
// app points other traffic at.
//
// Example config JSON:
//
//	{
//	  "domain": "v.nitrogen.bond",
//	  "publicKey": "66202ea8...fe39",
//	  "resolver": "8.8.8.8",
//	  "transport": "udp", // udp, tcp, doh or dot
//	  "recordTypes": ["TXT", "NULL", "CNAME"],
//	  "socksAddr": "127.0.0.1:1080",
//	  "connectTimeoutSeconds": 20
//	}
//
// Record types are tried in order: if no tunnel session is established
// within connectTimeoutSeconds, that attempt is cancelled and the next
// record type is tried. Once a session is established the client stays on
// that record type and reconnects internally if the session drops.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/net2share/vaydns/smarttransport"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	log "github.com/sirupsen/logrus"
)

// Tunnel states reported through Callback.OnState.
const (
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateDisconnected = "disconnected"
	StateError        = "error"
)

const version = "0.1.0"

const (
	defaultTransport      = "udp"
	defaultResolver       = "8.8.8.8"
	defaultSocksAddr      = "127.0.0.1:1080"
	defaultConnectTimeout = 20 * time.Second
	maxConnectTimeout     = 300 * time.Second
	defaultRecordType     = "txt"
)

// Callback receives tunnel state changes. OnState is called from tunnel
// goroutines, never with internal locks held; implementations must return
// promptly, must not call Start or Stop synchronously (post to the UI
// thread instead), and should hop threads before touching UI state.
//
// state is one of StateConnecting, StateConnected, StateDisconnected or
// StateError. recordType is the lowercase DNS record type the state refers
// to (the one being tried or currently active), or "" when not applicable.
type Callback interface {
	OnState(state string, message string, recordType string)
}

// Version returns the mobile bridge version.
func Version() string {
	return version
}

// RecordTypes returns all supported DNS record type names, lowercase and
// comma-joined (36 types, sorted).
func RecordTypes() string {
	return strings.Join(dns.RecordTypeNames(), ",")
}

type resolverEntry struct {
	label string // as entered by the user, for status messages
	addr  string // normalized for the transport
}

// combo is one session: a record type striped across one or more
// resolvers (Phase 1 KCP striping). resolver is the primary (first)
// resolver, kept for status/back-compat; resolvers is the full list.
type combo struct {
	recordType string
	resolver   resolverEntry
	resolvers  []resolverEntry
	workers    int // per-transport UDP workers, 0 = attempt default
}

func (c combo) String() string {
	labels := make([]string, 0, len(c.resolvers))
	for _, r := range c.resolvers {
		labels = append(labels, r.label)
	}
	if len(labels) == 0 {
		labels = []string{c.resolver.label}
	}
	return strings.ToUpper(c.recordType) + " via " + strings.Join(labels, "+")
}

// resolverList returns the session's resolvers (primary first).
func (c combo) resolverList() []resolverEntry {
	if len(c.resolvers) > 0 {
		return c.resolvers
	}
	return []resolverEntry{c.resolver}
}

// config is the validated, normalized form of the JSON config.
type config struct {
	domain         string
	publicKey      string
	transport      string          // "udp", "doh" or "dot"
	resolvers      []resolverEntry // normalized for the transport, primary first
	recordTypes    []string
	mtu            int     // 0 = adaptive per session
	bufferSizeKB   int     // 0 = default 4MB smux stream buffer
	dnsWorkers     int     // total in-flight DNS query workers, 0 = Auto (proven 100)
	rps            float64 // per-resolver query pacing, 0 = unlimited
	sharedRps      float64 // total query pacing across transports, 0 = default when striped
	socksAddr      string
	connectTimeout time.Duration
	smartTransport bool
	quicTransport  bool
	smartRecord    string // "txt" (default) or "caa"
	dnsttCompat    bool   // original dnstt/SlowDNS wire format
}

// rawConfig mirrors the JSON accepted by Start. Unknown fields are ignored
// so the app can send profile fields this bridge does not use yet.
type rawConfig struct {
	Domain                string   `json:"domain"`
	PublicKey             string   `json:"publicKey"`
	Resolver              string   `json:"resolver"`
	Resolvers             []string `json:"resolvers"`
	Transport             string   `json:"transport"`
	RecordTypes           []string `json:"recordTypes"`
	SocksAddr             string   `json:"socksAddr"`
	ConnectTimeoutSeconds float64  `json:"connectTimeoutSeconds"`
	MTU                   int      `json:"mtu"`
	BufferSizeKB          int      `json:"bufferSizeKB"`
	DNSWorkers            int      `json:"dnsWorkers"`     // total in-flight DNS workers, 0 = Auto
	RPS                   float64  `json:"rps"`            // per-resolver DNS query pacing
	SharedRPS             float64  `json:"sharedRps"`      // total DNS query pacing across striped transports
	SmartTransport        bool     `json:"smartTransport"` // experimental, default off
	QuicTransport         bool     `json:"quicTransport"`  // experimental, default off
	SmartRecord           string   `json:"smartRecord"`    // "txt" (default) or "caa"
	DnsttCompat           bool     `json:"dnsttCompat"`    // provider SlowDNS/dnstt wire format
}

// parseConfig validates and normalizes the JSON config. It performs no
// network I/O, so Start can fail fast on a bad profile.
func parseConfig(configJSON string) (config, error) {
	var raw rawConfig
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		return config{}, fmt.Errorf("invalid config JSON: %w", err)
	}

	cfg := config{
		domain:    strings.TrimSpace(raw.Domain),
		publicKey: strings.TrimSpace(raw.PublicKey),
		transport: strings.ToLower(strings.TrimSpace(raw.Transport)),
		socksAddr: strings.TrimSpace(raw.SocksAddr),
	}
	if cfg.transport == "" {
		cfg.transport = defaultTransport
	}
	switch cfg.transport {
	case "udp", "tcp", "doh", "dot":
	default:
		return config{}, fmt.Errorf("unsupported transport %q: must be udp, tcp, doh or dot", raw.Transport)
	}

	if cfg.domain == "" {
		return config{}, errors.New("domain is required")
	}
	for _, r := range cfg.domain {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '.' || r == '_'
		if !ok {
			return config{}, fmt.Errorf("invalid domain %q", cfg.domain)
		}
	}
	if cfg.publicKey == "" {
		return config{}, errors.New("publicKey is required")
	}
	// NewTunnelServer parses the domain and hex-decodes the key.
	if _, err := client.NewTunnelServer(cfg.domain, cfg.publicKey); err != nil {
		return config{}, err
	}

	resolverList := raw.Resolvers
	if len(resolverList) == 0 && strings.TrimSpace(raw.Resolver) != "" {
		resolverList = []string{raw.Resolver}
	}
	if len(resolverList) == 0 {
		resolverList = []string{defaultResolver}
	}
	seenResolver := make(map[string]bool)
	for _, r := range resolverList {
		r = strings.TrimSpace(r)
		if r == "" || seenResolver[r] {
			continue
		}
		seenResolver[r] = true
		addr, err := normalizeResolver(cfg.transport, r)
		if err != nil {
			return config{}, err
		}
		cfg.resolvers = append(cfg.resolvers, resolverEntry{label: r, addr: addr})
	}
	if len(cfg.resolvers) == 0 {
		return config{}, errors.New("at least one resolver is required")
	}

	seen := make(map[string]bool)
	for _, rt := range raw.RecordTypes {
		rt = strings.ToLower(strings.TrimSpace(rt))
		if rt == "" {
			continue
		}
		if _, err := dns.ParseRecordType(rt); err != nil {
			return config{}, err
		}
		if !seen[rt] {
			seen[rt] = true
			cfg.recordTypes = append(cfg.recordTypes, rt)
		}
	}
	if len(cfg.recordTypes) == 0 {
		cfg.recordTypes = []string{defaultRecordType}
	}

	if cfg.socksAddr == "" {
		cfg.socksAddr = defaultSocksAddr
	}
	socksAddr, err := normalizeSocksAddr(cfg.socksAddr)
	if err != nil {
		return config{}, err
	}
	cfg.socksAddr = socksAddr

	switch {
	case raw.ConnectTimeoutSeconds == 0:
		cfg.connectTimeout = defaultConnectTimeout
	case raw.ConnectTimeoutSeconds < 0:
		return config{}, errors.New("connectTimeoutSeconds must be positive")
	default:
		cfg.connectTimeout = time.Duration(raw.ConnectTimeoutSeconds * float64(time.Second))
		if cfg.connectTimeout > maxConnectTimeout {
			return config{}, fmt.Errorf("connectTimeoutSeconds %v exceeds maximum %v",
				raw.ConnectTimeoutSeconds, maxConnectTimeout.Seconds())
		}
	}

	if raw.MTU < 0 || (raw.MTU > 0 && raw.MTU < 512) || raw.MTU > 1500 {
		return config{}, errors.New("mtu must be 0 (adaptive) or between 512 and 1500")
	}
	cfg.mtu = raw.MTU
	if raw.BufferSizeKB < 0 || raw.BufferSizeKB > 16384 {
		return config{}, errors.New("bufferSizeKB must be between 0 and 16384")
	}
	cfg.bufferSizeKB = raw.BufferSizeKB
	if raw.DNSWorkers < 0 || (raw.DNSWorkers > 0 && raw.DNSWorkers < 10) || raw.DNSWorkers > 1000 {
		return config{}, errors.New("dnsWorkers must be 0 (auto) or between 10 and 1000")
	}
	cfg.dnsWorkers = raw.DNSWorkers
	if raw.RPS < 0 {
		return config{}, errors.New("rps must be non-negative")
	}
	cfg.rps = raw.RPS
	// sharedRps < 0 explicitly disables the default pacing below.
	if raw.SharedRPS < -1 {
		return config{}, errors.New("sharedRps must be -1 (disabled), 0 (default) or positive")
	}
	cfg.sharedRps = raw.SharedRPS
	cfg.smartTransport = raw.SmartTransport
	cfg.quicTransport = raw.QuicTransport
	cfg.dnsttCompat = raw.DnsttCompat
	if cfg.dnsttCompat {
		// Provider SlowDNS servers speak original dnstt only: one TXT
		// session, adaptive KCP MTU, no Nitrogen Smart/QUIC or inherited
		// DNS-profile tuning. This normalization is defensive; the app
		// also sends exactly these values.
		cfg.recordTypes = []string{"txt"}
		cfg.mtu = 0
		cfg.bufferSizeKB = 0
		cfg.dnsWorkers = 0
		cfg.smartTransport = false
		cfg.quicTransport = false
		cfg.smartRecord = "txt"
		if len(cfg.resolvers) > 1 {
			cfg.resolvers = cfg.resolvers[:1]
		}
	}
	cfg.smartRecord = strings.ToLower(strings.TrimSpace(raw.SmartRecord))
	if cfg.smartRecord == "" {
		// Convenience: a profile whose selected records are CAA-only
		// tests smart transport over CAA without a separate setting.
		hasTXT, hasCAA := false, false
		for _, rt := range cfg.recordTypes {
			hasTXT = hasTXT || rt == "txt"
			hasCAA = hasCAA || rt == "caa"
		}
		if hasCAA && !hasTXT {
			cfg.smartRecord = "caa"
		} else {
			cfg.smartRecord = "txt"
		}
	}
	if _, err := smarttransport.RecordType(cfg.smartRecord); err != nil {
		return config{}, err // any of the 34 Smart record types
	}

	return cfg, nil
}

// normalizeResolver turns a user-entered resolver into the address form the
// client transport expects:
//
//	udp: "8.8.8.8"        -> "8.8.8.8:53"   (explicit port kept)
//	dot: "1.1.1.1"        -> "1.1.1.1:853"  (explicit port kept)
//	doh: "1.1.1.1"        -> "https://1.1.1.1/dns-query"
//	     "dns.google"     -> "https://dns.google/dns-query"
//	     full URLs are kept, with /dns-query added when no path is given
func normalizeResolver(transport, resolver string) (string, error) {
	switch transport {
	case "udp", "tcp":
		return normalizeHostPort(resolver, "53")
	case "dot":
		return normalizeHostPort(resolver, "853")
	case "doh":
		return normalizeDoHURL(resolver)
	default:
		return "", fmt.Errorf("unsupported transport %q", transport)
	}
}

func normalizeHostPort(resolver, defaultPort string) (string, error) {
	if strings.Contains(resolver, "://") {
		return "", fmt.Errorf("resolver %q: give a host or IP, not a URL, for this transport", resolver)
	}
	if strings.ContainsAny(resolver, "/ \t") {
		return "", fmt.Errorf("invalid resolver %q", resolver)
	}
	host, port, err := net.SplitHostPort(resolver)
	if err != nil {
		// No port: a bare hostname, IP, or bracketed/bare IPv6 address.
		host = strings.TrimSuffix(strings.TrimPrefix(resolver, "["), "]")
		if strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return "", fmt.Errorf("invalid resolver %q", resolver)
		}
		port = defaultPort
	}
	if host == "" {
		return "", fmt.Errorf("invalid resolver %q: empty host", resolver)
	}
	if err := validatePort(port, false); err != nil {
		return "", fmt.Errorf("invalid resolver %q: %w", resolver, err)
	}
	return net.JoinHostPort(host, port), nil
}

func normalizeDoHURL(resolver string) (string, error) {
	if strings.Contains(resolver, "://") {
		u, err := url.Parse(resolver)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("invalid DoH resolver URL %q", resolver)
		}
		u.Scheme = strings.ToLower(u.Scheme)
		if u.Scheme != "https" && u.Scheme != "http" {
			return "", fmt.Errorf("invalid DoH resolver URL %q: scheme must be https", resolver)
		}
		if u.Port() != "" {
			if err := validatePort(u.Port(), false); err != nil {
				return "", fmt.Errorf("invalid DoH resolver URL %q: %w", resolver, err)
			}
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/dns-query"
		}
		return u.String(), nil
	}
	if strings.Contains(resolver, "/") {
		// "dns.google/dns-query" without a scheme.
		return normalizeDoHURL("https://" + resolver)
	}
	// Bare host, IP, host:port or IPv6 address.
	host := resolver
	if h, port, err := net.SplitHostPort(resolver); err == nil {
		if h == "" {
			return "", fmt.Errorf("invalid DoH resolver %q", resolver)
		}
		if err := validatePort(port, false); err != nil {
			return "", fmt.Errorf("invalid DoH resolver %q: %w", resolver, err)
		}
	} else if strings.Contains(resolver, ":") {
		bare := strings.TrimSuffix(strings.TrimPrefix(resolver, "["), "]")
		if net.ParseIP(bare) == nil {
			return "", fmt.Errorf("invalid DoH resolver %q", resolver)
		}
		host = "[" + bare + "]"
	}
	if host == "" || strings.ContainsAny(host, " \t") {
		return "", fmt.Errorf("invalid DoH resolver %q", resolver)
	}
	u := url.URL{Scheme: "https", Host: host, Path: "/dns-query"}
	return u.String(), nil
}

// normalizeSocksAddr validates the local listen address. A bare port number
// means 127.0.0.1:<port>. Port 0 (ephemeral) is allowed, mainly for tests.
func normalizeSocksAddr(addr string) (string, error) {
	if !strings.Contains(addr, ":") {
		if err := validatePort(addr, true); err != nil {
			return "", fmt.Errorf("invalid socksAddr %q: %w", addr, err)
		}
		return net.JoinHostPort("127.0.0.1", addr), nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid socksAddr %q: %w", addr, err)
	}
	if err := validatePort(port, true); err != nil {
		return "", fmt.Errorf("invalid socksAddr %q: %w", addr, err)
	}
	return net.JoinHostPort(host, port), nil
}

func validatePort(port string, allowZero bool) error {
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("invalid port %q", port)
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	if n < minPort || n > 65535 {
		return fmt.Errorf("port %d out of range", n)
	}
	return nil
}

// Global tunnel state. Only one tunnel runs at a time.
var (
	mu           sync.Mutex
	running      bool
	cancelRun    context.CancelFunc
	runDone      chan struct{}
	lastCallback Callback
	runGen       int // incremented on every Start
)

// IsRunning reports whether a tunnel is currently running (connecting or
// connected).
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return running
}

// Start validates configJSON and starts the tunnel in the background,
// returning immediately. State changes are reported through cb (which may
// be nil). Start returns an error for an invalid config, or if a tunnel is
// already running; call Stop first to restart with a new profile.
func Start(configJSON string, cb Callback) error {
	cfg, err := parseConfig(configJSON)
	if err != nil {
		return err
	}

	mu.Lock()
	if running {
		mu.Unlock()
		return errors.New("tunnel already running: call Stop first")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	running = true
	cancelRun = cancel
	runDone = done
	lastCallback = cb
	runGen++
	gen := runGen
	mu.Unlock()

	go run(ctx, cfg, cb, done, gen)
	return nil
}

// Stop cancels the running tunnel and waits for it to tear down, reporting
// StateDisconnected through the callback given to Start. It is idempotent:
// calling Stop when nothing is running is a no-op, except that after a run
// ended in StateError it reports StateDisconnected once so the UI can
// settle. Stop must not be called from inside Callback.OnState.
func Stop() {
	mu.Lock()
	if !running {
		cb := lastCallback
		lastCallback = nil
		mu.Unlock()
		if cb != nil {
			cb.OnState(StateDisconnected, "Stopped", "")
		}
		return
	}
	cancel := cancelRun
	done := runDone
	gen := runGen
	mu.Unlock()

	cancel()
	<-done

	// If the run ended in StateError just as Stop was called, its
	// callback is still registered; report StateDisconnected so the UI
	// settles. The generation check avoids touching a newer run that
	// started after this one finished.
	mu.Lock()
	var cb Callback
	if runGen == gen {
		cb = lastCallback
		lastCallback = nil
	}
	mu.Unlock()
	if cb != nil {
		cb.OnState(StateDisconnected, "Stopped", "")
	}
}

func report(cb Callback, state, message, recordType string) {
	if cb != nil {
		cb.OnState(state, message, recordType)
	}
}

// selectCombos picks up to limit record x resolver pipes. The main
// diagonal comes first — (r0,s0), (r1,s1), (r2,s2), … wrapping the
// shorter axis — so the capped subset uses as many distinct record types
// AND distinct resolvers as possible. The previous anti-diagonal order
// (ri+si ascending) truncated at the cap gave, for 4 records x 4
// resolvers, [r0s0 r0s1 r1s0 r0s2]: three of four pipes on the same
// record type and only two record types total, which looks and behaves
// like far fewer pipes than the user selected. Remaining cells follow in
// anti-diagonal order. Record order is favorites-first and resolver order
// primary-first, so r0s0 is always the preferred pipe.
func selectCombos(recordTypes []string, resolvers []resolverEntry, limit int) []combo {
	if len(recordTypes) == 0 || len(resolvers) == 0 || limit <= 0 {
		return nil
	}
	var combos []combo
	seen := make(map[string]bool)
	add := func(ri, si int) {
		c := combo{recordType: recordTypes[ri], resolver: resolvers[si]}
		if !seen[c.String()] && len(combos) < limit {
			seen[c.String()] = true
			combos = append(combos, c)
		}
	}
	steps := len(recordTypes)
	if len(resolvers) > steps {
		steps = len(resolvers)
	}
	for k := 0; k < steps; k++ {
		add(k%len(recordTypes), k%len(resolvers))
	}
	for i := 0; i < len(recordTypes)+len(resolvers); i++ {
		for ri := range recordTypes {
			for si := range resolvers {
				if ri+si == i {
					add(ri, si)
				}
			}
		}
	}
	return combos
}

// Transport caps. Device test (2026-12-15): 2 sessions x 4 resolvers
// = 8 UNPACED polling transports collapsed to ~600 kbps vs 3 Mbps at
// 1x1. The fix then was one striped session, but that took only ONE
// record type whenever 2+ resolvers were selected (owner report
// 2026-12-16: 1 resolver x many records connects many sessions, 2
// resolvers x many records connects one). Now: up to maxSessions
// record sessions, each striped across a rotating subset of the
// selected resolvers, total transports <= maxTotalTransports, and
// the query-pacing budget is SPLIT across sessions (see run), so
// aggregate qps stays at the carrier-safe budget instead of scaling
// with session count.
const (
	maxStripedTransports = 4 // resolvers striped into one session
	maxTotalTransports   = 8 // sessions x resolvers ceiling
)

// selectSessions maps the user's record x resolver selection to
// sessions:
//   - 1 resolver: one session per record type (up to maxSessions).
//   - 1 record, many resolvers: one striped session (<=4 resolvers).
//   - many x many: up to maxSessions record sessions, each striped
//     across a rotating resolver subset so every selected resolver
//     is used and total transports stay <= maxTotalTransports.
//     E.g. 4 records x 2 resolvers = 4 sessions x 2; 4x4 = 4
//     sessions x rotating pairs; 2x4 = 2 sessions x 4.
func selectSessions(recordTypes []string, resolvers []resolverEntry) []combo {
	if len(recordTypes) == 0 || len(resolvers) == 0 {
		return nil
	}
	sessions := len(recordTypes)
	if sessions > maxSessions {
		sessions = maxSessions
	}
	per := len(resolvers)
	if per > maxStripedTransports {
		per = maxStripedTransports
	}
	if sessions > 1 && per > maxTotalTransports/sessions {
		per = maxTotalTransports / sessions
	}
	if per < 1 {
		per = 1
	}
	combos := make([]combo, 0, sessions)
	for i := 0; i < sessions; i++ {
		sub := make([]resolverEntry, 0, per)
		for j := 0; j < per; j++ {
			sub = append(sub, resolvers[(i+j)%len(resolvers)])
		}
		combos = append(combos, combo{
			recordType: recordTypes[i],
			resolver:   sub[0],
			resolvers:  sub,
		})
	}
	return combos
}

// sessionPacing splits the total query-pacing budget across sessions
// so aggregate qps does not scale with session count. Returns the
// per-session SharedRPS to set on each session's config copy, or 0
// when pacing is disabled / per-resolver pacing replaces it.
func sessionPacing(cfg config, numResolvers, numSessions int) float64 {
	budget := effectiveSharedRPS(cfg, numResolvers)
	if budget <= 0 || numSessions <= 1 {
		return budget
	}
	return budget / float64(numSessions)
}

// lastPool is the most recent run's session pool, kept for diagnostics
// and tests (per-pipe byte counts). Not part of the gomobile API.
var lastPool *sessionPool

// lastAttemptErrors keeps the newest failure per combo for the final
// "no session" aggregate. Combo strings contain record+resolver only.
var lastAttemptErrors = struct {
	sync.Mutex
	byCombo map[string]string
}{byCombo: map[string]string{}}

func recordAttemptError(c combo, err error) {
	if err == nil {
		return
	}
	lastAttemptErrors.Lock()
	lastAttemptErrors.byCombo[c.String()] = err.Error()
	lastAttemptErrors.Unlock()
}

func resetAttemptErrors() {
	lastAttemptErrors.Lock()
	lastAttemptErrors.byCombo = map[string]string{}
	lastAttemptErrors.Unlock()
}

func attemptErrorSummary() string {
	lastAttemptErrors.Lock()
	defer lastAttemptErrors.Unlock()
	if len(lastAttemptErrors.byCombo) == 0 {
		return ""
	}
	keys := make([]string, 0, len(lastAttemptErrors.byCombo))
	for k := range lastAttemptErrors.byCombo {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+lastAttemptErrors.byCombo[k])
	}
	return strings.Join(parts, "; ")
}

// run starts up to maxSessions combinations as simultaneous tunnel
// sessions behind the SOCKS balancer (see balancer.go). The first live
// session reports Connected; the message updates as more sessions join.
// Workers keep retrying their combination, so a dropped session rejoins
// instead of disconnecting the whole tunnel.
func run(ctx context.Context, cfg config, cb Callback, done chan struct{}, gen int) {
	finalState := StateError
	defer func() {
		mu.Lock()
		running = false
		cancelRun = nil
		runDone = nil
		if finalState == StateDisconnected && runGen == gen {
			lastCallback = nil
		}
		mu.Unlock()
		close(done)
	}()

	if cfg.quicTransport && cfg.transport == "udp" {
		if err := runQUIC(ctx, cfg, cb); err == nil {
			finalState = StateDisconnected
			report(cb, StateDisconnected, "Stopped", "")
			return
		} else if ctx.Err() != nil {
			finalState = StateDisconnected
			return
		} else {
			report(cb, StateConnecting,
				fmt.Sprintf("QUIC transport failed (%v), falling back to legacy…", err), "")
			cfg.domain = legacyDomain(cfg.domain)
		}
	}

	if cfg.smartTransport && cfg.transport == "udp" {
		if err := runSmart(ctx, cfg, cb); err == nil {
			finalState = StateDisconnected
			report(cb, StateDisconnected, "Stopped", "")
			return
		} else if ctx.Err() != nil {
			finalState = StateDisconnected
			return
		} else {
			report(cb, StateConnecting,
				fmt.Sprintf("Smart transport failed (%v), falling back to legacy…", err), "")
			// A profile manually set to st.* must fall back on the
			// legacy subdomain, not hang against the smart server.
			cfg.domain = legacyDomain(cfg.domain)
		}
	}

	// SlowDNS preflight, before any session: one dnstt poll-shaped
	// query through the selected transport. Advisory except the
	// definitive NXDOMAIN+SOA wrong-domain case, which fails fast
	// with a Bangla+English error instead of burning the connect
	// window against a domain that is not delegated to dnstt.
	preflightHint := ""
	if cfg.dnsttCompat {
		report(cb, StateConnecting, "Checking SlowDNS server (preflight)…", "txt")
		result := preflightForConfig(ctx, cfg)
		if ctx.Err() != nil {
			finalState = StateDisconnected
			return
		}
		if result.Class == preflightWrongDomain {
			report(cb, StateError, result.Message, "txt")
			return
		}
		if result.Class != preflightAlive || result.ViaFallback {
			preflightHint = result.Message
		}
	}

	combos := selectSessions(cfg.recordTypes, cfg.resolvers)

	var reportedMu sync.Mutex
	everConnected := false
	reportConnected := func(list []sessionInfo) {
		reportedMu.Lock()
		defer reportedMu.Unlock()
		if len(list) == 0 {
			if everConnected && ctx.Err() == nil {
				report(cb, StateConnecting, "All sessions dropped, reconnecting…", "")
			}
			return
		}
		everConnected = true
		names := make([]string, len(list))
		now := time.Now()
		for i, info := range list {
			names[i] = formatSession(info, now)
		}
		report(cb, StateConnected,
			fmt.Sprintf("Connected · %s · %d session(s): %s",
				strings.ToUpper(cfg.transport), len(list), strings.Join(names, ", ")),
			list[0].combo.recordType)
	}
	pool := newSessionPool(reportConnected)
	lastPool = pool
	resetAttemptErrors()
	// Refresh the connected message periodically so per-pipe throughput
	// in the status string reflects current stats, not connect-time zeros.
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if list := pool.all(); len(list) > 0 {
					reportConnected(list)
				}
			}
		}
	}()

	if cfg.dnsttCompat {
		// Provider dnstt upstream is a fixed SSH daemon, not a SOCKS
		// server: the local listener must be the raw stream forwarder
		// itself. Wrapping it in the SOCKS balancer would deliver the
		// SOCKS greeting bytes verbatim to sshd. One TXT session only.
		msg := fmt.Sprintf("Connecting SlowDNS (dnstt) TXT via %s…", combos[0].resolver.label)
		if preflightHint != "" {
			msg += " " + preflightHint
		}
		report(cb, StateConnecting, msg, "txt")
	} else {
		bal, err := startBalancer(cfg.socksAddr, pool)
		if err != nil {
			report(cb, StateError, fmt.Sprintf("local SOCKS listener: %v", err), "")
			return
		}
		defer bal.close()

		report(cb, StateConnecting,
			fmt.Sprintf("Connecting %d striped session(s) in parallel (%d record types x %d resolvers)…",
				len(combos), len(cfg.recordTypes), len(cfg.resolvers)), combos[0].recordType)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	totalTransports := 0
	for _, c := range combos {
		totalTransports += len(c.resolverList())
	}
	perSessionRPS := sessionPacing(cfg, len(cfg.resolvers), len(combos))
	workerBudget := dnsWorkerBudget(cfg)
	var wg sync.WaitGroup
	for _, c := range combos {
		wg.Add(1)
		go func(c combo) {
			defer wg.Done()
			scfg := cfg
			if perSessionRPS > 0 && !cfg.dnsttCompat {
				// Compat pacing is set in attempt() (250 qps);
				// injecting the carrier budget here made that
				// guard false and compat ran at 1000 qps.
				scfg.sharedRps = perSessionRPS
			}
			// Shared in-flight query budget across all
			// transports, not per session: the budget is the
			// TOTAL number of DNS queries in flight, split
			// evenly so adding records/resolvers does not
			// multiply query flooding.
			c.workers = workerBudget / totalTransports
			if c.workers < 8 {
				c.workers = 8
			}
			if scfg.dnsttCompat {
				sessionWorkerAt(runCtx, scfg, c, pool, false, scfg.socksAddr)
			} else {
				sessionWorker(runCtx, scfg, c, pool, len(combos) == 1)
			}
		}(c)
	}

	// Fail fast if no session establishes at all within a generous window;
	// after the first session, workers retry forever until Stop.
	deadline := time.Now().Add(cfg.connectTimeout*4 + 2*time.Second)
	if cfg.dnsttCompat {
		// One combo, EDNS ladder 1232->1000: allow each level one
		// attempt window, then fail with diagnostics instead of
		// silently retrying past the app's connect latch.
		deadline = time.Now().Add(cfg.connectTimeout*2 + 10*time.Second)
	}
	for pool.size() == 0 && ctx.Err() == nil && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if pool.size() == 0 && ctx.Err() == nil {
		msg := fmt.Sprintf("No session established (%d combinations tried)", len(combos))
		if summary := attemptErrorSummary(); summary != "" {
			msg += ": " + summary
		}
		report(cb, StateError, msg, "")
		return
	}

	<-ctx.Done()
	finalState = StateDisconnected
	report(cb, StateDisconnected, "Stopped", "")
	wg.Wait()
}

// dnsWorkerBudget is the total number of DNS queries allowed in
// flight across all legacy transports. Throughput ceiling is
// workers/RTT responses per second: the proven Auto budget (100)
// fills the 1000 qps pacing at ~100ms RTT, but at 600-1000ms
// loaded RTT it caps responses at ~100-166/s (~1 Mbps at typical
// payloads) no matter what the pacer allows. A manual budget
// raises only the in-flight ceiling; pacing still caps total qps
// at the carrier-safe budget, so this cannot flood past it.
func dnsWorkerBudget(cfg config) int {
	if cfg.dnsWorkers > 0 {
		return cfg.dnsWorkers
	}
	return 100
}

// effectiveSharedRPS is the default total query pacing. Uncapped
// polling emits ~2600-3100 qps (measured) even for ONE session: every
// downstream packet permits an immediate poll, so a download floods
// far past the carrier per-source-IP cap (~1000 qps effective) and
// burns battery/heat on queries that mostly return empty. 1200 qps
// striped measured better bytes/query (468 vs ~360); single-resolver
// 1000 qps still carries the 3 Mbps baseline with headroom (375 KB/s
// needs only ~400-800 responses/s at MTU 1400 payloads) while staying
// at the carrier cap instead of 3x over it. Explicit config wins:
// sharedRps>0 sets it, sharedRps=-1 disables, rps>0 (per-resolver)
// replaces it.
func effectiveSharedRPS(cfg config, numResolvers int) float64 {
	switch {
	case cfg.sharedRps > 0:
		return cfg.sharedRps
	case cfg.sharedRps < 0 || cfg.rps > 0:
		return 0
	case numResolvers > 1:
		return 1200
	default:
		return 1000
	}
}

// Compat (provider SlowDNS/dnstt) transport tuning. Stock
// dnstt-server may hold a poll answer ~1s waiting for downstream
// data, and a slow recursive path can take longer still, so the
// per-query UDP deadline is 5s (Nitrogen legacy keeps 500ms).
// Workers cap at 64: enough polls in flight to fill the held-poll
// pipeline without Nitrogen's 100-worker flood tripping provider /
// resolver rate limits.
const (
	compatUDPWorkersCap = 64
	compatUDPTimeout    = 5 * time.Second
)

// compatWorkers caps the UDP worker count for a compat attempt.
func compatWorkers(workers int) int {
	if workers > compatUDPWorkersCap {
		return compatUDPWorkersCap
	}
	return workers
}

// shouldFastFailNXDomain reports whether a compat attempt should
// abort early on an NXDOMAIN flood. Only when zero NOERROR
// responses have been seen: a single NOERROR proves the
// authoritative server accepted our names (live dnstt poll answers
// are NOERROR empty TXT), so a later NXDOMAIN mix is forged /
// transient and must not kill a working attempt.
func shouldFastFailNXDomain(forged client.ForgedStats, noErrorResponses uint64, elapsed time.Duration) bool {
	if elapsed < 4*time.Second || noErrorResponses > 0 {
		return false
	}
	return forged.Total >= 30 && forged.NXDOMAIN*5 >= forged.Total*4
}

// attemptDiagnostics renders the response counters for a failed
// attempt: responses/empty/truncated/maxRespBytes plus forged
// error breakdown. No domain or key, safe for locked profiles.
func attemptDiagnostics(forged client.ForgedStats, resp client.ResponseStats) string {
	return fmt.Sprintf("responses=%d noerror=%d empty=%d truncated=%d maxRespBytes=%d forgedTotal=%d nxdomain=%d servfail=%d other=%d",
		resp.Responses, resp.NoErrorResponses, resp.EmptyResponses,
		resp.TruncatedResponses, resp.MaxResponseBytes,
		forged.Total, forged.NXDOMAIN, forged.SERVFAIL, forged.Other)
}

// serverForAttempt builds the tunnel-server config for one combo. The
// dnsttCompat bit is the whole SlowDNS fix: without it the fork uses
// its 2-byte ClientID / short-QNAME wire format, which provider
// dnstt servers reject (observed as forged NXDOMAIN responses).
func serverForAttempt(cfg config, c combo) (client.TunnelServer, error) {
	server, err := client.NewTunnelServer(cfg.domain, cfg.publicKey)
	if err != nil {
		return client.TunnelServer{}, err
	}
	server.RecordType = c.recordType
	server.RPS = cfg.rps // per-resolver pacing (each transport own limiter)
	server.DnsttCompat = cfg.dnsttCompat
	return server, nil
}

// logAttemptFailure records one combo's failure with response and
// forged-response counters. It deliberately omits domain/public
// key: combo carries only record type + resolver label, safe for
// locked profiles.
func logAttemptFailure(cfg config, c combo, mtu int, forged client.ForgedStats, resp client.ResponseStats, err error) {
	log.Warnf("dns attempt failed combo=%s dnsttCompat=%v mtu=%d %s err=%v",
		c, cfg.dnsttCompat, mtu, attemptDiagnostics(forged, resp), err)
}

// attempt runs one combination until the parent context is cancelled, the
// connect timeout expires before a session is established, or the listener
// fails. In probe mode (reportConnected=false) it returns as soon as the
// session is established. Otherwise, once connected it blocks inside
// ListenAndServeContext, which reconnects internally, until Stop cancels ctx.
func attempt(ctx context.Context, cfg config, c combo, socksAddr string, mtu int, cb Callback, reportConnected bool, onConnected func(latency time.Duration, tunnel *client.Tunnel)) (bool, error) {
	attemptStart := time.Now()
	log.Infof("dns attempt start combo=%s dnsttCompat=%v mtu=%d transport=%s",
		c, cfg.dnsttCompat, mtu, cfg.transport)
	resolvers := c.resolverList()
	// UDP workers: run() splits the total in-flight budget
	// (dnsWorkerBudget) across transports into c.workers. The
	// fallback keeps the proven Auto total for direct attempts.
	workers := dnsWorkerBudget(cfg) / len(resolvers)
	if c.workers > 0 {
		workers = c.workers
	}
	if cfg.dnsttCompat {
		workers = compatWorkers(workers)
	}
	if workers < 8 {
		workers = 8
	}
	mkResolver := func(entry resolverEntry) (client.Resolver, error) {
		r, err := client.NewResolver(client.ResolverType(cfg.transport), entry.addr)
		if err == nil {
			r.UDPWorkers = workers
			if cfg.dnsttCompat {
				// dnstt-server may hold a poll answer ~1s
				// waiting for downstream data; the 500ms
				// Nitrogen per-query deadline would discard
				// it. 5s also covers slow recursive paths.
				r.UDPTimeout = compatUDPTimeout
				// Stock dnstt shape: one shared UDP socket,
				// not 64 fresh-socket workers that burn the
				// full 5s deadline on FORMERR/NXDOMAIN.
				r.UDPSharedSocket = true
			}
		}
		return r, err
	}
	resolver, err := mkResolver(resolvers[0])
	if err != nil {
		return false, err
	}
	server, err := serverForAttempt(cfg, c)
	if err != nil {
		return false, err
	}

	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return false, err
	}
	for _, entry := range resolvers[1:] {
		extra, err := mkResolver(entry)
		if err != nil {
			return false, err
		}
		tunnel.ExtraResolvers = append(tunnel.ExtraResolvers, extra)
	}
	tunnel.HandshakeTimeout = cfg.connectTimeout
	tunnel.SharedRPS = effectiveSharedRPS(cfg, len(resolvers))
	if cfg.dnsttCompat && cfg.sharedRps == 0 && cfg.rps == 0 {
		// Provider dnstt path: gentler pacing than Nitrogen's carrier-
		// tuned 1000 qps. Explicit rps/sharedRps still wins above.
		tunnel.SharedRPS = 250
	}
	if len(resolvers) > 1 {
		// Cross-resolver reordering makes fast-resend=2 retransmit
		// spuriously; 4 measured better bytes/query when striped.
		tunnel.KCPFastResend = 4
	}
	if !cfg.dnsttCompat {
		// Throughput tuning: bigger windows/queues so downstream is not
		// window-limited on high-RTT resolver paths. Compat keeps the
		// upstream-sized queues/windows provider servers expect.
		tunnel.PacketQueueSize = 2048
		tunnel.KCPWindowSize = 1024
	}
	if cfg.bufferSizeKB > 0 {
		tunnel.BufferSize = cfg.bufferSizeKB * 1024
		// Scale KCP window with buffer (segments ~1KB): bigger buffer
		// only helps if window can fill it on high-RTT paths.
		if w := cfg.bufferSizeKB / 4; w > tunnel.KCPWindowSize {
			if w > 4096 {
				w = 4096
			}
			tunnel.KCPWindowSize = w
			tunnel.PacketQueueSize = 2 * w
		}
	}
	if cfg.dnsttCompat {
		// EDNS downstream cap ladder 1232 -> 1000 (mtu is the
		// level, no 512 resting level); KCP MTU stays adaptive
		// from the full-length QNAME, so no MaxMTU cap here.
		tunnel.EDNSSize = mtu
		if tunnel.EDNSSize <= 0 {
			tunnel.EDNSSize = 1232
		}
	} else if mtu > 0 {
		// Cap downstream DNS response size (EDNS) and KCP packet size so
		// restrictive resolvers (512/1000/1400 limits) still pass traffic.
		tunnel.EDNSSize = mtu
		if cap := mtu - 200; cap >= 80 {
			tunnel.MaxMTU = cap
		}
	}
	// Keep the session warm so middleboxes/OEM power saving do not kill an
	// idle tunnel: smux keepalive every 5s (was 1s — each ping is a DNS
	// data query plus a pong-triggered poll, and it reset the poll
	// backoff, so an idle tunnel emitted ~7 qps/transport and never let
	// the radio/CPU sleep; 5s is still far inside NAT/middlebox UDP
	// timeouts), generous idle timeout.
	if cfg.dnsttCompat {
		tunnel.KeepAlive = client.DnsttKeepAlive
		tunnel.IdleTimeout = client.DnsttIdleTimeout
	} else {
		tunnel.KeepAlive = 5 * time.Second
		tunnel.IdleTimeout = 60 * time.Second
	}

	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()

	connected := make(chan struct{})
	var connectedOnce sync.Once
	var latencyOnce sync.Once
	tunnel.OnSessionEstablished = func() {
		connectedOnce.Do(func() { close(connected) })
		if onConnected != nil {
			// Attempt->established latency, first establishment only:
			// internal re-establishments have no drop callback to time
			// from, so they report 0 (unknown) instead of a bogus
			// since-attempt-start duration.
			latency := time.Duration(0)
			latencyOnce.Do(func() { latency = time.Since(attemptStart) })
			onConnected(latency, tunnel)
		}
		if reportConnected {
			report(cb, StateConnected,
				fmt.Sprintf("Connected via %s · %s · resolver %s",
					strings.ToUpper(c.recordType), strings.ToUpper(cfg.transport), c.resolver.label),
				c.recordType)
		}
	}

	timer := time.AfterFunc(cfg.connectTimeout, func() {
		select {
		case <-connected:
		default:
			cancelAttempt()
		}
	})
	defer timer.Stop()

	var nxdomainAbort atomic.Bool
	if cfg.dnsttCompat {
		// Fast-fail a wrong NS domain / non-TXT path: a flood of
		// NXDOMAIN with no session and zero NOERROR responses
		// means the authoritative server is rejecting our names;
		// step the EDNS ladder / surface diagnostics instead of
		// burning the whole attempt window. Any NOERROR proves
		// the names are accepted, so the flood alone never aborts.
		go func() {
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-attemptCtx.Done():
					return
				case <-connected:
					return
				case <-tick.C:
					forged := tunnel.ForgedStats()
					resp := tunnel.ResponseStats()
					if shouldFastFailNXDomain(forged, resp.NoErrorResponses, time.Since(attemptStart)) {
						log.Warnf("dns attempt abort combo=%s stage=nxdomain-flood %s",
							c, attemptDiagnostics(forged, resp))
						nxdomainAbort.Store(true)
						cancelAttempt()
						return
					}
				}
			}
		}()
	}

	// No-data watchdog: a local resolver can pass the handshake's
	// small packets yet truncate/filter bulk downstream, leaving a
	// "connected" session that carries nothing (and smux keepalives
	// keep it alive indefinitely). When every transport shows
	// truncation or queries-without-payload, tear this attempt down
	// so sessionWorker retries at the next MTU level. At the lowest
	// level there is nowhere to step down to: sessionWorker treats
	// the same signal as a dead combo and rotates record type (or
	// cools down) instead of leaving a connected-but-dead session
	// pinned forever — the v0.8.4+ local-resolver regression, where
	// the single striped session's favorite record type was filtered
	// and no other record type was ever tried.
	var stepDownReason atomic.Value // string
	{
		go func() {
			select {
			case <-connected:
			case <-attemptCtx.Done():
				return
			}
			wd := newNoDataWatchdog(time.Now())
			wd.mtu = mtu
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-attemptCtx.Done():
					return
				case now := <-ticker.C:
					if reason := wd.observe(now, tunnel.TransportStats()); reason != "" {
						stepDownReason.Store(reason)
						cancelAttempt()
						return
					}
				}
			}
		}()
	}

	err = tunnel.ListenAndServeContext(attemptCtx, socksAddr)
	forged := tunnel.ForgedStats()
	respStats := tunnel.ResponseStats()
	diag := attemptDiagnostics(forged, respStats)
	if err != nil && ctx.Err() == nil {
		logAttemptFailure(cfg, c, mtu, forged, respStats, err)
	}
	if reason, ok := stepDownReason.Load().(string); ok && reason != "" && ctx.Err() == nil {
		return true, fmt.Errorf("%s MTU%d: %w (%s)", c, mtu, errMTUStepDown, reason)
	}
	wasConnected := false
	select {
	case <-connected:
		wasConnected = true
	default:
	}
	if ctx.Err() != nil {
		return wasConnected, ctx.Err()
	}
	if wasConnected {
		if err == nil {
			err = errors.New("tunnel exited unexpectedly")
		}
		return true, fmt.Errorf("%s: %w (%s)", c, err, diag)
	}
	if nxdomainAbort.Load() {
		return false, fmt.Errorf("%s: NXDOMAIN flood with zero NOERROR responses, server rejecting tunnel names (%s)", c, diag)
	}
	if attemptCtx.Err() != nil {
		return false, fmt.Errorf("%s: no session within %s (%s)", c, cfg.connectTimeout, diag)
	}
	return false, fmt.Errorf("%s: %w (%s)", c, err, diag)
}
