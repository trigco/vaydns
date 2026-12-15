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
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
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

type combo struct {
	recordType string
	resolver   resolverEntry
}

func (c combo) String() string {
	return strings.ToUpper(c.recordType) + " via " + c.resolver.label
}

// config is the validated, normalized form of the JSON config.
type config struct {
	domain         string
	publicKey      string
	transport      string          // "udp", "doh" or "dot"
	resolvers      []resolverEntry // normalized for the transport, primary first
	recordTypes    []string
	mtu            int // 0 = adaptive per session
	socksAddr      string
	connectTimeout time.Duration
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

	if raw.MTU < 0 || (raw.MTU > 0 && raw.MTU < 512) || raw.MTU > 4096 {
		return config{}, errors.New("mtu must be 0 (adaptive) or between 512 and 4096")
	}
	cfg.mtu = raw.MTU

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

	// Interleave the matrix diagonally so every resolver and every record
	// type gets a pipe before any is repeated: with 5 resolvers x several
	// records, each resolver runs at its own adaptive MTU in parallel.
	var combos []combo
	seen := make(map[combo]bool)
	for i := 0; i < len(cfg.recordTypes)+len(cfg.resolvers); i++ {
		for ri, rt := range cfg.recordTypes {
			for si, r := range cfg.resolvers {
				if ri+si != i {
					continue
				}
				c := combo{recordType: rt, resolver: r}
				if !seen[c] {
					seen[c] = true
					combos = append(combos, c)
				}
			}
		}
	}
	if len(combos) > maxSessions {
		combos = combos[:maxSessions]
	}

	var reportedMu sync.Mutex
	everConnected := false
	pool := newSessionPool(func(list []sessionInfo) {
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
		for i, info := range list {
			names[i] = fmt.Sprintf("%s MTU%d", info.combo.String(), info.mtu)
		}
		report(cb, StateConnected,
			fmt.Sprintf("Connected · %s · %d session(s): %s",
				strings.ToUpper(cfg.transport), len(list), strings.Join(names, ", ")),
			list[0].combo.recordType)
	})

	bal, err := startBalancer(cfg.socksAddr, pool)
	if err != nil {
		report(cb, StateError, fmt.Sprintf("local SOCKS listener: %v", err), "")
		return
	}
	defer bal.close()

	report(cb, StateConnecting,
		fmt.Sprintf("Connecting %d session(s) in parallel (%d record types x %d resolvers)…",
			len(combos), len(cfg.recordTypes), len(cfg.resolvers)), combos[0].recordType)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	var wg sync.WaitGroup
	for _, c := range combos {
		wg.Add(1)
		go func(c combo) {
			defer wg.Done()
			sessionWorker(runCtx, cfg, c, pool)
		}(c)
	}

	// Fail fast if no session establishes at all within a generous window;
	// after the first session, workers retry forever until Stop.
	deadline := time.Now().Add(cfg.connectTimeout*4 + 2*time.Second)
	for pool.size() == 0 && ctx.Err() == nil && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if pool.size() == 0 && ctx.Err() == nil {
		report(cb, StateError,
			fmt.Sprintf("No session established (%d combinations tried)", len(combos)), "")
		return
	}

	<-ctx.Done()
	finalState = StateDisconnected
	report(cb, StateDisconnected, "Stopped", "")
	wg.Wait()
}

// attempt runs one combination until the parent context is cancelled, the
// connect timeout expires before a session is established, or the listener
// fails. In probe mode (reportConnected=false) it returns as soon as the
// session is established. Otherwise, once connected it blocks inside
// ListenAndServeContext, which reconnects internally, until Stop cancels ctx.
func attempt(ctx context.Context, cfg config, c combo, socksAddr string, mtu int, cb Callback, reportConnected bool, onConnected func()) (bool, error) {
	resolver, err := client.NewResolver(client.ResolverType(cfg.transport), c.resolver.addr)
	if err != nil {
		return false, err
	}
	server, err := client.NewTunnelServer(cfg.domain, cfg.publicKey)
	if err != nil {
		return false, err
	}
	server.RecordType = c.recordType

	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return false, err
	}
	tunnel.HandshakeTimeout = cfg.connectTimeout
	// Throughput tuning: bigger windows/queues so downstream is not
	// window-limited on high-RTT resolver paths.
	tunnel.PacketQueueSize = 2048
	tunnel.KCPWindowSize = 1024
	if mtu > 0 {
		// Cap downstream DNS response size (EDNS) and KCP packet size so
		// restrictive resolvers (512/1000/1400 limits) still pass traffic.
		tunnel.EDNSSize = mtu
		if cap := mtu - 200; cap >= 80 {
			tunnel.MaxMTU = cap
		}
	}
	// Keep the session warm so middleboxes/OEM power saving do not kill an
	// idle tunnel after a minute: frequent smux keepalives, generous idle.
	tunnel.KeepAlive = time.Second
	tunnel.IdleTimeout = 60 * time.Second

	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()

	connected := make(chan struct{})
	var connectedOnce sync.Once
	tunnel.OnSessionEstablished = func() {
		connectedOnce.Do(func() { close(connected) })
		if onConnected != nil {
			onConnected()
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

	err = tunnel.ListenAndServeContext(attemptCtx, socksAddr)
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
		return true, fmt.Errorf("%s: %w", c, err)
	}
	if attemptCtx.Err() != nil {
		return false, fmt.Errorf("%s: no session within %s", c, cfg.connectTimeout)
	}
	return false, fmt.Errorf("%s: %w", c, err)
}
