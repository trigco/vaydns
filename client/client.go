// Package client provides a reusable DNS tunnel client library.
//
// It provides configuration options for VayDNS features (DoH/DoT transports,
// per-query UDP, forged response filtering, rate limiting, dnstt wire
// compatibility, etc.).
//
// Basic usage (xray-core compatible):
//
//	r, _ := client.NewResolver(client.ResolverTypeUDP, "8.8.8.8:53")
//	ts, _ := client.NewTunnelServer("t.example.com", "pubkey-hex")
//	t, _ := client.NewTunnel(r, ts)
//	t.InitiateResolverConnection()
//	t.InitiateDNSPacketConn(ts.Addr)
//	t.InitiateKCPConn(ts.MTU)
//	t.InitiateNoiseChannel()
//	t.InitiateSmuxSession()
//	stream, _ := t.OpenStream() // returns net.Conn
//	defer t.Close()
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

// Default timeouts for VayDNS mode.
const (
	DefaultIdleTimeout          = 10 * time.Second
	DefaultKeepAlive            = 2 * time.Second
	DefaultOpenStreamTimeout    = 10 * time.Second
	DefaultReconnectDelay       = 1 * time.Second
	DefaultReconnectMaxDelay    = 30 * time.Second
	DefaultSessionCheckInterval = 500 * time.Millisecond
	DefaultUDPResponseTimeout   = 500 * time.Millisecond
	DefaultUDPWorkers           = 100
	DefaultMaxStreams           = 0 // unlimited
	DefaultHandshakeTimeout     = 15 * time.Second
)

// Default timeouts for dnstt compatibility mode.
const (
	DnsttIdleTimeout = 2 * time.Minute
	DnsttKeepAlive   = 10 * time.Second
)

// ResolverType identifies the DNS transport to use.
type ResolverType string

const (
	ResolverTypeUDP ResolverType = "udp"
	ResolverTypeTCP ResolverType = "tcp"
	ResolverTypeDOT ResolverType = "dot"
	ResolverTypeDOH ResolverType = "doh"
)

// Resolver holds DNS resolver configuration.
type Resolver struct {
	ResolverType ResolverType
	ResolverAddr string // UDP: "1.1.1.1:53", DoT: "resolver:853", DoH: "https://resolver/dns-query"

	// UTLSClientHelloID sets the uTLS fingerprint for DoH/DoT connections.
	// nil means no uTLS (plain TLS).
	UTLSClientHelloID *utls.ClientHelloID

	// RoundTripper overrides the HTTP transport for DoH. If set,
	// UTLSClientHelloID is ignored for DoH.
	RoundTripper http.RoundTripper

	// DialerControl is an optional callback for setting socket options
	// (SO_MARK, SO_BINDTODEVICE, etc.) on UDP sockets.
	DialerControl func(network, address string, c syscall.RawConn) error

	// UDP transport settings (only apply to ResolverTypeUDP).
	UDPWorkers      int           // concurrent UDP workers (0 = DefaultUDPWorkers)
	UDPSharedSocket bool          // use single shared socket instead of per-query
	UDPTimeout      time.Duration // per-query response timeout (0 = DefaultUDPResponseTimeout)
	UDPAcceptErrors bool          // pass through non-NOERROR responses (default: filter)

	// EDNSSize overrides Tunnel.EDNSSize for this resolver when striped
	// (0 = use Tunnel.EDNSSize). Per-transport MTU for Phase 1 striping.
	EDNSSize int
}

// NewResolver creates a Resolver with the given type and address.
func NewResolver(resolverType ResolverType, resolverAddr string) (Resolver, error) {
	switch resolverType {
	case ResolverTypeUDP, ResolverTypeTCP, ResolverTypeDOT, ResolverTypeDOH:
	default:
		return Resolver{}, fmt.Errorf("unsupported resolver type: %s", resolverType)
	}
	return Resolver{
		ResolverType: resolverType,
		ResolverAddr: resolverAddr,
	}, nil
}

// TunnelServer holds tunnel server configuration (domain + public key).
type TunnelServer struct {
	Addr               dns.Name
	PubKey             string
	MTU                int // auto-computed if 0 when InitiateKCPConn is called
	decodedNoisePubKey []byte

	// DnsttCompat enables the original dnstt wire format (8-byte ClientID,
	// padding prefixes). When true, ClientIDSize is forced to 8.
	DnsttCompat bool

	// ClientIDSize is the ClientID size in bytes (default: 2).
	// Ignored when DnsttCompat is true.
	ClientIDSize int

	// MaxQnameLen is the maximum QNAME wire length (default: 101, or 253 with DnsttCompat).
	MaxQnameLen int

	// MaxNumLabels is the maximum number of data labels (default: 0 = unlimited).
	MaxNumLabels int

	// RPS limits outgoing DNS queries per second (default: 0 = unlimited).
	RPS float64

	// RecordType selects the DNS record type for downstream data.
	// Supported values: "txt" (default), "cname", "a", "aaaa", "mx", "ns", "srv".
	RecordType string
}

// NewTunnelServer creates a TunnelServer from a domain string and hex-encoded
// public key.
func NewTunnelServer(addr string, pubKeyString string) (TunnelServer, error) {
	domain, err := dns.ParseName(addr)
	if err != nil {
		return TunnelServer{}, fmt.Errorf("invalid domain %+q: %w", addr, err)
	}

	pubkey, err := noise.DecodeKey(pubKeyString)
	if err != nil {
		return TunnelServer{}, fmt.Errorf("pubkey format error: %w", err)
	}

	return TunnelServer{
		Addr:               domain,
		PubKey:             pubKeyString,
		decodedNoisePubKey: pubkey,
	}, nil
}

// wireConfig returns the WireConfig derived from the TunnelServer settings.
func (ts *TunnelServer) wireConfig() turbotunnel.WireConfig {
	if ts.DnsttCompat {
		return turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}
	}
	size := ts.ClientIDSize
	if size <= 0 {
		size = 2
	}
	return turbotunnel.WireConfig{ClientIDSize: size}
}

// effectiveRRType returns the DNS RR type for downstream data.
func (ts *TunnelServer) effectiveRRType() uint16 {
	rt, err := dns.ParseRecordType(ts.RecordType)
	if err != nil {
		return dns.RRTypeTXT
	}
	return rt
}

// effectiveMaxQnameLen returns the max QNAME length, applying dnstt defaults.
func (ts *TunnelServer) effectiveMaxQnameLen() int {
	if ts.MaxQnameLen > 0 {
		return ts.MaxQnameLen
	}
	if ts.DnsttCompat {
		return 253
	}
	return 101
}

// Tunnel represents a DNS tunnel connection. Create with NewTunnel, then
// either call the step-by-step Initiate* methods (for embedding in frameworks
// like xray-core) or call ListenAndServe for a fully managed session.
type Tunnel struct {
	Resolver     Resolver
	TunnelServer TunnelServer

	// ExtraResolvers, when non-empty, enables Phase 1 KCP striping: one
	// KCP+Noise+smux session striped across Resolver + ExtraResolvers,
	// all sharing one ClientID and the TunnelServer record type. Only
	// the resolver differs per transport; striping across record types
	// is not supported (different QTYPEs reach different server
	// instances). Empty = previous single-transport behavior, unchanged.
	ExtraResolvers []Resolver

	// Session configuration. Zero values use defaults.
	IdleTimeout          time.Duration // default: 10s (2m with DnsttCompat)
	KeepAlive            time.Duration // default: 2s (10s with DnsttCompat)
	OpenStreamTimeout    time.Duration // default: 10s
	MaxStreams           int           // default: 0 (0 = unlimited)
	ReconnectMinDelay    time.Duration // default: 1s
	ReconnectMaxDelay    time.Duration // default: 30s
	SessionCheckInterval time.Duration // default: 500ms
	HandshakeTimeout     time.Duration // default: 15s
	EDNSSize             int           // advertised EDNS UDP size (0 = 4096); caps downstream response size
	MaxMTU               int           // cap on KCP MTU (0 = auto)
	BufferSize           int           // smux stream buffer bytes (0 = 1MB proven default); receive = 2x
	PacketQueueSize      int           // default: QueueSize (512)
	KCPWindowSize        int           // default: PacketQueueSize/2
	// KCPFastResend is the KCP fast-retransmit threshold (segments).
	// 0 = legacy default 2. Higher values tolerate cross-resolver
	// reordering with fewer spurious retransmissions.
	KCPFastResend int
	// SharedRPS caps TOTAL outgoing DNS queries/sec across all striped
	// transports with one shared token bucket (0 = unlimited). Unlike
	// TunnelServer.RPS (per-resolver), this bounds aggregate query
	// rate, which is what a carrier per-source-IP cap sees.
	SharedRPS         float64
	QueueOverflowMode turbotunnel.QueueOverflowMode // default: drop

	// OnSessionEstablished, if set, is called by ListenAndServe (and
	// ListenAndServeContext) after each successful session creation,
	// including automatic reconnects. It runs on the ListenAndServe
	// goroutine, so it must return promptly and must not call back into
	// the Tunnel. Set it before calling ListenAndServe; changing it
	// while ListenAndServe is running is not safe.
	OnSessionEstablished func()

	// internal state
	wireConfig    turbotunnel.WireConfig
	forgedStats   *ForgedStats
	resolverConn  net.PacketConn
	dnsPacketConn *DNSPacketConn
	// Striped transports (len > 1 only when ExtraResolvers set). mu
	// guards mux/transports for TransportStats during reconnects.
	transportMu sync.Mutex
	transports  []transportLayer
	// Last aggregated counters, snapshotted in closeTransportLayers
	// so failure diagnostics read after ListenAndServe returns
	// (transports already torn down) are not all zero.
	lastForged   ForgedStats
	lastResponse ResponseStats
	mux          *MuxPacketConn
	kcpConn      *kcp.UDPSession
	noiseChannel io.ReadWriteCloser
	smuxSession  *smux.Session
	remoteAddr   net.Addr
}

type transportLayer struct {
	resolver     Resolver
	resolverConn net.PacketConn
	dnsConn      *DNSPacketConn
	remoteAddr   net.Addr
	forgedStats  *ForgedStats
	createdAt    time.Time // when dnsConn was created (health grace)
	rate         *byteRateSampler
}

// resolvers returns primary + extra resolvers.
func (t *Tunnel) resolvers() []Resolver {
	if len(t.ExtraResolvers) == 0 {
		return []Resolver{t.Resolver}
	}
	return append([]Resolver{t.Resolver}, t.ExtraResolvers...)
}

// packetConn is the PacketConn KCP runs over: the mux when striped,
// otherwise the single DNSPacketConn (unchanged legacy path).
func (t *Tunnel) packetConn() net.PacketConn {
	t.transportMu.Lock()
	defer t.transportMu.Unlock()
	if t.mux != nil {
		return t.mux
	}
	return t.dnsPacketConn
}

func (t *Tunnel) kcpRemoteAddr() net.Addr {
	t.transportMu.Lock()
	defer t.transportMu.Unlock()
	if t.mux != nil {
		return turbotunnel.DummyAddr{}
	}
	return t.remoteAddr
}

func aggregateForgedStats(layers []transportLayer) ForgedStats {
	var out ForgedStats
	for _, l := range layers {
		if l.forgedStats == nil {
			continue
		}
		s := l.forgedStats.Snapshot()
		out.Total += s.Total
		out.SERVFAIL += s.SERVFAIL
		out.NXDOMAIN += s.NXDOMAIN
		out.Other += s.Other
	}
	return out
}

func aggregateResponseStats(layers []transportLayer) ResponseStats {
	var out ResponseStats
	for _, l := range layers {
		if l.dnsConn == nil {
			continue
		}
		ds := l.dnsConn.Stats()
		out.Responses += ds.Responses
		out.NoErrorResponses += ds.NoErrorResponses
		out.EmptyResponses += ds.EmptyResponses
		out.TruncatedResponses += ds.TruncatedResponses
		if ds.MaxResponseBytes > out.MaxResponseBytes {
			out.MaxResponseBytes = ds.MaxResponseBytes
		}
	}
	return out
}

// ForgedStats aggregates forged/error DNS response counters across
// transports (NXDOMAIN/SERVFAIL/...). Safe during reconnects; zero when
// no transport has started. After teardown it returns the snapshot
// taken in closeTransportLayers, so per-attempt failure diagnostics
// are not zeroed by the teardown itself.
func (t *Tunnel) ForgedStats() ForgedStats {
	t.transportMu.Lock()
	layers := append([]transportLayer(nil), t.transports...)
	last := t.lastForged
	t.transportMu.Unlock()
	if len(layers) == 0 {
		return last
	}
	return aggregateForgedStats(layers)
}

// ResponseStats aggregates downstream response counters across
// transports for failure diagnostics: how many NOERROR responses
// arrived, how many were empty, how many were truncated, and the
// largest response seen. Zero when no transport has started.
type ResponseStats struct {
	Responses          uint64 // valid responses seen
	NoErrorResponses   uint64 // QR=1 RCODE=NOERROR responses exactly
	EmptyResponses     uint64 // subset carrying no data packet
	TruncatedResponses uint64 // TC bit set
	MaxResponseBytes   uint64 // largest response wire size
}

// ResponseStats returns the aggregated response counters. Safe
// during reconnects; after teardown it returns the snapshot taken
// in closeTransportLayers (see ForgedStats).
func (t *Tunnel) ResponseStats() ResponseStats {
	t.transportMu.Lock()
	layers := append([]transportLayer(nil), t.transports...)
	last := t.lastResponse
	t.transportMu.Unlock()
	if len(layers) == 0 {
		return last
	}
	return aggregateResponseStats(layers)
}

// TransportStats returns per-transport striping stats, or nil when not
// striped / not connected. Safe during reconnects.
func (t *Tunnel) TransportStats() []TransportStat {
	t.transportMu.Lock()
	mux := t.mux
	layers := t.transports
	t.transportMu.Unlock()
	if mux != nil {
		return mux.Stats()
	}
	if len(layers) == 1 && layers[0].dnsConn != nil {
		ds := layers[0].dnsConn.Stats()
		// Lone transport: classify as if a sibling proved the server
		// reachable — after the grace period, queries with zero
		// downstream payload indict this resolver path (the local-
		// resolver connect-but-no-traffic case), and the status
		// string must say so instead of reporting healthy.
		age := time.Since(layers[0].createdAt)
		downPackets := uint64(0)
		lastDownAge := time.Duration(-1)
		if ds.RespPayloadBytes > 0 {
			// Payload arrived at some point; without a per-packet
			// timestamp here, do not let the stale branch fire —
			// the mobile no-data watchdog tracks payload growth.
			downPackets = 1
			lastDownAge = 0
		}
		healthy, reason := classifyDNSHealth(ds, downPackets, true, age, lastDownAge)
		downBps := 0.0
		if layers[0].rate != nil {
			downBps = layers[0].rate.observe(ds.RespPayloadBytes, time.Now())
		}
		return []TransportStat{{
			Name: layers[0].resolver.ResolverAddr, Healthy: healthy, Reason: reason,
			DownBps: downBps, DownBytes: ds.RespPayloadBytes,
			Queries: ds.Queries, PollQueries: ds.PollQueries,
			Responses: ds.Responses, EmptyResponses: ds.EmptyResponses,
			RespPayloadBytes:   ds.RespPayloadBytes,
			TruncatedResponses: ds.TruncatedResponses,
			ErrorResponses:     ds.ErrorResponses,
			MaxResponseBytes:   ds.MaxResponseBytes,
		}}
	}
	return nil
}

// transportErrors merges TransportErrors from all striped transports;
// a single transport error does not kill a striped session (the mux
// marks it unhealthy), so only report when every transport errored.
// For the single-transport path it returns that transport's channel.
func (t *Tunnel) transportErrors() <-chan error {
	t.transportMu.Lock()
	defer t.transportMu.Unlock()
	if len(t.transports) <= 1 {
		if t.dnsPacketConn != nil {
			return t.dnsPacketConn.TransportErrors()
		}
		return nil
	}
	out := make(chan error, 1)
	captured := t.transports
	go func() {
		errs := 0
		// Poll: transportErr channels are not closed on teardown in all
		// paths, so count distinct errored transports via stats instead.
		seen := make(map[int]bool)
		for {
			time.Sleep(500 * time.Millisecond)
			t.transportMu.Lock()
			layers := t.transports
			t.transportMu.Unlock()
			if len(layers) == 0 || &layers[0] != &captured[0] {
				return // torn down or replaced by reconnect
			}
			for i, l := range layers {
				if seen[i] || l.dnsConn == nil {
					continue
				}
				select {
				case err := <-l.dnsConn.TransportErrors():
					seen[i] = true
					errs++
					if errs >= len(layers) {
						out <- err
						return
					}
				default:
				}
			}
		}
	}()
	return out
}

// NewTunnel creates a Tunnel with the given resolver and server configuration.
// Zero-value fields use sensible defaults.
func NewTunnel(resolver Resolver, tunnelServer TunnelServer) (*Tunnel, error) {
	t := &Tunnel{
		Resolver:     resolver,
		TunnelServer: tunnelServer,
	}
	t.wireConfig = tunnelServer.wireConfig()
	return t, nil
}

func (t *Tunnel) applyDefaults() {
	isDnstt := t.TunnelServer.DnsttCompat

	if t.IdleTimeout == 0 {
		if isDnstt {
			t.IdleTimeout = DnsttIdleTimeout
		} else {
			t.IdleTimeout = DefaultIdleTimeout
		}
	}
	if t.KeepAlive == 0 {
		if isDnstt {
			t.KeepAlive = DnsttKeepAlive
		} else {
			t.KeepAlive = DefaultKeepAlive
		}
	}
	if t.OpenStreamTimeout == 0 {
		t.OpenStreamTimeout = DefaultOpenStreamTimeout
	}
	if t.MaxStreams == 0 {
		t.MaxStreams = DefaultMaxStreams
	}
	if t.ReconnectMinDelay == 0 {
		t.ReconnectMinDelay = DefaultReconnectDelay
	}
	if t.ReconnectMaxDelay == 0 {
		t.ReconnectMaxDelay = DefaultReconnectMaxDelay
	}
	if t.SessionCheckInterval == 0 {
		t.SessionCheckInterval = DefaultSessionCheckInterval
	}
	if t.HandshakeTimeout == 0 {
		t.HandshakeTimeout = DefaultHandshakeTimeout
	}
}

func (t *Tunnel) effectivePacketQueueSize() int {
	if t.PacketQueueSize > 0 {
		return t.PacketQueueSize
	}
	return turbotunnel.QueueSize
}

func (t *Tunnel) effectiveQueueOverflowMode() turbotunnel.QueueOverflowMode {
	if t.QueueOverflowMode != "" {
		return t.QueueOverflowMode
	}
	return turbotunnel.DefaultQueueOverflowMode
}

func (t *Tunnel) effectiveKCPFastResend() int {
	if t.KCPFastResend > 0 {
		return t.KCPFastResend
	}
	return 2
}

// kcpNoDelayParams returns the SetNoDelay(nodelay, interval, resend,
// nc) arguments. Compat uses stock dnstt-client's (0,0,0,1): no
// nodelay, default 100ms interval, no fast resend, congestion
// control off. Provider servers are tuned for that cadence; the
// Nitrogen legacy tuning (1,10,fastResend,1) retransmits far more
// aggressively than a held-poll dnstt path can usefully carry.
// Legacy is unchanged.
func (t *Tunnel) kcpNoDelayParams() (nodelay, interval, resend, nc int) {
	if t.TunnelServer.DnsttCompat {
		return 0, 0, 0, 1
	}
	return 1, 10, t.effectiveKCPFastResend(), 1
}

func (t *Tunnel) applyKCPNoDelay(conn *kcp.UDPSession) {
	nodelay, interval, resend, nc := t.kcpNoDelayParams()
	conn.SetNoDelay(nodelay, interval, resend, nc)
}

func (t *Tunnel) effectiveKCPWindowSize() int {
	if t.KCPWindowSize > 0 {
		return t.KCPWindowSize
	}
	ws := t.effectivePacketQueueSize() / 2
	if ws < 1 {
		ws = 1
	}
	return ws
}

// InitiateResolverConnection creates the underlying transport connection(s)
// based on the Resolver configuration. With ExtraResolvers, one transport
// per resolver is created for striping.
func (t *Tunnel) InitiateResolverConnection() error {
	resolvers := t.resolvers()
	layers := make([]transportLayer, 0, len(resolvers))
	for _, r := range resolvers {
		layer, err := t.createResolverTransport(r)
		if err != nil {
			for _, l := range layers {
				l.resolverConn.Close()
			}
			return err
		}
		layers = append(layers, layer)
	}
	t.transportMu.Lock()
	t.transports = layers
	t.resolverConn = layers[0].resolverConn
	t.remoteAddr = layers[0].remoteAddr
	t.forgedStats = layers[0].forgedStats
	t.transportMu.Unlock()
	return nil
}

func (t *Tunnel) createResolverTransport(r Resolver) (transportLayer, error) {
	var layer transportLayer
	layer.resolver = r
	switch r.ResolverType {
	case ResolverTypeUDP:
		addr, err := net.ResolveUDPAddr("udp", r.ResolverAddr)
		if err != nil {
			return transportLayer{}, err
		}
		layer.remoteAddr = addr
		if r.UDPSharedSocket {
			lc := net.ListenConfig{Control: r.DialerControl}
			conn, err := lc.ListenPacket(context.Background(), "udp", ":0")
			if err != nil {
				return transportLayer{}, err
			}
			layer.resolverConn = conn
		} else {
			workers := r.UDPWorkers
			if workers <= 0 {
				workers = DefaultUDPWorkers
			}
			timeout := r.UDPTimeout
			if timeout <= 0 {
				timeout = DefaultUDPResponseTimeout
			}
			conn, forgedStats, err := NewUDPPacketConn(addr, r.DialerControl, workers, timeout, !r.UDPAcceptErrors, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode())
			if err != nil {
				return transportLayer{}, err
			}
			layer.forgedStats = forgedStats
			layer.resolverConn = conn
		}
		return layer, nil

	case ResolverTypeTCP:
		// Plain DNS over TCP (RFC 7766): same length-prefixed framing as
		// DoT, without TLS. Reuse TLSPacketConn with a plain dialer.
		layer.remoteAddr = turbotunnel.DummyAddr{}
		conn, err := NewTCPPacketConn(r.ResolverAddr, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode())
		if err != nil {
			return transportLayer{}, err
		}
		layer.resolverConn = conn
		return layer, nil

	case ResolverTypeDOH:
		layer.remoteAddr = turbotunnel.DummyAddr{}
		var rt http.RoundTripper
		if r.RoundTripper != nil {
			rt = r.RoundTripper
		} else if r.UTLSClientHelloID != nil {
			rt = NewUTLSRoundTripper(nil, r.UTLSClientHelloID)
		} else {
			rt = http.DefaultTransport
		}
		conn, err := NewHTTPPacketConn(rt, r.ResolverAddr, 8, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode())
		if err != nil {
			return transportLayer{}, err
		}
		layer.resolverConn = conn
		return layer, nil

	case ResolverTypeDOT:
		layer.remoteAddr = turbotunnel.DummyAddr{}
		var dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
		if r.UTLSClientHelloID != nil {
			id := r.UTLSClientHelloID
			dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return UTLSDialContext(ctx, network, addr, nil, id)
			}
		} else {
			dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return tls.DialWithDialer(&net.Dialer{}, network, addr, nil)
			}
		}
		conn, err := NewTLSPacketConn(r.ResolverAddr, dialTLSContext, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode())
		if err != nil {
			return transportLayer{}, err
		}
		layer.resolverConn = conn
		return layer, nil

	default:
		return transportLayer{}, fmt.Errorf("unsupported resolver type: %s", r.ResolverType)
	}
}

// InitiateDNSPacketConn wraps the resolver connection(s) with DNS
// encoding. Striped transports share ONE ClientID and record type.
func (t *Tunnel) InitiateDNSPacketConn(domain dns.Name) error {
	maxQnameLen := t.TunnelServer.effectiveMaxQnameLen()
	rrType := t.TunnelServer.effectiveRRType()
	clientID := turbotunnel.NewClientID(t.wireConfig.ClientIDSize)
	t.transportMu.Lock()
	defer t.transportMu.Unlock()
	if len(t.transports) == 0 {
		// Legacy direct call without InitiateResolverConnection.
		t.transports = []transportLayer{{resolver: t.Resolver, resolverConn: t.resolverConn, remoteAddr: t.remoteAddr, forgedStats: t.forgedStats}}
	}
	var sharedLimiter *RateLimiter
	if t.SharedRPS > 0 {
		sharedLimiter = NewRateLimiter(t.SharedRPS)
	}
	var subs []StripeTransport
	for i := range t.transports {
		layer := &t.transports[i]
		// Per-resolver pacing: each striped transport gets its own
		// limiter at TunnelServer.RPS, so total query rate scales with
		// resolver count but no single resolver is flooded.
		rateLimiter := sharedLimiter
		if rateLimiter == nil && t.TunnelServer.RPS > 0 {
			rateLimiter = NewRateLimiter(t.TunnelServer.RPS)
		}
		layer.createdAt = time.Now()
		layer.rate = &byteRateSampler{}
		if layer.forgedStats == nil {
			// DoH/DoT/TCP/shared-socket transports never set
			// forgedStats; without sharing one counter into
			// the DNS conn, FORMERR/NXDOMAIN diagnostics
			// read zero while the wire is being rejected.
			layer.forgedStats = &ForgedStats{}
			if i == 0 {
				t.forgedStats = layer.forgedStats
			}
		}
		layer.dnsConn = NewDNSPacketConnWithClientID(layer.resolverConn, layer.remoteAddr, domain, rateLimiter, maxQnameLen, t.TunnelServer.MaxNumLabels, t.wireConfig, layer.forgedStats, rrType, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode(), clientID)
		edns := t.EDNSSize
		if layer.resolver.EDNSSize > 0 {
			edns = layer.resolver.EDNSSize
		}
		layer.dnsConn.SetEDNSSize(edns)
		subs = append(subs, StripeTransport{Name: layer.resolver.ResolverAddr, Conn: layer.dnsConn, Addr: layer.remoteAddr})
	}
	t.dnsPacketConn = t.transports[0].dnsConn
	if len(subs) > 1 {
		mux, err := NewMuxPacketConn(subs, t.effectivePacketQueueSize(), t.effectiveQueueOverflowMode())
		if err != nil {
			return err
		}
		t.mux = mux
	}
	return nil
}

// InitiateKCPConn opens a KCP connection over the DNS packet connection.
// If mtu is 0, it is auto-computed from the domain and QNAME constraints.
func (t *Tunnel) InitiateKCPConn(mtu int) error {
	if mtu <= 0 {
		maxQnameLen := t.TunnelServer.effectiveMaxQnameLen()
		mtu = DNSNameCapacity(t.TunnelServer.Addr, maxQnameLen, t.TunnelServer.MaxNumLabels) - t.wireConfig.DataOverhead()
	}
	if mtu < 25 {
		return fmt.Errorf("MTU %d is too small (minimum 25); try increasing -max-qname-len (currently %d), increasing -max-num-labels (currently %d), using a shorter domain, or decreasing -clientid-size (currently %d)",
			mtu, t.TunnelServer.effectiveMaxQnameLen(), t.TunnelServer.MaxNumLabels, t.wireConfig.ClientIDSize)
	}
	t.TunnelServer.MTU = mtu
	log.Infof("effective MTU %d", mtu)

	conn, err := kcp.NewConn2(t.kcpRemoteAddr(), nil, 0, 0, t.packetConn())
	if err != nil {
		return fmt.Errorf("opening KCP conn: %v", err)
	}
	log.Infof("session %08x ready", conn.GetConv())
	conn.SetStreamMode(true)
	t.applyKCPNoDelay(conn)
	conn.SetWindowSize(t.effectiveKCPWindowSize(), t.effectiveKCPWindowSize())
	if rc := conn.SetMtu(mtu); !rc {
		conn.Close()
		return fmt.Errorf("failed to set KCP MTU to %d", mtu)
	}

	t.kcpConn = conn
	return nil
}

// InitiateNoiseChannel performs the Noise protocol handshake with a timeout.
// The timeout is controlled by HandshakeTimeout (default 30s).
func (t *Tunnel) InitiateNoiseChannel() error {
	t.applyDefaults()
	rw, err := noiseHandshake(t.kcpConn, t.TunnelServer.decodedNoisePubKey, t.HandshakeTimeout)
	if err != nil {
		return err
	}
	t.noiseChannel = rw
	return nil
}

// noiseHandshake performs the Noise handshake on conn with a deadline.
// It sets a deadline before the handshake and clears it after, so the
// deadline does not affect subsequent reads/writes on the connection.
func noiseHandshake(conn *kcp.UDPSession, pubkey []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	return noiseHandshakeContext(context.Background(), conn, pubkey, timeout)
}

// noiseHandshakeContext is noiseHandshake with cancellation: if ctx is
// cancelled while the handshake is in flight, the connection deadline is
// moved into the past so the blocked handshake read/write fails promptly
// instead of waiting for the full handshake timeout.
func noiseHandshakeContext(ctx context.Context, conn *kcp.UDPSession, pubkey []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	rw, err := noise.NewClient(conn, pubkey)
	close(done)
	conn.SetDeadline(time.Time{}) // clear deadline
	if err != nil {
		return nil, fmt.Errorf("noise handshake: %v", err)
	}
	return rw, nil
}

func (t *Tunnel) effectiveBufferSize() int {
	if t.BufferSize >= 256*1024 && t.BufferSize <= 32*1024*1024 {
		return t.BufferSize
	}
	return 1 * 1024 * 1024 // proven default; bigger via buffer setting
}

// InitiateSmuxSession establishes a multiplexed session over the Noise channel.
func (t *Tunnel) InitiateSmuxSession() error {
	t.applyDefaults()

	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveInterval = t.KeepAlive
	smuxConfig.KeepAliveTimeout = t.IdleTimeout
	smuxConfig.MaxStreamBuffer = t.effectiveBufferSize()
	smuxConfig.MaxReceiveBuffer = 2 * t.effectiveBufferSize()
	sess, err := smux.Client(t.noiseChannel, smuxConfig)
	if err != nil {
		return fmt.Errorf("opening smux session: %v", err)
	}
	t.smuxSession = sess
	return nil
}

// openStreamWithTimeout opens an smux stream with a timeout. If the open
// succeeds after the timeout, the late stream is closed to avoid leaking
// capacity.
func openStreamWithTimeout(conv uint32, timeout time.Duration, open func() (*smux.Stream, error)) (*smux.Stream, error) {
	type result struct {
		stream *smux.Stream
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := open()
		ch <- result{s, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("session %08x opening stream: %v", conv, r.err)
		}
		return r.stream, nil
	case <-timer.C:
		go func() {
			if r, ok := <-ch; ok && r.stream != nil {
				r.stream.Close()
			}
		}()
		return nil, fmt.Errorf("session %08x opening stream: timed out after %v", conv, timeout)
	}
}

// shouldLogCopyError returns true if the error from io.Copy is worth logging.
// Expected close/EOF/timeout errors are filtered out.
func shouldLogCopyError(err error) bool {
	if err == nil || err == io.EOF || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

// OpenStream opens a new multiplexed stream. Returns a net.Conn.
func (t *Tunnel) OpenStream() (net.Conn, error) {
	if t.smuxSession == nil {
		return nil, fmt.Errorf("smux session is not initialized")
	}

	timeout := t.OpenStreamTimeout
	if timeout <= 0 {
		timeout = DefaultOpenStreamTimeout
	}

	var conv uint32
	if t.kcpConn != nil {
		conv = t.kcpConn.GetConv()
	}

	stream, err := openStreamWithTimeout(conv, timeout, t.smuxSession.OpenStream)
	if err != nil {
		return nil, err
	}
	log.Debugf("stream %08x:%d ready", conv, stream.ID())
	return stream, nil
}

// Handle forwards data between a local TCP connection and a tunnel stream.
func (t *Tunnel) Handle(lconn *net.TCPConn) error {
	stream, err := t.OpenStream()
	if err != nil {
		return err
	}
	defer stream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, lconn)
		if shouldLogCopyError(err) {
			log.Warnf("copy stream←local: %v", err)
		}
		lconn.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(lconn, stream)
		if shouldLogCopyError(err) {
			log.Warnf("copy local←stream: %v", err)
		}
		lconn.CloseWrite()
		lconn.CloseRead()
	}()
	wg.Wait()

	return nil
}

// Close tears down the tunnel and all its layers.
func (t *Tunnel) Close() error {
	if t.smuxSession != nil {
		t.smuxSession.Close()
		t.smuxSession = nil
	}
	if t.noiseChannel != nil {
		t.noiseChannel.Close()
		t.noiseChannel = nil
	}
	if t.kcpConn != nil {
		log.Debugf("session %08x closed", t.kcpConn.GetConv())
		t.kcpConn.Close()
		t.kcpConn = nil
	}
	t.closeTransportLayers()
	return nil
}

// closeTransportLayers tears down the DNS and resolver transport layers.
// Safe to call multiple times.
func (t *Tunnel) closeTransportLayers() {
	t.transportMu.Lock()
	mux := t.mux
	layers := t.transports
	if len(layers) > 0 {
		// Preserve diagnostics past teardown (see ForgedStats).
		t.lastForged = aggregateForgedStats(layers)
		t.lastResponse = aggregateResponseStats(layers)
	}
	t.mux = nil
	t.transports = nil
	t.dnsPacketConn = nil
	t.resolverConn = nil
	t.forgedStats = nil
	t.transportMu.Unlock()
	if mux != nil {
		mux.Close() // closes sub DNSPacketConns + merge goroutines
	} else if len(layers) > 0 && layers[0].dnsConn != nil {
		layers[0].dnsConn.Close()
	}
	for _, l := range layers {
		if l.resolverConn != nil {
			l.resolverConn.Close()
		}
	}
}

// resetTransportLayers tears down existing transport layers and creates fresh
// ones. Used during reconnect to ensure a clean transport stack.
func (t *Tunnel) resetTransportLayers() error {
	t.closeTransportLayers()
	if err := t.InitiateResolverConnection(); err != nil {
		return fmt.Errorf("resolver connection: %w", err)
	}
	if err := t.InitiateDNSPacketConn(t.TunnelServer.Addr); err != nil {
		t.closeTransportLayers()
		return fmt.Errorf("DNS packet conn: %w", err)
	}
	return nil
}

// ListenAndServe starts a TCP listener and forwards connections through the
// tunnel with automatic session reconnection. This is the main entry point
// for the CLI.
func (t *Tunnel) ListenAndServe(listenAddr string) error {
	return t.ListenAndServeContext(context.Background(), listenAddr)
}

// sleepContext sleeps for d, returning false if ctx is cancelled first.
func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// ListenAndServeContext is ListenAndServe with cancellation. Cancelling ctx
// closes the local listener, interrupts reconnect backoff sleeps and any
// in-flight session handshake, tears down the current session and transport
// layers, and returns ctx.Err(). Existing forwarded connections are not
// waited for; their streams are closed with the session.
func (t *Tunnel) ListenAndServeContext(ctx context.Context, listenAddr string) error {
	t.applyDefaults()

	localAddr, err := net.ResolveTCPAddr("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address: %v", err)
	}

	maxQnameLen := t.TunnelServer.effectiveMaxQnameLen()
	mtu := DNSNameCapacity(t.TunnelServer.Addr, maxQnameLen, t.TunnelServer.MaxNumLabels) - t.wireConfig.DataOverhead()
	if mtu < 25 {
		return fmt.Errorf("MTU %d is too small (minimum 25); try increasing -max-qname-len (currently %d), increasing -max-num-labels (currently %d), using a shorter domain, or decreasing -clientid-size (currently %d)",
			mtu, maxQnameLen, t.TunnelServer.MaxNumLabels, t.wireConfig.ClientIDSize)
	}
	if t.MaxMTU > 0 && mtu > t.MaxMTU {
		mtu = t.MaxMTU
	}
	log.Infof("effective MTU %d", mtu)

	ln, err := net.ListenTCP("tcp", localAddr)
	if err != nil {
		return fmt.Errorf("opening local listener: %v", err)
	}
	defer ln.Close()
	defer t.closeTransportLayers()

	// Close the listener on cancellation so a blocked Accept returns
	// promptly even if SessionCheckInterval is large.
	watcherDone := make(chan struct{})
	defer close(watcherDone)
	go func() {
		select {
		case <-ctx.Done():
			ln.Close()
		case <-watcherDone:
		}
	}()

	var sem chan struct{}
	if t.MaxStreams > 0 {
		sem = make(chan struct{}, t.MaxStreams)
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		// Rebuild the transport stack from the resolver upward.
		var transportErrCh <-chan error
		delay := t.ReconnectMinDelay
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := t.resetTransportLayers(); err != nil {
				log.Warnf("transport rebuild failed: %v; retrying in %v", err, delay)
				if !sleepContext(ctx, delay) {
					return ctx.Err()
				}
				delay *= 2
				if delay > t.ReconnectMaxDelay {
					delay = t.ReconnectMaxDelay
				}
				continue
			}
			transportErrCh = t.transportErrors()
			break
		}

		// Create a new tunnel session with exponential backoff.
		var conn *kcp.UDPSession
		var sess *smux.Session
		delay = t.ReconnectMinDelay
		for {
			if err := ctx.Err(); err != nil {
				t.closeTransportLayers()
				return err
			}
			conn, sess, err = t.createSession(ctx, mtu)
			if err == nil {
				break
			}
			if err := ctx.Err(); err != nil {
				t.closeTransportLayers()
				return err
			}
			log.Warnf("session creation failed: %v; retrying in %v", err, delay)
			if !sleepContext(ctx, delay) {
				t.closeTransportLayers()
				return ctx.Err()
			}
			delay *= 2
			if delay > t.ReconnectMaxDelay {
				delay = t.ReconnectMaxDelay
			}
		}

		if err := ctx.Err(); err != nil {
			sess.Close()
			conn.Close()
			t.closeTransportLayers()
			return err
		}
		if t.OnSessionEstablished != nil {
			t.OnSessionEstablished()
		}

		sessDone := sess.CloseChan()
		conv := conn.GetConv()

		sessionAlive := true
		for sessionAlive {
			ln.SetDeadline(time.Now().Add(t.SessionCheckInterval))
			local, err := ln.Accept()
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					select {
					case <-ctx.Done():
						sessionAlive = false
					case <-sessDone:
						sessionAlive = false
					case tErr := <-transportErrCh:
						log.Warnf("session %08x transport error: %v", conv, tErr)
						sessionAlive = false
					default:
					}
					continue
				}
				sess.Close()
				conn.Close()
				t.closeTransportLayers()
				if err := ctx.Err(); err != nil {
					return err
				}
				return err
			}

			select {
			case <-ctx.Done():
				local.Close()
				sessionAlive = false
				continue
			case <-sessDone:
				local.Close()
				sessionAlive = false
				continue
			case tErr := <-transportErrCh:
				log.Warnf("session %08x transport error: %v", conv, tErr)
				local.Close()
				sessionAlive = false
				continue
			default:
			}

			go func(sess *smux.Session, conv uint32) {
				if sem != nil {
					sem <- struct{}{}
					defer func() { <-sem }()
				}
				defer local.Close()
				err := t.handleConn(local.(*net.TCPConn), sess, conv)
				if err != nil {
					log.Warnf("handle: %v", err)
				}
			}(sess, conv)
		}

		sess.Close()
		conn.Close()
		t.closeTransportLayers()
		if err := ctx.Err(); err != nil {
			return err
		}
		log.Warnf("session %08x closed, reconnecting", conv)
	}
}

// createSession creates a KCP+Noise+smux session (used by ListenAndServe).
func (t *Tunnel) createSession(ctx context.Context, mtu int) (*kcp.UDPSession, *smux.Session, error) {
	conn, err := kcp.NewConn2(t.kcpRemoteAddr(), nil, 0, 0, t.packetConn())
	if err != nil {
		return nil, nil, fmt.Errorf("opening KCP conn: %v", err)
	}
	log.Infof("session %08x ready", conn.GetConv())
	conn.SetStreamMode(true)
	t.applyKCPNoDelay(conn)
	conn.SetWindowSize(t.effectiveKCPWindowSize(), t.effectiveKCPWindowSize())
	if rc := conn.SetMtu(mtu); !rc {
		conn.Close()
		return nil, nil, fmt.Errorf("failed to set KCP MTU to %d", mtu)
	}

	rw, err := noiseHandshakeContext(ctx, conn, t.TunnelServer.decodedNoisePubKey, t.HandshakeTimeout)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	smuxConfig := smux.DefaultConfig()
	smuxConfig.Version = 2
	smuxConfig.KeepAliveInterval = t.KeepAlive
	smuxConfig.KeepAliveTimeout = t.IdleTimeout
	smuxConfig.MaxStreamBuffer = t.effectiveBufferSize()
	smuxConfig.MaxReceiveBuffer = 2 * t.effectiveBufferSize()
	sess, err := smux.Client(rw, smuxConfig)
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("opening smux session: %v", err)
	}

	return conn, sess, nil
}

// handleConn forwards a single TCP connection through the tunnel session.
func (t *Tunnel) handleConn(local *net.TCPConn, sess *smux.Session, conv uint32) error {
	stream, err := openStreamWithTimeout(conv, t.OpenStreamTimeout, sess.OpenStream)
	if err != nil {
		return err
	}

	defer func() {
		log.Debugf("stream %08x:%d closed", conv, stream.ID())
		stream.Close()
	}()
	log.Infof("stream %08x:%d ready", conv, stream.ID())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, local)
		if shouldLogCopyError(err) {
			log.Warnf("stream %08x:%d copy stream←local: %v", conv, stream.ID(), err)
		}
		local.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(local, stream)
		if shouldLogCopyError(err) {
			log.Warnf("stream %08x:%d copy local←stream: %v", conv, stream.ID(), err)
		}
		local.CloseWrite()
		local.CloseRead()
	}()
	wg.Wait()

	return nil
}

// DNSNameCapacity returns the number of raw bytes that can be encoded in a DNS
// query name, given the domain suffix and encoding constraints.
func DNSNameCapacity(domain dns.Name, maxQnameLen int, maxNumLabels int) int {
	const labelLen = 63

	if maxQnameLen <= 0 || maxQnameLen > 253 {
		maxQnameLen = 253
	}

	domainWireLen := 0
	for _, label := range domain {
		domainWireLen += 1 + len(label)
	}

	availableWireBytes := maxQnameLen - domainWireLen
	if availableWireBytes <= 0 {
		return 0
	}

	encodedCapacity := availableWireBytes * labelLen / (labelLen + 1)

	if maxNumLabels > 0 {
		maxEncoded := maxNumLabels * labelLen
		if encodedCapacity > maxEncoded {
			encodedCapacity = maxEncoded
		}
	}

	rawCapacity := encodedCapacity * 5 / 8
	return rawCapacity
}

// SampleUTLSDistribution parses a weighted distribution string (e.g.,
// "3*Firefox,2*Chrome,1*iOS") and randomly selects a ClientHelloID.
func SampleUTLSDistribution(spec string) (*utls.ClientHelloID, error) {
	weights, labels, err := parseWeightedList(spec)
	if err != nil {
		return nil, err
	}
	ids := make([]*utls.ClientHelloID, 0, len(labels))
	for _, label := range labels {
		var id *utls.ClientHelloID
		if label == "none" {
			id = nil
		} else {
			id = UTLSLookup(label)
			if id == nil {
				return nil, fmt.Errorf("unknown TLS fingerprint %q", label)
			}
		}
		ids = append(ids, id)
	}
	return ids[sampleWeighted(weights)], nil
}

// UTLSClientHelloIDMap returns the list of supported uTLS fingerprint labels.
func UTLSClientHelloIDMap() []struct {
	Label string
	ID    *utls.ClientHelloID
} {
	return utlsClientHelloIDMap
}

// Outbound provides a high-level API for creating tunnels from multiple
// resolvers and tunnel servers.
type Outbound struct {
	Resolvers     []Resolver
	TunnelServers []TunnelServer
	tunnels       []*Tunnel
}

// NewOutbound creates an Outbound with the given resolvers and tunnel servers.
func NewOutbound(resolvers []Resolver, tunnelServers []TunnelServer) *Outbound {
	return &Outbound{
		Resolvers:     resolvers,
		TunnelServers: tunnelServers,
	}
}

// Start begins accepting connections on bind and forwarding them through the
// first resolver/server pair.
func (o *Outbound) Start(bind string) error {
	resolver := o.Resolvers[0]
	tunnelServer := o.TunnelServers[0]

	tunnel, err := NewTunnel(resolver, tunnelServer)
	if err != nil {
		return fmt.Errorf("failed to create tunnel: %w", err)
	}
	o.tunnels = []*Tunnel{tunnel}

	return tunnel.ListenAndServe(bind)
}
