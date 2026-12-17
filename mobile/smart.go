package mobile

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/net2share/vaydns/smarttransport"
)

// Smart transport (Phase 2 A/B): opt-in per profile, default off.
// Domain: first label of profile domain replaced with "st"
// (v.nitrogen.bond -> st.nitrogen.bond; a profile already set to
// st.* stays st.*, never st.st.*). Record: profile's smartRecord
// (TXT default, or CAA). Resolvers are tried in order until the
// handshake succeeds. On total failure run() falls back to the
// legacy engine on the legacy domain (st.* -> v.*).
func smartDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 3 {
		return "st." + domain
	}
	parts[0] = "st"
	return strings.Join(parts, ".")
}

// legacyDomain maps a manually-set smart subdomain back to the
// legacy tunnel subdomain so fallback never sends KCP traffic to
// the smart server (which would hang in Connecting forever).
func legacyDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) >= 3 && parts[0] == "st" {
		parts[0] = "v"
		return strings.Join(parts, ".")
	}
	return domain
}

func runSmart(ctx context.Context, cfg config, cb Callback) error {
	pub, err := hex.DecodeString(cfg.publicKey)
	if err != nil {
		return fmt.Errorf("smart transport key: %w", err)
	}
	record := cfg.smartRecord
	if record == "" {
		record = "txt"
	}
	var lastErr error
	for _, resolver := range cfg.resolvers {
		report(cb, StateConnecting,
			fmt.Sprintf("Connecting smart transport (%s via %s)…",
				strings.ToUpper(record), resolver.label),
			record)
		// 1000 qps total (data+poll+retransmit share the budget):
		// the carrier cap measured on legacy; exceeding it gets
		// the session throttled into uselessness.
		client, err := smarttransport.NewDNSClientRecord(
			smartDomain(cfg.domain), resolver.addr, pub, 1000, record)
		if err != nil {
			lastErr = err
			continue
		}
		// Bind SOCKS before reporting Connected: a taken port must
		// fall back to legacy, not show Connected with a dead TUN.
		ln, err := net.Listen("tcp", cfg.socksAddr)
		if err != nil {
			lastErr = fmt.Errorf("smart socks listen: %w", err)
			continue
		}
		go client.Run(ctx)
		go smarttransport.ServeSocksListener(ctx, ln, client.Endpoint())
		setSmartDiag(record, resolver.label, client.Endpoint())
		defer clearSmartDiag()
		report(cb, StateConnected,
			fmt.Sprintf("Connected · SMART · 1 session(s): %s via %s",
				strings.ToUpper(record), resolver.label),
			record)
		<-ctx.Done()
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no resolvers")
	}
	return lastErr
}

// smartDiag feeds Diagnostics() in smart mode (the legacy pool is
// empty then, which left DOWN/UP as dashes in the app).
type smartDiagState struct {
	record   string
	resolver string
	ep       *smarttransport.Endpoint
	mu       sync.Mutex
	lastDown int64
	lastAt   time.Time
	bps      float64
}

var (
	smartDiagMu sync.Mutex
	smartDiag   *smartDiagState
)

func setSmartDiag(record, resolver string, ep *smarttransport.Endpoint) {
	smartDiagMu.Lock()
	smartDiag = &smartDiagState{record: record, resolver: resolver, ep: ep, lastAt: time.Now()}
	smartDiagMu.Unlock()
}

func clearSmartDiag() {
	smartDiagMu.Lock()
	smartDiag = nil
	smartDiagMu.Unlock()
}

func smartDiagSession(now time.Time) *diagSession {
	smartDiagMu.Lock()
	st := smartDiag
	smartDiagMu.Unlock()
	if st == nil {
		return nil
	}
	up, down, active := st.ep.Stats()
	st.mu.Lock()
	if dt := now.Sub(st.lastAt).Seconds(); dt >= 0.5 {
		st.bps = float64(down-st.lastDown) / dt
		st.lastDown = down
		st.lastAt = now
	}
	bps := st.bps
	st.mu.Unlock()
	return &diagSession{
		Record:        strings.ToUpper(st.record),
		Resolvers:     []string{st.resolver},
		ThroughputBps: bps,
		BytesUp:       uint64(up),
		BytesDown:     uint64(down),
		ActiveFlows:   active,
		Pipes: []diagPipe{{
			Name:    st.resolver,
			Healthy: true,
			DownBps: bps,
		}},
	}
}
