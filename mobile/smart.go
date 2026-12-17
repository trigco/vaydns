package mobile

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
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
	// Bind SOCKS before reporting Connected: a taken port must
	// fall back to legacy, not show Connected with a dead TUN.
	// The listener survives watchdog reconnects (dynamic endpoint).
	ln, err := net.Listen("tcp", cfg.socksAddr)
	if err != nil {
		return fmt.Errorf("smart socks listen: %w", err)
	}
	defer ln.Close()
	var curEp atomic.Pointer[smarttransport.Endpoint]
	go smarttransport.ServeSocksListenerDynamic(ctx, ln, curEp.Load)
	var lastErr error
	everConnected := false
	handshakeFails := 0
	for ctx.Err() == nil {
		connected := false
		for _, resolver := range cfg.resolvers {
			if ctx.Err() != nil {
				return nil
			}
			report(cb, StateConnecting,
				fmt.Sprintf("Connecting smart transport (%s via %s)…",
					strings.ToUpper(record), resolver.label),
				record)
			// 1000 qps max (data+poll+retransmit share the budget,
			// adaptive pacing backs off under resolver/carrier
			// drops): the carrier cap measured on legacy.
			client, err := smarttransport.NewDNSClientRecord(
				smartDomain(cfg.domain), resolver.addr, pub, 1000, record)
			if err != nil {
				lastErr = err
				continue
			}
			connected = true
			everConnected = true
			handshakeFails = 0
			sessCtx, cancel := context.WithCancel(ctx)
			curEp.Store(client.Endpoint())
			go client.Run(sessCtx)
			setSmartDiag(record, resolver.label, client.Endpoint())
			report(cb, StateConnected,
				fmt.Sprintf("Connected · SMART · 1 session(s): %s via %s",
					strings.ToUpper(record), resolver.label),
				record)
			// Watchdog: Connected-but-dead (unacked piling up, no
			// downstream progress) must reconnect a fresh session
			// instead of showing Connected at 0 B/s forever —
			// local resolver died ~1min in, public never flowed.
			ep := client.Endpoint()
			_, lastDown, _ := ep.Stats()
			lastProgress := time.Now()
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
				case <-time.After(2 * time.Second):
				}
				if ctx.Err() != nil {
					break
				}
				_, down, _ := ep.Stats()
				if down != lastDown {
					lastDown = down
					lastProgress = time.Now()
				}
				// ACK progress counts: upload-heavy sessions have
				// little downstream payload but are healthy; the
				// old downstream-only check reconnected (dropped)
				// them mid-transfer.
				if ackAt := ep.LastAckProgress(); ackAt.After(lastProgress) {
					lastProgress = ackAt
				}
				if ep.Unacked() > 10 && time.Since(lastProgress) > 20*time.Second {
					break
				}
			}
			cancel()
			curEp.Store(nil)
			ep.Close()
			clearSmartDiag()
			if ctx.Err() != nil {
				return nil
			}
			report(cb, StateConnecting, "Smart session stalled — reconnecting…", record)
			break // restart resolver loop with a fresh session
		}
		if !connected {
			handshakeFails++
			if !everConnected || handshakeFails >= 3 {
				break
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
		}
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
