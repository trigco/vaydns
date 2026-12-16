package mobile

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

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
		client, err := smarttransport.NewDNSClientRecord(
			smartDomain(cfg.domain), resolver.addr, pub, 1200, record)
		if err != nil {
			lastErr = err
			continue
		}
		go client.Run(ctx)
		go smarttransport.ServeSocks(ctx, cfg.socksAddr, client.Endpoint())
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
