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
// (v.nitrogen.bond -> st.nitrogen.bond), TXT via first resolver.
// On handshake failure run() falls back to the legacy engine.
func smartDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 3 {
		return "st." + domain
	}
	parts[0] = "st"
	return strings.Join(parts, ".")
}

func runSmart(ctx context.Context, cfg config, cb Callback) error {
	pub, err := hex.DecodeString(cfg.publicKey)
	if err != nil {
		return fmt.Errorf("smart transport key: %w", err)
	}
	resolver := cfg.resolvers[0].addr
	report(cb, StateConnecting, "Connecting smart transport (experimental)…", "txt")
	client, err := smarttransport.NewDNSClient(smartDomain(cfg.domain), resolver, pub, 1200)
	if err != nil {
		return err
	}
	go client.Run(ctx)
	go smarttransport.ServeSocks(ctx, cfg.socksAddr, client.Endpoint())
	report(cb, StateConnected, "Connected · SMART · 1 session(s): TXT via "+cfg.resolvers[0].label, "txt")
	<-ctx.Done()
	return nil
}
