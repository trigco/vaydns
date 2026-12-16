// Command smarttransport-server is the separate-subdomain smart
// transport endpoint (Phase 2, owner-approved A/B). It listens on its
// own UDP port; the dispatcher forwards only the smart subdomain's
// TXT queries here. The 79 production vaydns instances and their
// routes are untouched. Rollback: stop this unit + remove the one
// dispatcher route; app option defaults off, legacy fallback intact.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/net2share/vaydns/smarttransport"
)

func main() {
	domain := flag.String("domain", "", "separate smart subdomain (e.g. st.nitrogen.bond)")
	udp := flag.String("udp", "127.0.0.1:5354", "UDP listen address (dispatcher forwards here)")
	privFile := flag.String("privkey-file", "", "server static private key file (same key as legacy instances)")
	upstream := flag.String("upstream", "127.0.0.1:1080", "SOCKS5 exit; empty = direct dial")
	flag.Parse()
	if *domain == "" || *privFile == "" {
		fmt.Fprintln(os.Stderr, "smarttransport-server: requires -domain and -privkey-file")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*privFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	priv, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(priv) != 32 {
		fmt.Fprintln(os.Stderr, "smarttransport-server: bad private key file")
		os.Exit(1)
	}
	srv, err := smarttransport.NewDNSServer(*domain, priv, *upstream)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("smarttransport-server domain=%s udp=%s upstream=%s\n", *domain, *udp, *upstream)
	if err := srv.ServeUDP(context.Background(), *udp); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
