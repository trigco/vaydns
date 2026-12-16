// Command smarttransport-server is a Phase-1 skeleton for the separate
// subdomain endpoint. It refuses to run without an explicit flag so it
// can never be deployed to production by accident.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	prototype := flag.Bool("prototype-only", false, "acknowledge this is not production")
	domain := flag.String("domain", "", "separate subdomain for the prototype (e.g. st.example.bond)")
	flag.Parse()
	if !*prototype || *domain == "" {
		fmt.Fprintln(os.Stderr, "smarttransport-server: prototype only; requires -prototype-only and -domain <separate-subdomain>")
		fmt.Fprintln(os.Stderr, "DNS integration is Phase 2, after owner-approved on-device A/B.")
		os.Exit(2)
	}
	fmt.Printf("smarttransport prototype endpoint for %s: DNS wiring not yet integrated (Phase 2)\n", *domain)
}
