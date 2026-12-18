# QUIC Transport — deploy + rollback

Experimental, default off, automatic legacy fallback. Separate
subdomain `quic.nitrogen.bond`, own UDP port, dispatcher forwards
quic.* TXT/NULL to it. Legacy 79 instances, Smart, production
updater/latest.json: untouched.

## Deploy (VPS, after Tailscale SSH approval)
1. Build: `go build -o /usr/local/bin/quictransport-server ./cmd/quictransport-server`
2. Unit `quictransport.service`:
   ExecStart=/usr/local/bin/quictransport-server -mode server -domain quic.nitrogen.bond -udp 127.0.0.1:5355 -privkey-file <same server key file legacy instances use>
3. Dispatcher: add route quic.nitrogen.bond {TXT, NULL} -> 127.0.0.1:5355 (backup first).
4. DNS: quic.nitrogen.bond NS delegation same as st.* (Cloudflare).
5. Verify: systemctl status quictransport; app QUIC engine connect;
   legacy + Smart still connect.

## Rollback
App engine Legacy (default) or auto-fallback on failure. Server:
stop quictransport + remove dispatcher quic.* route.
