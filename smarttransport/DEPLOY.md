# Smart Transport Phase 2 — deploy + rollback

Owner-approved A/B (2026-12-16). Separate subdomain `st.nitrogen.bond`,
own UDP port, dispatcher forwards ONLY st.* TXT/CAA queries to it.
The 79 production vaydns instances, existing dispatcher routes,
production updater/latest.json: untouched.

## Deploy (VPS, after Tailscale SSH approval)
1. Build: `go build -o /usr/local/bin/smarttransport-server ./cmd/smarttransport-server`
2. Unit `smarttransport.service`:
   ExecStart=/usr/local/bin/smarttransport-server -domain st.nitrogen.bond -udp 127.0.0.1:5354 -privkey-file <same server key file legacy instances use> -upstream 127.0.0.1:1080
3. Dispatcher: add routes st.nitrogen.bond TXT+CAA -> 127.0.0.1:5354.
4. DNS: st.nitrogen.bond NS delegation same as v.* (Cloudflare).
5. Verify: `systemctl status smarttransport`, handshake from app
   with Smart Transport On; legacy connect still works with Off.

## Rollback
1. App: toggle Off (default) — legacy engine, no server change needed.
   Handshake failure also auto-falls-back to legacy in-app.
2. Server: `systemctl stop smarttransport` + remove the one
   dispatcher st.* route. Nothing else references it.
3. Code: delete smarttransport/ + mobile/smart.go + app toggle;
   legacy path never depended on it.
