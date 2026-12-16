# Smart Transport (Phase 1 prototype)

DNS-native replacement candidate for the KCP+smux+Noise stack.
**Isolated package — the proven engine does not import it.**
Do not deploy to the VPS/production without owner approval and an
on-device A/B win (same record/resolver, speed + video-start measured).

## Design

- **8-byte header**: version/type/flags, stream ID, 24-bit seq,
  cumulative ACK (16-bit), SACK bitmap (8 bits). Session identity comes
  from the DNS query name/client ID, not repeated per packet.
- **AEAD**: ChaCha20-Poly1305 (x/crypto), header as additional data,
  nonce derived from seq+direction (never transmitted). Total overhead
  24 B/packet vs ~53 B legacy (KCP 24 + smux 8 + Noise ~18 + clientID 3).
- **Piggyback ACK+SACK** on every frame; poll frames only when
  downstream data is expected.
- **Downstream XOR FEC**: 1 parity per 8 data packets, single-loss
  recovery without a retransmission RTT. No upstream FEC (queries too
  small).
- **Stream mux + priority scheduler**: high/normal/bulk queues, bulk
  guaranteed 1-in-8 slots; small flows don't queue behind downloads.
- **QPS pacing**: one token bucket for data+parity+poll, burst = qps/10,
  matching the carrier-cap lesson from the proven engine.

## Modelled gain (simulation, not device proof)

- Upstream payload/query: 92 → 121 B (+32%) at 145 B raw capacity.
- Downstream effective/query: ~566 → ~935 B (1.65x) at 1100 B TXT,
  assuming duplicate waste 1.85x → 1.15x with FEC.

## Next A/B steps

1. Phase 0 first: server `-kcp-fast-resend` one-instance A/B (owner
   approval) — may reach most of the gain without new transport risk.
2. Wire this package behind a separate subdomain + app option
   (default off, legacy fallback), SOCKS exit per stream.
3. On-device A/B: same record/resolver, 1x1 and 4x2, speed, video
   start time, poster load, battery/heat.
4. Win → opt-in rollout; lose → delete package, engine untouched.
