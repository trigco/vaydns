package smarttransport

// Overhead comparison against the current KCP+smux+Noise stack, using
// the header sizes measured from the existing code:
//
//	KCP header 24B + smux frame 8B + Noise length/tag ~18B + clientID 3B
//	= ~53B per packet, plus separate ACK/poll queries.
//
// Smart transport: 8B header + 16B Poly1305 tag = 24B, ACK piggybacked,
// downstream FEC parity 1 per 8 packets amortised.
const LegacyOverhead = 53

// PayloadPerQuery returns usable payload bytes for a raw capacity
// (e.g. ~145B upstream after base32 + domain, ~1100B downstream TXT).
func PayloadPerQuery(capacity, overhead int) int {
	if capacity <= overhead {
		return 0
	}
	return capacity - overhead
}

// EffectiveDownstream models goodput after loss handling: legacy pays
// the measured ~1.85x duplicate/retransmission waste; smart transport
// pays FEC parity (1/8) plus residual retransmissions for double loss.
func EffectiveDownstream(capacity int, legacy bool) float64 {
	if legacy {
		return float64(PayloadPerQuery(capacity, LegacyOverhead)) / 1.85
	}
	return float64(PayloadPerQuery(capacity, Overhead)) / 1.15
}
