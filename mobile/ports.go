package mobile

// Unified local SOCKS port map (Option A). One app-facing endpoint, one
// distinct combo relay; nothing else may squat these:
//
//	127.0.0.1:1080  AppSocksAddr     app-facing SOCKS5. Whichever engine
//	                                 is active owns it: the DNS tunnel
//	                                 listener (Start) OR the generated
//	                                 Xray SOCKS inbound (StartXray).
//	                                 tun2socks (StartTun), hotspot sharing
//	                                 and speed counters always target
//	                                 1080, so engines are interchangeable.
//	                                 Only one engine runs at a time.
//	127.0.0.1:1082  ComboRelayAddr   combo relay SOCKS (combo.go), ONLY
//	                                 in comboVia:"relay" mode, where the
//	                                 generated Xray config chains the
//	                                 proxy outbound through it via
//	                                 sockopt.dialerProxy. The default
//	                                 comboVia:"predialer" mode installs
//	                                 a UseAlternativeSystemDialer pre-
//	                                 dialer instead and opens NO relay
//	                                 listener at all.
//
// TUN DNS needs no port here: Xray profiles route inbound :53 to a
// generated dns outbound whose client queries DNS-over-TCP through
// the proxy outbound (xray.go) — no local DNS listener at all.
//
//	127.0.0.1:1083  DnsFwdAddr      local DNS forwarder (dnsfwd.go),
//	                                 ONLY while an Xray profile with
//	                                 dnsMode=proxy runs: generated
//	                                 routing sends inbound UDP :53 to
//	                                 a socks outbound here, and it
//	                                 relays as DNS-over-TCP through
//	                                 the app SOCKS/proxy outbound.
//
// 1081 is deliberately not a local listener: it is the bond server port
// on the VPS, reached through a DNS session's SOCKS upstream (bond.go).
const (
	AppSocksPort   = 1080
	AppSocksAddr   = "127.0.0.1:1080"
	ComboRelayPort = 1082
	ComboRelayAddr = "127.0.0.1:1082"
	DnsFwdPort     = 1083
	DnsFwdAddr     = "127.0.0.1:1083"
)
