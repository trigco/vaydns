package smarttransport

import "sync/atomic"

// Telemetry counters (owner plan 2026-12-17): harness showed
// ~462 KB/s but device ~1 Mbps, so measure where queries die on
// the real path instead of guessing:
//
//	sent qps << pacer     -> polling starves the downstream clock
//	server recv << sent   -> resolver/carrier drops queries
//	client recv << server -> big answers dropped/truncated en route
//	avg payload < ~500B   -> EDNS/encoding waste per query
//	retransmit share high -> loss eating the qps budget
type Telemetry struct {
	QueriesSent   int64 // client: DNS queries written
	ResponsesRecv int64 // client: DNS responses parsed
	RespBytes     int64 // client: decoded downstream payload bytes
	QueryErrors   int64 // client: timeouts/write errors
	Retransmits   int64 // endpoint fast+RTO retransmits
	ServerQueries int64 // server: queries received (HandleQuery)
	ServerResp    int64 // server: responses sent
	ServerBytes   int64 // server: downstream payload bytes packed
}

// AvgPayload is mean downstream payload bytes per response.
func (t Telemetry) AvgPayload() int64 {
	if t.ResponsesRecv > 0 {
		return t.RespBytes / t.ResponsesRecv
	}
	if t.ServerResp > 0 {
		return t.ServerBytes / t.ServerResp
	}
	return 0
}

type teleCounters struct {
	sent, recv, respBytes, errs atomic.Int64
}

func (c *DNSClient) Telemetry() Telemetry {
	return Telemetry{
		QueriesSent:   c.tele.sent.Load(),
		ResponsesRecv: c.tele.recv.Load(),
		RespBytes:     c.tele.respBytes.Load(),
		QueryErrors:   c.tele.errs.Load(),
		Retransmits:   c.ep.Retransmits(),
	}
}

func (s *DNSServer) Telemetry() Telemetry {
	t := Telemetry{
		ServerQueries: s.tele.sent.Load(),
		ServerResp:    s.tele.recv.Load(),
		ServerBytes:   s.tele.respBytes.Load(),
	}
	s.mu.Lock()
	for _, sess := range s.sessions {
		t.Retransmits += sess.ep.Retransmits()
	}
	s.mu.Unlock()
	return t
}

// WindowAvgPayload is mean downstream payload per response since
// prev (cumulative AvgPayload is diluted by idle ACK-only phase
// and hid the real device payload for minutes).
func (t Telemetry) WindowAvgPayload(prev Telemetry) int64 {
	if d := t.ResponsesRecv - prev.ResponsesRecv; d > 0 {
		return (t.RespBytes - prev.RespBytes) / d
	}
	if d := t.ServerResp - prev.ServerResp; d > 0 {
		return (t.ServerBytes - prev.ServerBytes) / d
	}
	return 0
}
