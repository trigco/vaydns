package mobile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
)

func TestDiagnosticsJSONSchema(t *testing.T) {
	c := combo{recordType: "txt", resolver: resolverEntry{label: "192.168.1.1"},
		resolvers: []resolverEntry{{label: "192.168.1.1"}, {label: "8.8.8.8"}}}
	st := &pipeStats{}
	st.recordConnect(120 * time.Millisecond)
	info := sessionInfo{combo: c, mtu: 1000, stats: st,
		transportStats: func() []client.TransportStat {
			return []client.TransportStat{
				{Name: "192.168.1.1:53", Healthy: false, Reason: client.ReasonTruncated,
					Queries: 340, PollQueries: 40, Responses: 300, EmptyResponses: 210,
					TruncatedResponses: 90, MaxResponseBytes: 512},
				{Name: "8.8.8.8:53", Healthy: true, DownBps: 122880,
					Queries: 500, Responses: 480, RespPayloadBytes: 400000, MaxResponseBytes: 1232},
			}
		}}
	snap := buildDiagnostics([]sessionInfo{info}, time.Now())
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var round diagSnapshot
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatal(err)
	}
	if round.V != 1 || len(round.Sessions) != 1 {
		t.Fatalf("snapshot = %+v", round)
	}
	s := round.Sessions[0]
	if s.Record != "TXT" || s.MTU != 1000 || s.LatencyMs != 120 ||
		len(s.Resolvers) != 2 || len(s.Pipes) != 2 {
		t.Errorf("session = %+v", s)
	}
	if s.Pipes[0].Healthy || s.Pipes[0].Reason != "truncated" ||
		s.Pipes[0].TruncatedResponses != 90 || s.Pipes[0].MaxResponseBytes != 512 {
		t.Errorf("local pipe = %+v", s.Pipes[0])
	}
	if !s.Pipes[1].Healthy || s.Pipes[1].Reason != "" {
		t.Errorf("public pipe = %+v", s.Pipes[1])
	}
	// Empty state is valid JSON with an empty (non-null) sessions array.
	if got := Diagnostics(); !strings.Contains(got, `"sessions":`) {
		t.Errorf("Diagnostics() = %q", got)
	}
}

func TestLogRingCapAndFormat(t *testing.T) {
	r := &logRing{}
	for i := 0; i < logRingCapacity+10; i++ {
		r.add("line")
	}
	if n := len(strings.Split(r.String(), "\n")); n != logRingCapacity {
		t.Errorf("ring lines = %d, want %d", n, logRingCapacity)
	}
}
