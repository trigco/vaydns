package mobile

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/client"
)

// Structured diagnostics for the app UI (per-resolver rows, Logs
// screen). The human status string stays backward-compatible; these
// gomobile-bindable accessors are the parseable source of truth:
//
//	Diagnostics() -> JSON, schema v1 (see diagSnapshot)
//	Logs()        -> newline-joined recent engine log lines
//
// Neither contains secrets: config (domain is not secret; the public
// key, any private key and credentials) is never logged or included.

type diagPipe struct {
	Name               string  `json:"name"` // resolver address as dialed, e.g. "8.8.8.8:53"
	Healthy            bool    `json:"healthy"`
	Reason             string  `json:"reason"` // "" | no-data | empty-responses | error-responses | truncated | stale | errors
	DownBps            float64 `json:"downBps"`
	UpPackets          uint64  `json:"upPackets"`
	DownPackets        uint64  `json:"downPackets"`
	Queries            uint64  `json:"queries"`
	PollQueries        uint64  `json:"pollQueries"`
	Responses          uint64  `json:"responses"`
	EmptyResponses     uint64  `json:"emptyResponses"`
	TruncatedResponses uint64  `json:"truncatedResponses"`
	ErrorResponses     uint64  `json:"errorResponses"`
	RespPayloadBytes   uint64  `json:"respPayloadBytes"`
	MaxResponseBytes   uint64  `json:"maxResponseBytes"`
}

type diagSession struct {
	Record        string   `json:"record"`    // uppercase, e.g. "TXT"
	Resolvers     []string `json:"resolvers"` // user-entered labels, primary first
	MTU           int      `json:"mtu"`       // current adaptive level
	LatencyMs     int64    `json:"latencyMs"` // EWMA connect latency, 0 = unknown
	ThroughputBps float64  `json:"throughputBps"`
	BytesUp       uint64   `json:"bytesUp"`
	BytesDown     uint64   `json:"bytesDown"`
	Attempts      int      `json:"attempts"`
	Errors        int      `json:"errors"`
	Retries       int      `json:"retries"`
	ActiveFlows   int      `json:"activeFlows"`
	// Smart telemetry (0 in legacy): where queries die on the
	// real path — sent vs received qps, retransmit share,
	// mean downstream payload per response.
	SentQps         float64    `json:"sentQps"`
	RecvQps         float64    `json:"recvQps"`
	QueriesSent     uint64     `json:"queriesSent"`
	ResponsesRecv   uint64     `json:"responsesRecv"`
	Retransmits     uint64     `json:"retransmits"`
	AvgPayloadBytes uint64     `json:"avgPayloadBytes"`
	Pipes           []diagPipe `json:"pipes"` // one per resolver transport
}

type diagDead struct {
	Combo     string `json:"combo"`
	Reason    string `json:"reason"`
	DeadForMs int64  `json:"deadForMs"`
}

type diagSnapshot struct {
	V        int           `json:"v"` // schema version, 1
	Sessions []diagSession `json:"sessions"`
	Dead     []diagDead    `json:"dead,omitempty"` // combos proven dead, cooling down / rotated away
}

func buildDiagnostics(list []sessionInfo, now time.Time) diagSnapshot {
	return buildDiagnosticsDead(list, nil, now)
}

func buildDiagnosticsDead(list []sessionInfo, dead []deadCombo, now time.Time) diagSnapshot {
	snap := diagSnapshot{V: 1, Sessions: []diagSession{}}
	for _, info := range list {
		ds := diagSession{
			Record: strings.ToUpper(info.combo.recordType),
			MTU:    info.mtu,
			Pipes:  []diagPipe{},
		}
		for _, r := range info.combo.resolverList() {
			ds.Resolvers = append(ds.Resolvers, r.label)
		}
		if info.stats != nil {
			s := info.stats.snapshot(now)
			ds.LatencyMs = s.connectLatency.Milliseconds()
			ds.ThroughputBps = s.throughputBps
			ds.BytesUp, ds.BytesDown = s.bytesUp, s.bytesDown
			ds.Attempts, ds.Errors, ds.Retries = s.attempts, s.errors, s.retries
			ds.ActiveFlows = s.activeFlows
		}
		if info.transportStats != nil {
			for _, t := range info.transportStats() {
				ds.Pipes = append(ds.Pipes, diagPipeFrom(t))
			}
		}
		// Total MUST equal the sum of the pipe rows the user sees:
		// session throughput (bytesDown delta sampler) and pipe
		// DownBps (EWMA) use different windows, so they disagreed
		// wildly at low rates (total 94 B/s vs pipes 241+708).
		// When pipes exist, total is their sum; the delta sampler
		// only fills in before pipe rates prime (all zero).
		if len(ds.Pipes) > 0 {
			sum := 0.0
			for _, pipe := range ds.Pipes {
				sum += pipe.DownBps
			}
			if sum > 0 {
				ds.ThroughputBps = sum
			} else if ds.ThroughputBps > 0 {
				share := ds.ThroughputBps / float64(len(ds.Pipes))
				for i := range ds.Pipes {
					ds.Pipes[i].DownBps = share
				}
			}
		}
		snap.Sessions = append(snap.Sessions, ds)
	}
	for _, d := range dead {
		snap.Dead = append(snap.Dead, diagDead{Combo: d.combo, Reason: d.reason, DeadForMs: now.Sub(d.at).Milliseconds()})
	}
	return snap
}

func diagPipeFrom(t client.TransportStat) diagPipe {
	return diagPipe{
		Name: t.Name, Healthy: t.Healthy, Reason: t.Reason,
		DownBps: t.DownBps, UpPackets: t.UpPackets, DownPackets: t.DownPackets,
		Queries: t.Queries, PollQueries: t.PollQueries,
		Responses: t.Responses, EmptyResponses: t.EmptyResponses,
		TruncatedResponses: t.TruncatedResponses,
		ErrorResponses:     t.ErrorResponses,
		RespPayloadBytes:   t.RespPayloadBytes,
		MaxResponseBytes:   t.MaxResponseBytes,
	}
}

// Diagnostics returns a JSON snapshot (schema v1) of live sessions and
// per-resolver pipes for the UI to render rows (resolver, record,
// speed, health, MTU, no-data/truncated reason). Safe to poll; returns
// {"v":1,"sessions":[]} when nothing is connected.
func Diagnostics() string {
	var list []sessionInfo
	var dead []deadCombo
	if lastPool != nil {
		list = lastPool.all()
		dead = lastPool.deadList()
	}
	snap := buildDiagnosticsDead(list, dead, time.Now())
	if sd := smartDiagSession(time.Now()); sd != nil {
		snap.Sessions = append(snap.Sessions, *sd)
	}
	if qd := quicDiagSession(time.Now()); qd != nil {
		snap.Sessions = append(snap.Sessions, *qd)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return `{"v":1,"sessions":[]}`
	}
	return string(b)
}

// --- engine log ring buffer (Logs screen) ---

const logRingCapacity = 500

type logRing struct {
	mu    sync.Mutex
	lines []string
}

func (r *logRing) add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line)
	if len(r.lines) > logRingCapacity {
		r.lines = append([]string(nil), r.lines[len(r.lines)-logRingCapacity:]...)
	}
}

func (r *logRing) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

var engineLogs = &logRing{}

type logRingHook struct{}

func (logRingHook) Levels() []log.Level { return log.AllLevels }

func (logRingHook) Fire(e *log.Entry) error {
	engineLogs.add(fmt.Sprintf("%s %s %s",
		e.Time.Format("15:04:05"), strings.ToUpper(e.Level.String()), e.Message))
	return nil
}

func init() {
	log.AddHook(logRingHook{})
}

// Logs returns the most recent engine log lines (oldest first,
// "HH:MM:SS LEVEL message"), capped at 500 lines. For the in-app
// Logs screen; contains no keys or credentials.
func Logs() string {
	return engineLogs.String()
}
