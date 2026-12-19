package mobile

import (
	"context"
	"fmt"
	log "github.com/sirupsen/logrus"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/net2share/vaydns/quictransport"
)

// QUIC transport (experimental): quic-go over DNS fragments with
// Reed-Solomon FEC + NACK retransmit, TXT/NULL records, profile key
// auth. Domain: first label replaced with "quic" (v.* -> quic.*),
// same convention as Smart. Failure falls back to legacy in run().
func quicDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 3 {
		return "quic." + domain
	}
	parts[0] = "quic"
	return strings.Join(parts, ".")
}

// quicWorkers: manual DNS workers override the proven 128.
func quicWorkers(cfg config) int {
	if cfg.dnsWorkers > 0 {
		return cfg.dnsWorkers
	}
	return 128
}

func runQUIC(ctx context.Context, cfg config, cb Callback) error {
	record := strings.ToUpper(cfg.smartRecord)
	if record != "NULL" {
		record = "TXT"
	}
	ln, err := net.Listen("tcp", cfg.socksAddr)
	if err != nil {
		return fmt.Errorf("quic socks listen: %w", err)
	}
	defer ln.Close()
	resolverAddrs := make([]string, 0, len(cfg.resolvers))
	resolverLabels := make([]string, 0, len(cfg.resolvers))
	for _, r := range cfg.resolvers {
		resolverAddrs = append(resolverAddrs, r.addr)
		resolverLabels = append(resolverLabels, r.label)
	}
	label := strings.Join(resolverLabels, ", ")
	report(cb, StateConnecting,
		fmt.Sprintf("Connecting QUIC transport (%s via %s)…", record, label),
		strings.ToLower(record))
	client, err := quictransport.NewClient(quictransport.ClientConfig{
		Domain:    quicDomain(cfg.domain),
		Record:    record,
		Resolvers: resolverAddrs,
		QPS:       1000,
		Workers:   quicWorkers(cfg),
	})
	if err != nil {
		return err
	}
	defer client.Close()
	dialCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	conn, err := quictransport.Dial(dialCtx, client.PC, quictransport.Addr("server"))
	if err == nil {
		err = quictransport.Authenticate(dialCtx, conn, cfg.publicKey)
	}
	cancel()
	if err != nil {
		return fmt.Errorf("quic connect: %w", err)
	}
	stats := &quictransport.SocksStats{}
	setQuicDiag(record, label, client, stats)
	defer clearQuicDiag()
	report(cb, StateConnected,
		fmt.Sprintf("Connected · QUIC · 1 session(s): %s via %s", record, label),
		strings.ToLower(record))
	go func() {
		var prevSent, prevRecv, prevPayload, prevErrs int64
		prevAt := time.Now()
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			sent, recv, errs := client.Stats()
			payload, polls := client.PayloadStats()
			dt := time.Since(prevAt).Seconds()
			avg := int64(0)
			if recv > prevRecv {
				avg = (payload - prevPayload) / (recv - prevRecv)
			}
			log.Infof("quic telemetry sentQps=%.0f recvQps=%.0f avgPayload=%dB polls=%d errors=%d streams=%d active=%d dns=%d up=%dB down=%dB",
				float64(sent-prevSent)/dt, float64(recv-prevRecv)/dt, avg, polls,
				errs-prevErrs, stats.Streams.Load(), stats.ActiveStreams.Load(),
				stats.DNSQueries.Load(), stats.BytesUp.Load(), stats.BytesDown.Load())
			prevSent, prevRecv, prevPayload, prevErrs, prevAt = sent, recv, payload, errs, time.Now()
		}
	}()
	go quictransport.ServeSOCKSWithStats(ln, conn, stats)
	<-ctx.Done()
	conn.CloseWithError(0, "stop")
	return nil
}

// quicDiag feeds Diagnostics() in QUIC mode. v0.8.45 never set it,
// so DOWN/UP showed dashes even though the session was up.
type quicDiagState struct {
	record   string
	resolver string
	client   *quictransport.Client
	stats    *quictransport.SocksStats
	mu       sync.Mutex
	lastDown int64
	lastAt   time.Time
	bps      float64
	prevSent int64
	prevRecv int64
	prevPay  int64
	sentQps  float64
	recvQps  float64
	avgPay   int64
}

var (
	quicDiagMu sync.Mutex
	quicDiag   *quicDiagState
)

func setQuicDiag(record, resolver string, client *quictransport.Client, stats *quictransport.SocksStats) {
	quicDiagMu.Lock()
	quicDiag = &quicDiagState{record: record, resolver: resolver, client: client, stats: stats, lastAt: time.Now()}
	quicDiagMu.Unlock()
}

func clearQuicDiag() {
	quicDiagMu.Lock()
	quicDiag = nil
	quicDiagMu.Unlock()
}

func quicDiagSession(now time.Time) *diagSession {
	quicDiagMu.Lock()
	st := quicDiag
	quicDiagMu.Unlock()
	if st == nil {
		return nil
	}
	up := st.stats.BytesUp.Load()
	down := st.stats.BytesDown.Load()
	sent, recv, _ := st.client.Stats()
	payload, _ := st.client.PayloadStats()
	st.mu.Lock()
	if dt := now.Sub(st.lastAt).Seconds(); dt >= 0.5 {
		st.bps = float64(down-st.lastDown) / dt
		st.sentQps = float64(sent-st.prevSent) / dt
		st.recvQps = float64(recv-st.prevRecv) / dt
		if recv > st.prevRecv {
			st.avgPay = (payload - st.prevPay) / (recv - st.prevRecv)
		}
		st.prevSent, st.prevRecv, st.prevPay = sent, recv, payload
		st.lastDown = down
		st.lastAt = now
	}
	bps, sentQps, recvQps, avgPay := st.bps, st.sentQps, st.recvQps, st.avgPay
	st.mu.Unlock()
	return &diagSession{
		Record:          strings.ToUpper(st.record),
		Resolvers:       []string{st.resolver},
		ThroughputBps:   bps,
		BytesUp:         uint64(up),
		BytesDown:       uint64(down),
		ActiveFlows:     int(st.stats.ActiveStreams.Load()),
		SentQps:         sentQps,
		RecvQps:         recvQps,
		QueriesSent:     uint64(sent),
		ResponsesRecv:   uint64(recv),
		AvgPayloadBytes: uint64(avgPay),
		Pipes: []diagPipe{{
			Name:    st.resolver,
			Healthy: true,
			DownBps: bps,
		}},
	}
}
