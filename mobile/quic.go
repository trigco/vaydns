package mobile

import (
	"context"
	"fmt"
	log "github.com/sirupsen/logrus"
	"net"
	"strings"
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
		Workers:   128,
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
	report(cb, StateConnected,
		fmt.Sprintf("Connected · QUIC · 1 session(s): %s via %s", record, label),
		strings.ToLower(record))
	go func() {
		var prevSent, prevRecv int64
		prevAt := time.Now()
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			sent, recv, errs := client.Stats()
			dt := time.Since(prevAt).Seconds()
			log.Infof("quic telemetry sentQps=%.0f recvQps=%.0f errors=%d",
				float64(sent-prevSent)/dt, float64(recv-prevRecv)/dt, errs)
			prevSent, prevRecv, prevAt = sent, recv, time.Now()
		}
	}()
	go quictransport.ServeSOCKS(ln, conn)
	<-ctx.Done()
	conn.CloseWithError(0, "stop")
	return nil
}
