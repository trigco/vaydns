package client

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// Live efficiency benchmark: bytes-per-query per tuning lever.
// Skipped unless VAYDNS_EFF_BENCH=1. Small transfers, interleaved
// rounds, 1.1.1.1/9.9.9.9 only (Google rate-limits VPS/VM source IPs).
// VAYDNS_EFF_BYTES (default 750000), VAYDNS_EFF_ROUNDS (default 2),
// VAYDNS_EFF_ONLY=comma,of,variant,names to subset.
type effVariant struct {
	name      string
	resolvers []string
	workers   int // per transport
	fastRes   int
	sharedRPS float64
	perRPS    float64
	edns      int
	qnameLen  int
	window    int
	transport ResolverType
	addr      string // override resolver addr (doh/dot/tcp)
}

func TestLiveEfficiencyBenchmark(t *testing.T) {
	if os.Getenv("VAYDNS_EFF_BENCH") != "1" {
		t.Skip("set VAYDNS_EFF_BENCH=1")
	}
	nbytes := 750_000
	if v := os.Getenv("VAYDNS_EFF_BYTES"); v != "" {
		nbytes, _ = strconv.Atoi(v)
	}
	rounds := 2
	if v := os.Getenv("VAYDNS_EFF_ROUNDS"); v != "" {
		rounds, _ = strconv.Atoi(v)
	}
	both := []string{"1.1.1.1", "9.9.9.9"}
	four := []string{"1.1.1.1", "9.9.9.9", "1.0.0.1", "149.112.112.112"}
	one := []string{"1.1.1.1"}
	variants := []effVariant{
		{name: "single-base", resolvers: one, workers: 100},
		{name: "striped-base", resolvers: both, workers: 50},
		{name: "striped-fr4", resolvers: both, workers: 50, fastRes: 4},
		{name: "striped-shared800", resolvers: both, workers: 50, sharedRPS: 800},
		{name: "striped-shared400", resolvers: both, workers: 50, sharedRPS: 400},
		{name: "striped-w25", resolvers: both, workers: 25},
		{name: "single-rps800", resolvers: one, workers: 100, perRPS: 800},
		{name: "striped-qname253", resolvers: both, workers: 50, qnameLen: 253},
		{name: "striped-win256", resolvers: both, workers: 50, window: 256},
		{name: "striped-edns1232", resolvers: both, workers: 50, edns: 1232},
		{name: "striped4-base", resolvers: four, workers: 25},
		{name: "striped4-shared800", resolvers: four, workers: 25, sharedRPS: 800},
		{name: "striped4-w10", resolvers: four, workers: 10},
		{name: "striped4-fr4", resolvers: four, workers: 25, fastRes: 4},
		{name: "single-w25", resolvers: one, workers: 25},
		{name: "striped-shared1200", resolvers: both, workers: 50, sharedRPS: 1200},
		{name: "striped-shared1600", resolvers: both, workers: 50, sharedRPS: 1600},
		{name: "single-shared1200", resolvers: one, workers: 100, sharedRPS: 1200},
		{name: "single-tcp", resolvers: one, workers: 100, transport: ResolverTypeTCP},
		{name: "single-dot", resolvers: one, workers: 100, transport: ResolverTypeDOT, addr: "1.1.1.1:853"},
		{name: "single-doh", resolvers: one, workers: 100, transport: ResolverTypeDOH, addr: "https://1.1.1.1/dns-query"},
	}
	if only := os.Getenv("VAYDNS_EFF_ONLY"); only != "" {
		want := map[string]bool{}
		for _, n := range strings.Split(only, ",") {
			want[n] = true
		}
		var filtered []effVariant
		for _, v := range variants {
			if want[v.name] {
				filtered = append(filtered, v)
			}
		}
		variants = filtered
	}

	type result struct {
		kbps, qps, bytesPerQuery, payloadPerResp, pollFrac, emptyFrac float64
		repeatSegs, retransSegs                                       uint64
		queries                                                       uint64
	}
	run := func(v effVariant) result {
		server, err := NewTunnelServer("v.nitrogen.bond", "66202ea88608386a234708d20d3d265ac54598b4e1131d87131028036b54fe39")
		if err != nil {
			t.Fatal(err)
		}
		server.RecordType = "txt"
		server.RPS = v.perRPS
		if v.qnameLen > 0 {
			server.MaxQnameLen = v.qnameLen
		}
		mk := func(addr string) Resolver {
			rt := v.transport
			if rt == "" {
				rt = ResolverTypeUDP
			}
			a := addr + ":53"
			if v.addr != "" {
				a = v.addr
			}
			r, err := NewResolver(rt, a)
			if err != nil {
				t.Fatal(err)
			}
			r.UDPWorkers = v.workers
			return r
		}
		tunnel, err := NewTunnel(mk(v.resolvers[0]), server)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range v.resolvers[1:] {
			tunnel.ExtraResolvers = append(tunnel.ExtraResolvers, mk(a))
		}
		tunnel.PacketQueueSize = 2048
		tunnel.KCPWindowSize = 1024
		if v.window > 0 {
			tunnel.KCPWindowSize = v.window
		}
		tunnel.EDNSSize = 1400
		if v.edns > 0 {
			tunnel.EDNSSize = v.edns
		}
		tunnel.MaxMTU = 1200
		tunnel.KCPFastResend = v.fastRes
		tunnel.SharedRPS = v.sharedRPS
		tunnel.KeepAlive = time.Second
		tunnel.IdleTimeout = 60 * time.Second
		tunnel.HandshakeTimeout = 30 * time.Second
		defer tunnel.Close()
		for _, step := range []func() error{
			tunnel.InitiateResolverConnection,
			func() error { return tunnel.InitiateDNSPacketConn(server.Addr) },
			func() error { return tunnel.InitiateKCPConn(0) },
			tunnel.InitiateNoiseChannel,
			tunnel.InitiateSmuxSession,
		} {
			if err := step(); err != nil {
				t.Fatalf("%s: %v", v.name, err)
			}
		}
		stream, err := tunnel.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		stream.SetDeadline(time.Now().Add(120 * time.Second))
		host := "speed.cloudflare.com"
		stream.Write([]byte{0x05, 0x01, 0x00})
		resp := make([]byte, 2)
		if _, err := io.ReadFull(stream, resp); err != nil {
			t.Fatal(err)
		}
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, host...)
		req = append(req, 0, 80)
		stream.Write(req)
		head := make([]byte, 4)
		if _, err := io.ReadFull(stream, head); err != nil || head[1] != 0 {
			t.Fatalf("socks connect head=%v err=%v", head, err)
		}
		switch head[3] {
		case 0x01:
			io.CopyN(io.Discard, stream, 6)
		case 0x03:
			l := make([]byte, 1)
			io.ReadFull(stream, l)
			io.CopyN(io.Discard, stream, int64(l[0])+2)
		case 0x04:
			io.CopyN(io.Discard, stream, 18)
		}
		snap := func() (q, poll, respN, empty, payload uint64) {
			for _, s := range tunnel.TransportStats() {
				q += s.Queries
				poll += s.PollQueries
				respN += s.Responses
				empty += s.EmptyResponses
				payload += s.RespPayloadBytes
			}
			return
		}
		q0, poll0, resp0, empty0, pay0 := snap()
		repeat0, retrans0 := kcp.DefaultSnmp.RepeatSegs, kcp.DefaultSnmp.RetransSegs
		start := time.Now()
		fmt.Fprintf(stream, "GET /__down?bytes=%d HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", nbytes, host)
		br := bufio.NewReaderSize(stream, 64*1024)
		if _, err := br.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		got, err := io.CopyN(io.Discard, br, int64(nbytes))
		dur := time.Since(start)
		if err != nil && got < int64(nbytes) {
			t.Fatalf("%s download %d/%d: %v", v.name, got, nbytes, err)
		}
		// Let in-flight responses land before snapshotting counters.
		time.Sleep(300 * time.Millisecond)
		q1, poll1, resp1, empty1, pay1 := snap()
		queries := q1 - q0
		resps := resp1 - resp0
		r := result{
			kbps:        float64(got) / dur.Seconds() / 1000,
			queries:     queries,
			repeatSegs:  kcp.DefaultSnmp.RepeatSegs - repeat0,
			retransSegs: kcp.DefaultSnmp.RetransSegs - retrans0,
		}
		if dur.Seconds() > 0 {
			r.qps = float64(queries) / dur.Seconds()
		}
		if queries > 0 {
			r.bytesPerQuery = float64(got) / float64(queries)
			r.pollFrac = float64(poll1-poll0) / float64(queries)
		}
		if resps > 0 {
			r.payloadPerResp = float64(pay1-pay0) / float64(resps)
			r.emptyFrac = float64(empty1-empty0) / float64(resps)
		}
		_ = pay0
		return r
	}

	results := map[string][]result{}
	for round := 0; round < rounds; round++ {
		// Rotate order each round to spread rate-limit degradation.
		for i := range variants {
			v := variants[(i+round)%len(variants)]
			r := run(v)
			results[v.name] = append(results[v.name], r)
			t.Logf("round %d %-18s %6.0f KB/s qps=%5.0f B/query=%5.0f payload/resp=%5.0f poll=%.2f empty=%.2f repeatSegs=%d retransSegs=%d queries=%d",
				round, v.name, r.kbps, r.qps, r.bytesPerQuery, r.payloadPerResp, r.pollFrac, r.emptyFrac, r.repeatSegs, r.retransSegs, r.queries)
			time.Sleep(2 * time.Second)
		}
	}
	median := func(xs []float64) float64 {
		sort.Float64s(xs)
		return xs[len(xs)/2]
	}
	for _, v := range variants {
		rs := results[v.name]
		var kb, bpq, qps []float64
		for _, r := range rs {
			kb = append(kb, r.kbps)
			bpq = append(bpq, r.bytesPerQuery)
			qps = append(qps, r.qps)
		}
		t.Logf("MEDIAN %-18s %6.0f KB/s qps=%5.0f B/query=%5.0f", v.name, median(kb), median(qps), median(bpq))
	}
}
