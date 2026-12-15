package client

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"testing"
	"time"
)

// Live striping benchmark through the production Tunnel path.
// Skipped unless VAYDNS_LIVE_BENCH=1. Uses 1.1.1.1/9.9.9.9 (Google
// resolvers rate-limit the VPS source IP). Modest sizes only.
func TestLiveStripingBenchmark(t *testing.T) {
	if os.Getenv("VAYDNS_LIVE_BENCH") != "1" {
		t.Skip("set VAYDNS_LIVE_BENCH=1")
	}
	const nbytes = 2_000_000
	run := func(resolvers []string) (float64, []TransportStat) {
		server, err := NewTunnelServer("v.nitrogen.bond", "66202ea88608386a234708d20d3d265ac54598b4e1131d87131028036b54fe39")
		if err != nil {
			t.Fatal(err)
		}
		server.RecordType = "txt"
		mk := func(addr string) Resolver {
			r, err := NewResolver(ResolverTypeUDP, addr+":53")
			if err != nil {
				t.Fatal(err)
			}
			r.UDPWorkers = 100 / len(resolvers)
			if r.UDPWorkers < 25 {
				r.UDPWorkers = 25
			}
			return r
		}
		tunnel, err := NewTunnel(mk(resolvers[0]), server)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range resolvers[1:] {
			tunnel.ExtraResolvers = append(tunnel.ExtraResolvers, mk(a))
		}
		tunnel.PacketQueueSize = 2048
		tunnel.KCPWindowSize = 1024
		tunnel.EDNSSize = 1400
		tunnel.MaxMTU = 1200
		tunnel.KeepAlive = time.Second
		tunnel.IdleTimeout = 60 * time.Second
		tunnel.HandshakeTimeout = 30 * time.Second
		defer tunnel.Close()
		if err := tunnel.InitiateResolverConnection(); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateDNSPacketConn(server.Addr); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateKCPConn(0); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateNoiseChannel(); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateSmuxSession(); err != nil {
			t.Fatal(err)
		}
		stream, err := tunnel.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		// SOCKS5 CONNECT to speed.cloudflare.com:80 via microsocks upstream.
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
		got, err := io.CopyN(io.Discard, br, nbytes)
		dur := time.Since(start)
		if err != nil && got < nbytes {
			t.Fatalf("download %d/%d: %v", got, nbytes, err)
		}
		return float64(got) / dur.Seconds() / 1000, tunnel.TransportStats()
	}
	median := func(xs []float64) float64 {
		sort.Float64s(xs)
		return xs[len(xs)/2]
	}
	var single, striped []float64
	var lastStats []TransportStat
	for i := 0; i < 3; i++ {
		kbps, _ := run([]string{"1.1.1.1"})
		single = append(single, kbps)
		t.Logf("single run %d: %.0f KB/s", i, kbps)
	}
	for i := 0; i < 3; i++ {
		kbps, stats := run([]string{"1.1.1.1", "9.9.9.9"})
		striped = append(striped, kbps)
		lastStats = stats
		t.Logf("striped run %d: %.0f KB/s stats=%+v", i, kbps, stats)
	}
	t.Logf("MEDIAN single=%.0f KB/s striped=%.0f KB/s ratio=%.2fx", median(single), median(striped), median(striped)/median(single))
	for _, s := range lastStats {
		t.Logf("transport %s up=%dB down=%dB errors=%d healthy=%v", s.Name, s.UpBytes, s.DownBytes, s.Errors, s.Healthy)
	}
}
