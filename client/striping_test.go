package client

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

type fakePacketConn struct {
	mu      sync.Mutex
	writes  int
	fail    bool
	closed  bool
	inbound chan []byte
	done    chan struct{}
	once    sync.Once
	stats   DNSStats
}

func (f *fakePacketConn) Stats() DNSStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats
}

func newFake() *fakePacketConn {
	return &fakePacketConn{inbound: make(chan []byte, 64), done: make(chan struct{})}
}
func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-f.inbound:
		return copy(p, b), turbotunnel.DummyAddr{}, nil
	case <-f.done:
		return 0, nil, net.ErrClosed
	}
}
func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	if f.fail {
		return 0, errors.New("dead transport")
	}
	f.writes++
	return len(p), nil
}
func (f *fakePacketConn) Close() error {
	f.once.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		close(f.done)
	})
	return nil
}
func (f *fakePacketConn) LocalAddr() net.Addr                { return turbotunnel.DummyAddr{} }
func (f *fakePacketConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (f *fakePacketConn) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

func makeMux(t *testing.T, fakes ...*fakePacketConn) *MuxPacketConn {
	t.Helper()
	var subs []StripeTransport
	for i, f := range fakes {
		subs = append(subs, StripeTransport{Name: string(rune('a' + i)), Conn: f, Addr: turbotunnel.DummyAddr{}})
	}
	m, err := NewMuxPacketConn(subs, 64, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func TestMuxColdStartDistributesEvenly(t *testing.T) {
	a, b := newFake(), newFake()
	m := makeMux(t, a, b)
	for i := 0; i < 200; i++ {
		if _, err := m.WriteTo([]byte("x"), turbotunnel.DummyAddr{}); err != nil {
			t.Fatal(err)
		}
	}
	if a.count() < 80 || b.count() < 80 {
		t.Errorf("cold distribution a=%d b=%d, want roughly even", a.count(), b.count())
	}
	stats := m.Stats()
	if stats[0].UpPackets+stats[1].UpPackets != 200 {
		t.Errorf("up packets total = %d, want 200", stats[0].UpPackets+stats[1].UpPackets)
	}
}

func TestMuxWeightsPreferFasterTransport(t *testing.T) {
	a, b := newFake(), newFake()
	m := makeMux(t, a, b)
	// Seed b as much faster downstream.
	m.subs[1].mu.Lock()
	m.subs[1].ewmaBps = 1024 * 1024
	m.subs[1].lastDown = time.Now()
	m.subs[1].mu.Unlock()
	m.subs[0].mu.Lock()
	m.subs[0].ewmaBps = 16 * 1024
	m.subs[0].lastDown = time.Now()
	m.subs[0].mu.Unlock()
	for i := 0; i < 400; i++ {
		m.WriteTo([]byte("x"), turbotunnel.DummyAddr{})
	}
	if b.count() <= a.count() {
		t.Errorf("faster transport should get more: a=%d b=%d", a.count(), b.count())
	}
	if a.count() == 0 {
		t.Errorf("slow transport starved completely")
	}
}

func TestMuxDeadTransportFailsOverAndIsSkipped(t *testing.T) {
	a, b := newFake(), newFake()
	a.fail = true
	m := makeMux(t, a, b)
	for i := 0; i < 100; i++ {
		if _, err := m.WriteTo([]byte("x"), turbotunnel.DummyAddr{}); err != nil {
			t.Fatalf("write %d failed despite live sibling: %v", i, err)
		}
	}
	if b.count() != 100 {
		t.Errorf("live transport got %d/100 packets", b.count())
	}
	if m.Stats()[0].Errors == 0 {
		t.Errorf("dead transport errors not counted")
	}
	if m.Stats()[0].Healthy {
		t.Errorf("dead transport should be unhealthy")
	}
}

func TestMuxMergeAndClose(t *testing.T) {
	a, b := newFake(), newFake()
	m := makeMux(t, a, b)
	a.inbound <- []byte("from-a")
	b.inbound <- []byte("from-b")
	buf := make([]byte, 64)
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		m.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := m.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		got[string(buf[:n])] = true
	}
	if !got["from-a"] || !got["from-b"] {
		t.Errorf("merged packets = %v", got)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := m.WriteTo([]byte("x"), turbotunnel.DummyAddr{}); err == nil {
		t.Errorf("write after close should fail")
	}
}

func TestSharedClientIDAndEDNS(t *testing.T) {
	domain, err := dns.ParseName("v.example.com")
	if err != nil {
		t.Fatal(err)
	}
	wc := turbotunnel.WireConfig{ClientIDSize: 2}
	id := turbotunnel.NewClientID(2)
	c1 := NewDNSPacketConnWithClientID(newFake(), turbotunnel.DummyAddr{}, domain, nil, 101, 0, wc, nil, dns.RRTypeTXT, 64, turbotunnel.QueueOverflowDrop, id)
	c2 := NewDNSPacketConnWithClientID(newFake(), turbotunnel.DummyAddr{}, domain, nil, 101, 0, wc, nil, dns.RRTypeTXT, 64, turbotunnel.QueueOverflowDrop, id)
	defer c1.Close()
	defer c2.Close()
	if c1.ClientID() != c2.ClientID() || c1.ClientID() != id {
		t.Errorf("ClientIDs differ: %v %v want %v", c1.ClientID(), c2.ClientID(), id)
	}
	c1.SetEDNSSize(1400)
	if got := c1.effectiveEDNSSize(); got != 1400 {
		t.Errorf("effectiveEDNSSize = %d, want 1400", got)
	}
	c1.SetEDNSSize(0)
	if got := c1.effectiveEDNSSize(); got != 4096 {
		t.Errorf("default effectiveEDNSSize = %d, want 4096", got)
	}
}

func TestClassifyDNSHealth(t *testing.T) {
	cases := []struct {
		name        string
		ds          DNSStats
		downPackets uint64
		siblingDown bool
		age         time.Duration
		lastDownAge time.Duration
		wantHealthy bool
		wantReason  string
	}{
		{"healthy flowing", DNSStats{Queries: 500, PollQueries: 100, Responses: 480, EmptyResponses: 50, RespPayloadBytes: 400000}, 300, true, time.Minute, 0, true, ""},
		{"grace period", DNSStats{Queries: 100, Responses: 90, EmptyResponses: 90}, 0, true, 2 * time.Second, -1, true, ""},
		{"no sibling proof", DNSStats{Queries: 500, Responses: 0}, 0, false, time.Minute, -1, true, ""},
		{"empty answers local resolver", DNSStats{Queries: 500, PollQueries: 100, Responses: 400, EmptyResponses: 400}, 0, true, time.Minute, -1, false, ReasonEmptyResponses},
		{"qtype filtered servfail", DNSStats{Queries: 500, PollQueries: 100, Responses: 0, ErrorResponses: 380}, 0, true, time.Minute, -1, false, ReasonErrorResponses},
		{"silent drop no-data", DNSStats{Queries: 500, PollQueries: 100, Responses: 3, EmptyResponses: 3}, 0, true, time.Minute, -1, false, ReasonNoData},
		{"truncated bulk", DNSStats{Queries: 500, PollQueries: 100, Responses: 400, EmptyResponses: 300, RespPayloadBytes: 5000, TruncatedResponses: 200}, 10, true, time.Minute, time.Second, false, ReasonTruncated},
		{"stray TC healthy", DNSStats{Queries: 500, Responses: 480, RespPayloadBytes: 400000, TruncatedResponses: 2}, 300, true, time.Minute, 0, true, ""},
		{"went stale", DNSStats{Queries: 500, PollQueries: 100, Responses: 480, RespPayloadBytes: 400000}, 300, true, time.Minute, 30 * time.Second, false, ReasonStale},
		{"never delivered stale window", DNSStats{Queries: 500, PollQueries: 100, Responses: 10, EmptyResponses: 5, RespPayloadBytes: 0}, 0, true, time.Minute, -1, false, ReasonNoData},
	}
	for _, tc := range cases {
		healthy, reason := classifyDNSHealth(tc.ds, tc.downPackets, tc.siblingDown, tc.age, tc.lastDownAge)
		if healthy != tc.wantHealthy || reason != tc.wantReason {
			t.Errorf("%s: got healthy=%v reason=%q, want %v %q",
				tc.name, healthy, reason, tc.wantHealthy, tc.wantReason)
		}
	}
}

// Regression: a transport that never delivered downstream kept full
// round-robin weight forever (stale check required a first packet),
// so a dead local resolver ate an equal share of striped packets.
func TestMuxNeverDownTransportDeprioritized(t *testing.T) {
	dead, live := newFake(), newFake()
	dead.stats = DNSStats{Queries: 500, PollQueries: 100, Responses: 400, EmptyResponses: 400}
	live.stats = DNSStats{Queries: 500, PollQueries: 100, Responses: 480, EmptyResponses: 50, RespPayloadBytes: 400000}
	m := makeMux(t, dead, live)
	for _, s := range m.subs {
		s.createdAt = time.Now().Add(-time.Minute)
	}
	m.subs[1].recordDown(1200, time.Now())

	stats := m.Stats()
	if stats[0].Healthy || stats[0].Reason != ReasonEmptyResponses {
		t.Errorf("dead transport stat = healthy %v reason %q, want empty-responses",
			stats[0].Healthy, stats[0].Reason)
	}
	if !stats[1].Healthy {
		t.Errorf("live transport unhealthy: %+v", stats[1])
	}
	for i := 0; i < 1000; i++ {
		if _, err := m.WriteTo([]byte("x"), turbotunnel.DummyAddr{}); err != nil {
			t.Fatal(err)
		}
	}
	if dead.count() > 50 {
		t.Errorf("dead local resolver got %d/1000 packets, want probe share only (<5%%)", dead.count())
	}
	if live.count() < 950 {
		t.Errorf("live transport got %d/1000 packets, want >95%%", live.count())
	}
}
