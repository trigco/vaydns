package client

import (
	"net"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// Compat KCP is stock dnstt SetNoDelay(0,0,0,1); legacy keeps the
// proven Nitrogen tuning (1,10,fastResend,1).
func TestKCPNoDelayParamsCompatVsLegacy(t *testing.T) {
	compat := &Tunnel{TunnelServer: TunnelServer{DnsttCompat: true}}
	nodelay, interval, resend, nc := compat.kcpNoDelayParams()
	if nodelay != 0 || interval != 0 || resend != 0 || nc != 1 {
		t.Errorf("compat SetNoDelay = (%d,%d,%d,%d), want stock (0,0,0,1)",
			nodelay, interval, resend, nc)
	}

	legacy := &Tunnel{}
	nodelay, interval, resend, nc = legacy.kcpNoDelayParams()
	if nodelay != 1 || interval != 10 || resend != 2 || nc != 1 {
		t.Errorf("legacy SetNoDelay = (%d,%d,%d,%d), want (1,10,2,1)",
			nodelay, interval, resend, nc)
	}

	legacyFast := &Tunnel{KCPFastResend: 4}
	if _, _, resend, _ := legacyFast.kcpNoDelayParams(); resend != 4 {
		t.Errorf("legacy fast-resend override = %d, want 4", resend)
	}
	// Compat ignores the legacy fast-resend knob entirely.
	compatFast := &Tunnel{
		TunnelServer:  TunnelServer{DnsttCompat: true},
		KCPFastResend: 4,
	}
	if _, _, resend, _ := compatFast.kcpNoDelayParams(); resend != 0 {
		t.Errorf("compat resend with legacy knob = %d, want 0 stock", resend)
	}
}

// stubPacketConn blocks ReadFrom until Close; enough to host a
// DNSPacketConn in tests.
type stubPacketConn struct{ done chan struct{} }

func (c *stubPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.done
	return 0, turbotunnel.DummyAddr{}, net.ErrClosed
}
func (c *stubPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *stubPacketConn) Close() error {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	return nil
}
func (c *stubPacketConn) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (c *stubPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *stubPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubPacketConn) SetWriteDeadline(time.Time) error { return nil }

// Failure diagnostics are read after ListenAndServe returns, when
// transports are already torn down: the counters must survive
// closeTransportLayers instead of reading all zero.
func TestStatsSurviveTransportTeardown(t *testing.T) {
	domain, err := dns.ParseName("ns.example.com")
	if err != nil {
		t.Fatal(err)
	}
	forged := &ForgedStats{Total: 40, NXDOMAIN: 30, SERVFAIL: 10}
	stub := &stubPacketConn{done: make(chan struct{})}
	dnsConn := NewDNSPacketConn(stub, turbotunnel.DummyAddr{}, domain, nil,
		253, 0, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true},
		forged, dns.RRTypeTXT, 16, turbotunnel.QueueOverflowDrop)
	dnsConn.responsesSeen.Store(12)
	dnsConn.noErrorResponses.Store(12)
	dnsConn.emptyResponses.Store(10)
	dnsConn.truncatedResponses.Store(3)
	dnsConn.maxResponseBytes.Store(1232)

	tunnel := &Tunnel{transports: []transportLayer{
		{resolverConn: stub, dnsConn: dnsConn, forgedStats: forged},
	}}
	tunnel.closeTransportLayers()

	if got := tunnel.ForgedStats(); got.Total != 40 || got.NXDOMAIN != 30 || got.SERVFAIL != 10 {
		t.Errorf("ForgedStats after teardown = %+v, want total=40 nxdomain=30 servfail=10", got)
	}
	got := tunnel.ResponseStats()
	if got.Responses != 12 || got.NoErrorResponses != 12 || got.EmptyResponses != 10 ||
		got.TruncatedResponses != 3 || got.MaxResponseBytes != 1232 {
		t.Errorf("ResponseStats after teardown = %+v, want 12/12/10/3/1232", got)
	}
}
