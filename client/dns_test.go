package client

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

func allPackets(buf []byte) ([][]byte, error) {
	var packets [][]byte
	r := bytes.NewReader(buf)
	for {
		p, err := nextPacket(r)
		if err != nil {
			return packets, err
		}
		packets = append(packets, p)
	}
}

func packetsEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestNextPacket(t *testing.T) {
	for _, test := range []struct {
		input   string
		packets [][]byte
		err     error
	}{
		{"", [][]byte{}, io.EOF},
		{"\x00", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x00", [][]byte{{}}, io.EOF},
		{"\x00\x00\x00", [][]byte{{}}, io.ErrUnexpectedEOF},
		{"\x00\x01", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x05hello\x00\x05world", [][]byte{[]byte("hello"), []byte("world")}, io.EOF},
	} {
		packets, err := allPackets([]byte(test.input))
		if !packetsEqual(packets, test.packets) || err != test.err {
			t.Errorf("%x\nreturned %x %v\nexpected %x %v",
				test.input, packets, err, test.packets, test.err)
		}
	}
}

// computeQueryNameLen calculates the total length of a DNS query name
// given encoded data length and domain labels.
func computeQueryNameLen(encodedLen int, domain dns.Name) int {
	const labelLen = 63
	numLabels := (encodedLen + labelLen - 1) / labelLen
	if numLabels == 0 {
		numLabels = 1
	}
	queryNameLen := encodedLen + (numLabels - 1) // encoded data + separator dots
	for _, label := range domain {
		queryNameLen += 1 + len(label)
	}
	return queryNameLen
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(100) // 100 rps
	if rl == nil {
		t.Fatal("expected non-nil rate limiter")
	}

	// Burst capacity is rate/10 = 10 tokens: first 10 are instant,
	// the next 40 refill at 100/s and take ~400ms. (Previously
	// capacity == rate let short transfers flood at full burst.)
	start := time.Now()
	for i := 0; i < 10; i++ {
		rl.Wait()
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("initial burst of 10 at 100 rps took %v, expected < 100ms", elapsed)
	}
	start = time.Now()
	for i := 0; i < 40; i++ {
		rl.Wait()
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Errorf("40 tokens at 100 rps took %v, expected >= ~400ms (pacing must engage)", elapsed)
	}
}

func TestRateLimiterNil(t *testing.T) {
	// NewRateLimiter returns nil for invalid values
	if NewRateLimiter(0) != nil {
		t.Error("expected nil for rps=0")
	}
	if NewRateLimiter(-5) != nil {
		t.Error("expected nil for negative rps")
	}

	// nil Wait() should not panic
	var rl *RateLimiter
	rl.Wait() // should be a no-op
}

func TestLabelConstraints(t *testing.T) {
	const labelLen = 63
	testCases := []struct {
		maxQnameLen  int
		maxNumLabels int
		domainStr    string
	}{
		{0, 1, "d.example.org"},
		{0, 0, "t.example.com"},
		{200, 2, "short.io"},
	}

	for _, tc := range testCases {
		domain, err := dns.ParseName(tc.domainStr)
		if err != nil {
			t.Fatalf("failed to parse domain %q: %v", tc.domainStr, err)
		}

		maxEncoded := labelLen * 4
		if tc.maxNumLabels > 0 {
			maxEncoded = tc.maxNumLabels * labelLen
		}

		queryNameLen := computeQueryNameLen(maxEncoded, domain)

		actualLabels := (maxEncoded + labelLen - 1) / labelLen
		if tc.maxNumLabels > 0 && actualLabels > tc.maxNumLabels {
			t.Errorf("maxQnameLen=%d maxNumLabels=%d: produced %d labels, expected max %d",
				tc.maxQnameLen, tc.maxNumLabels, actualLabels, tc.maxNumLabels)
		}

		t.Logf("maxQnameLen=%d maxNumLabels=%d domain=%s: maxEncoded=%d queryNameLen=%d",
			tc.maxQnameLen, tc.maxNumLabels, tc.domainStr, maxEncoded, queryNameLen)
	}
}

// A local resolver that truncates large answers returns TC=1 with the
// answer stripped: counted as truncated + empty, never as payload.
func TestRecvLoopCountsTruncatedAndErrorResponses(t *testing.T) {
	domain, err := dns.ParseName("v.example.com")
	if err != nil {
		t.Fatal(err)
	}
	transport := newFake()
	c := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, domain, nil, 101, 0,
		turbotunnel.WireConfig{ClientIDSize: 2}, nil, dns.RRTypeTXT, 64, turbotunnel.QueueOverflowDrop)
	defer c.Close()

	mk := func(flags uint16, withAnswer bool) []byte {
		m := &dns.Message{ID: 1, Flags: flags,
			Question: []dns.Question{{Name: domain, Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
		if withAnswer {
			// Length-prefixed packet: one 3-byte KCP-ish packet.
			payload := []byte{0, 3, 'a', 'b', 'c'}
			m.Answer = []dns.RR{{Name: domain, Type: dns.RRTypeTXT,
				Class: dns.ClassIN, Data: dns.EncodeRDataTXT(payload)}}
		}
		buf, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		return buf
	}
	transport.inbound <- mk(0x8380, true)  // QR+TC+RD+RA, answer present
	transport.inbound <- mk(0x8380, false) // QR+TC, answer stripped
	transport.inbound <- mk(0x8182, false) // QR+RD+RA+SERVFAIL

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s := c.Stats()
		if s.TruncatedResponses == 2 && s.ErrorResponses == 1 {
			if s.Responses != 2 || s.EmptyResponses != 1 || s.RespPayloadBytes != 5 {
				t.Errorf("stats = %+v, want responses=2 empty=1 payload=5", s)
			}
			if s.MaxResponseBytes == 0 {
				t.Errorf("maxResponseBytes not tracked: %+v", s)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("stats = %+v, want truncated=2 error=1", c.Stats())
}
