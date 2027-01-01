package mobile

// WireGuard userspace client (wireguard-go, MIT) embedded in the same
// gomobile AAR / Go runtime as VayDNS+Xray. The app builds the Android
// TUN from the profile's AllowedIPs/DNS/MTU (Builder routes =
// AllowedIPs, Builder.setMtu before establish(), MTU 1280 Auto) and
// passes the fd here; this side owns the device, UAPI config and
// handshake state. The MTU is NEVER set from Go: an app has no
// CAP_NET_ADMIN and the SIOCSIFMTU ioctl in tun.CreateTUNFromFile
// fails with "permission denied" on Android — see wireguard_tun.go
// (createTUNFromFD, unmonitored fd + pinned Builder MTU).
//
// Connected means DATA, not just device-up: StartWireGuardWithProbe
// waits for the handshake timestamp of every default-route peer to
// advance past its pre-Up baseline, then injects a real DNS query
// packet into the TUN read stream (probeTun) addressed to a resolver
// inside AllowedIPs and requires an authenticated data packet back
// (the DNS response, or any rx advance beyond a bare keepalive)
// before returning success. A handshake alone proves keys/endpoint
// but NOT server forwarding: a server whose AllowedIPs does not
// contain this client's Address answers handshakes and silently drops
// every data packet. The probe cannot be done from Kotlin: the app
// package is disallowed from its own TUN, so an app socket would
// bypass the tunnel and fake-pass. When no probe target exists
// (split tunnel with no resolver inside AllowedIPs) the handshake
// alone gates Connected, and the caller passes empty probe addresses.
//
// Loop prevention, two layers: (1) protectBind wraps conn.Bind and
// VpnService.protect()s the UDP socket fds inside Open — before the
// device can send its first handshake packet — and re-checks in Send
// if the callback arrived late, failing closed instead of leaking
// into the TUN; (2) NitrogenVpnService also disallows its own package
// from the TUN. The Xray/combo dialers protect every socket likewise.
//
// Config arrives as UAPI text built in Kotlin from the .conf whitelist
// parser (no PostUp/PreDown scripts ever reach here). Endpoints in
// UAPI must already be IP:port — wireguard-go's ParseEndpoint is
// netip.ParseAddrPort and does NOT resolve hostnames; Kotlin resolves
// (IPv4-preferred) before the TUN exists and fails plainly if it
// cannot. Keys/endpoints are never logged; the device logger is silent.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// wgSession is one running (or connecting) device. wgMu is only held
// for setup/teardown bookkeeping, never across the handshake/probe
// wait, so StopWireGuard / byte totals / endpoint updates stay
// responsive while a connect is in flight.
type wgSession struct {
	dev  *device.Device
	bind conn.Bind
	tun  *probeTun
	done chan struct{} // closed on stop/supersede
}

var (
	wgMu      sync.Mutex
	wgCurrent *wgSession
	wgBind    atomic.Pointer[protectBind] // live bind, for protect invalidation
)

// protectBind wraps a conn.Bind so the underlying UDP sockets are
// VpnService.protect()ed before the first packet can leave.
//
// Open: inner.Open creates the sockets (both families up front in
// StdNetBind); we then peek their fds (conn.PeekLookAtSocketFd,
// implemented by StdNetBind on Android) and protect each one before
// returning the receive funcs. The device only sends after Open
// returns, so protect strictly precedes the first handshake packet.
// If a protect callback is set but no fd can be protected, Open fails
// closed (inner closed) rather than letting WireGuard traffic loop
// into our own TUN.
//
// Send: if the callback was registered after Open (or replaced, see
// wgProtectInvalidate), protect is (re)done here, before writing; a
// failure returns an error and nothing is sent. After Close, Send
// fails instead of re-protecting a closed (possibly reused) fd.
//
// With no callback (desktop/tests) it is a transparent pass-through.
type protectBind struct {
	inner conn.Bind

	mu        sync.Mutex
	protected bool // fds protected for the current callback
	closed    bool
}

var _ conn.Bind = (*protectBind)(nil)

func newProtectBind(inner conn.Bind) *protectBind {
	return &protectBind{inner: inner}
}

// protectSockets protects every fd the inner bind exposes. A family
// that is absent (Peek errors/panics on a nil socket) is skipped;
// at least one family must be protected when a callback is set.
func (b *protectBind) protectSockets() error {
	cb := currentProtectCallback()
	if cb == nil {
		return nil
	}
	peek, ok := b.inner.(conn.PeekLookAtSocketFd)
	if !ok {
		return errors.New("wireguard bind does not expose socket fd for vpn protect")
	}
	protected := 0
	for _, getFd := range []func() (int, error){peek.PeekLookAtSocketFd4, peek.PeekLookAtSocketFd6} {
		fd, err := peekFd(getFd)
		if err != nil || fd < 0 {
			continue // family absent
		}
		if !cb.Protect(fd) {
			return errors.New("vpn protect failed for wireguard socket")
		}
		protected++
	}
	if protected == 0 {
		return errors.New("wireguard socket fd unavailable for vpn protect")
	}
	return nil
}

// peekFd guards against StdNetBind's Peek panicking on a nil family
// socket (e.g. no IPv6), treating it as "family absent".
func peekFd(get func() (int, error)) (fd int, err error) {
	defer func() {
		if r := recover(); r != nil {
			fd, err = -1, fmt.Errorf("peek fd: %v", r)
		}
	}()
	return get()
}

func (b *protectBind) ensureProtected() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("wireguard bind closed")
	}
	if b.protected || currentProtectCallback() == nil {
		return nil
	}
	if err := b.protectSockets(); err != nil {
		return err
	}
	b.protected = true
	return nil
}

func (b *protectBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.protected = false
	b.closed = false
	b.mu.Unlock()
	if err := b.ensureProtected(); err != nil {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		_ = b.inner.Close()
		return nil, 0, err
	}
	return fns, actualPort, nil
}

func (b *protectBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if err := b.ensureProtected(); err != nil {
		return err
	}
	return b.inner.Send(bufs, ep)
}

func (b *protectBind) Close() error {
	b.mu.Lock()
	b.protected = false
	b.closed = true
	b.mu.Unlock()
	return b.inner.Close()
}

func (b *protectBind) SetMark(mark uint32) error { return b.inner.SetMark(mark) }

func (b *protectBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *protectBind) BatchSize() int { return b.inner.BatchSize() }

// wgProtectInvalidate marks the live bind unprotected when the protect
// callback changes (new VpnService instance); next Send re-protects
// before writing.
func wgProtectInvalidate() {
	if b := wgBind.Load(); b != nil {
		b.mu.Lock()
		b.protected = false
		b.mu.Unlock()
	}
}

// probeTun wraps the TUN device so a synthetic outbound packet can be
// injected into the device's read stream (data probe) and the reply
// observed on the write stream. A pump goroutine owns the underlying
// blocking Read; Read() multiplexes pumped packets and injections.
// Packets are copied once extra — negligible at phone WireGuard rates
// — in exchange for a probe that travels the exact cryptokey-routing
// + server-forwarding + return path real traffic uses.
type probeTun struct {
	inner   tun.Device
	mtu     int
	inject  chan []byte
	pumped  chan [][]byte
	done    chan struct{}
	once    sync.Once
	txid    atomic.Uint32 // DNS probe transaction id, 0 = not probing
	srcPort atomic.Uint32
	seen    atomic.Bool
}

var _ tun.Device = (*probeTun)(nil)

func newProbeTun(inner tun.Device, mtu int) *probeTun {
	p := &probeTun{
		inner:  inner,
		mtu:    mtu,
		inject: make(chan []byte, 4),
		pumped: make(chan [][]byte, 8),
		done:   make(chan struct{}),
	}
	go p.pump()
	return p
}

func (p *probeTun) pump() {
	batch := p.inner.BatchSize()
	if batch < 1 {
		batch = 1
	}
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, p.mtu+128)
	}
	sizes := make([]int, batch)
	for {
		n, err := p.inner.Read(bufs, sizes, 0)
		if n > 0 {
			pkts := make([][]byte, 0, n)
			for i := 0; i < n; i++ {
				if sizes[i] <= 0 {
					continue
				}
				pkt := make([]byte, sizes[i])
				copy(pkt, bufs[i][:sizes[i]])
				pkts = append(pkts, pkt)
			}
			if len(pkts) > 0 {
				select {
				case p.pumped <- pkts:
				case <-p.done:
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *probeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	// Never return a transient error: wireguard-go's TUN reader
	// treats any Read error as terminal. Oversized packets are
	// dropped and the read continues; only Close errors out.
	for {
		select {
		case pkt := <-p.inject:
			if len(bufs) == 0 || offset+len(pkt) > len(bufs[0]) {
				continue
			}
			copy(bufs[0][offset:], pkt)
			sizes[0] = len(pkt)
			return 1, nil
		case pkts := <-p.pumped:
			n := 0
			for _, pkt := range pkts {
				if n >= len(bufs) || offset+len(pkt) > len(bufs[n]) {
					continue // oversized for caller buffer: drop
				}
				copy(bufs[n][offset:], pkt)
				sizes[n] = len(pkt)
				n++
			}
			if n == 0 {
				continue
			}
			return n, nil
		case <-p.done:
			return 0, errors.New("wireguard tun closed")
		}
	}
}

func (p *probeTun) Write(bufs [][]byte, offset int) (int, error) {
	if p.txid.Load() != 0 && !p.seen.Load() {
		for _, buf := range bufs {
			if offset < len(buf) && p.isProbeResponse(buf[offset:]) {
				p.seen.Store(true)
				break
			}
		}
	}
	return p.inner.Write(bufs, offset)
}

// isProbeResponse reports whether pkt is a UDP DNS reply to the probe
// (source port 53, destination = probe source port, txid match).
// Source IP is not pinned: anycast resolvers may answer from a
// sibling address, and the rx-advance check backs this up anyway.
func (p *probeTun) isProbeResponse(pkt []byte) bool {
	if len(pkt) < 1 {
		return false
	}
	var udp []byte
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != 17 {
			return false
		}
		udp = pkt[ihl:]
	case 6:
		if len(pkt) < 48 || pkt[6] != 17 {
			return false
		}
		udp = pkt[40:]
	default:
		return false
	}
	if len(udp) < 8+12 {
		return false
	}
	if binary.BigEndian.Uint16(udp[0:2]) != 53 ||
		uint32(binary.BigEndian.Uint16(udp[2:4])) != p.srcPort.Load() {
		return false
	}
	return uint32(binary.BigEndian.Uint16(udp[8:10])) == p.txid.Load()
}

func (p *probeTun) File() *os.File           { return p.inner.File() }
func (p *probeTun) MTU() (int, error)        { return p.inner.MTU() }
func (p *probeTun) Name() (string, error)    { return p.inner.Name() }
func (p *probeTun) Events() <-chan tun.Event { return p.inner.Events() }
func (p *probeTun) BatchSize() int           { return p.inner.BatchSize() }
func (p *probeTun) Close() error {
	var err error
	p.once.Do(func() {
		close(p.done)
		err = p.inner.Close()
	})
	return err
}

// buildDNSProbePacket builds an IPv4/IPv6 UDP DNS A/AAAA query for
// example.com from src to dst:53. Checksums are computed (mandatory
// for IPv6 UDP, done for both).
func buildDNSProbePacket(src, dst netip.Addr, srcPort uint16, txid uint16) []byte {
	qname := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	qtype := uint16(1) // A
	if dst.Is6() && !dst.Is4In6() {
		qtype = 28 // AAAA
	}
	dns := make([]byte, 0, 12+len(qname)+4)
	dns = binary.BigEndian.AppendUint16(dns, txid)
	dns = binary.BigEndian.AppendUint16(dns, 0x0100) // RD
	dns = binary.BigEndian.AppendUint16(dns, 1)
	dns = binary.BigEndian.AppendUint16(dns, 0)
	dns = binary.BigEndian.AppendUint16(dns, 0)
	dns = binary.BigEndian.AppendUint16(dns, 0)
	dns = append(dns, qname...)
	dns = binary.BigEndian.AppendUint16(dns, qtype)
	dns = binary.BigEndian.AppendUint16(dns, 1) // IN

	udpLen := 8 + len(dns)
	udp := make([]byte, 0, udpLen)
	udp = binary.BigEndian.AppendUint16(udp, srcPort)
	udp = binary.BigEndian.AppendUint16(udp, 53)
	udp = binary.BigEndian.AppendUint16(udp, uint16(udpLen))
	udp = binary.BigEndian.AppendUint16(udp, 0) // checksum, filled below
	udp = append(udp, dns...)

	var pkt []byte
	if src.Is4() || src.Is4In6() {
		s4, d4 := src.As4(), dst.As4()
		pkt = make([]byte, 20, 20+udpLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(20+udpLen))
		pkt[8] = 64 // TTL
		pkt[9] = 17 // UDP
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
		pkt = append(pkt, udp...)
		sum := udpChecksum(src, dst, pkt[20:])
		binary.BigEndian.PutUint16(pkt[26:28], sum)
		return pkt
	}
	s16, d16 := src.As16(), dst.As16()
	pkt = make([]byte, 40, 40+udpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = 17 // next header UDP
	pkt[7] = 64 // hop limit
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])
	pkt = append(pkt, udp...)
	sum := udpChecksum(src, dst, pkt[40:])
	binary.BigEndian.PutUint16(pkt[46:48], sum)
	return pkt
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(src, dst netip.Addr, udp []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	if src.Is4() || src.Is4In6() {
		s4, d4 := src.As4(), dst.As4()
		add(s4[:])
		add(d4[:])
	} else {
		s16, d16 := src.As16(), dst.As16()
		add(s16[:])
		add(d16[:])
	}
	sum += 17 // protocol / next header
	sum += uint32(len(udp))
	add(udp)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xffff
	}
	return c
}

// GenerateWireGuardKeypair returns "privateKeyHex,publicKeyHex" for a
// fresh per-device keypair (panel default servers provision the public
// key; a private key is never shared between devices).
func GenerateWireGuardKeypair() (string, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(priv[:]) + "," + hex.EncodeToString(pub), nil
}

// StartWireGuard starts the device on the given TUN fd with UAPI
// config text and waits for the handshake (no data probe). Prefer
// StartWireGuardWithProbe; this entry stays for callers that cannot
// name a probe target. The fd is owned by the Go side after this call.
func StartWireGuard(uapiConfig string, tunFd int, mtu int, timeoutSeconds int, cb Callback) error {
	return startWireGuard(uapiConfig, tunFd, mtu, timeoutSeconds, "", "", cb)
}

// StartWireGuardWithProbe is StartWireGuard plus the data probe:
// probeSrcIP is this client's tunnel Address, probeDstIP a DNS
// resolver inside AllowedIPs (both IP literals, same family; empty
// skips the probe). Success requires handshake advance on every
// default-route peer AND authenticated data back from the probe.
func StartWireGuardWithProbe(uapiConfig string, tunFd int, mtu int, timeoutSeconds int, probeSrcIP string, probeDstIP string, cb Callback) error {
	return startWireGuard(uapiConfig, tunFd, mtu, timeoutSeconds, probeSrcIP, probeDstIP, cb)
}

func startWireGuard(uapiConfig string, tunFd int, mtu int, timeoutSeconds int, probeSrcIP, probeDstIP string, cb Callback) error {
	// mtu is the value Kotlin gave Builder.setMtu before
	// establish() (Auto arrives as the 1280 default or 0); clamp
	// identically on both sides so device MTU == Builder MTU.
	mtu = clampWireGuardMTU(mtu)
	if timeoutSeconds <= 0 {
		timeoutSeconds = 20
	}
	log.Infof("wireguard stage=tun-create mtu=%d", mtu)
	// NOT tun.CreateTUNFromFile: it SIOCSIFMTU-ioctls the MTU,
	// which Android denies to apps ("failed to set MTU of TUN
	// device: permission denied"). The Builder already set it.
	rawTun, err := createTUNFromFD(tunFd, mtu)
	if err != nil {
		log.Warnf("wireguard stage=tun-create result=fail mtu=%d err=%v", mtu, err)
		return fmt.Errorf("wireguard tun: %w", err)
	}
	log.Infof("wireguard stage=tun-ready mtu=%d", mtu)
	return startWireGuardOnTun(uapiConfig, rawTun, mtu, timeoutSeconds, probeSrcIP, probeDstIP, cb)
}

// startWireGuardOnTun is the testable core (fake TUN in tests).
func startWireGuardOnTun(uapiConfig string, rawTun tun.Device, mtu int, timeoutSeconds int, probeSrcIP, probeDstIP string, cb Callback) error {
	return startWireGuardWithBind(uapiConfig, rawTun, newProtectBind(conn.NewStdNetBind()),
		mtu, timeoutSeconds, probeSrcIP, probeDstIP, cb)
}

func startWireGuardWithBind(uapiConfig string, rawTun tun.Device, bind conn.Bind, mtu int, timeoutSeconds int, probeSrcIP, probeDstIP string, cb Callback) error {
	pt := newProbeTun(rawTun, mtu)
	dev := device.NewDevice(pt, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(uapiConfig); err != nil {
		dev.Close()
		return errors.New("wireguard config rejected (check keys, endpoint IP:port and AllowedIPs)")
	}
	// Baseline before Up: Connected requires the handshake timestamp
	// to ADVANCE past this, never a stale/pre-existing value.
	baseline := wgPeerStats(dev)
	if err := dev.Up(); err != nil {
		dev.Close()
		log.Warnf("wireguard stage=device-up result=fail mtu=%d err=%v", mtu, err)
		return fmt.Errorf("wireguard up: %w", err)
	}
	log.Infof("wireguard stage=device-up mtu=%d", mtu)
	sess := &wgSession{dev: dev, bind: bind, tun: pt, done: make(chan struct{})}

	wgMu.Lock()
	old := wgCurrent
	wgCurrent = sess
	if pb, ok := bind.(*protectBind); ok {
		wgBind.Store(pb)
	} else {
		wgBind.Store(nil)
	}
	wgMu.Unlock()
	if old != nil {
		close(old.done)
		old.dev.Close()
	}

	fail := func(err error) error {
		wgMu.Lock()
		if wgCurrent == sess {
			wgCurrent = nil
			wgBind.Store(nil)
		}
		wgMu.Unlock()
		dev.Close()
		return err
	}

	// Force handshake initiation now. With PersistentKeepalive=0
	// and no app traffic yet in the TUN, wireguard-go sends nothing
	// on Up — the handshake would never start and a valid config
	// would time out on an idle device (masked only when system
	// traffic happened to enter the TUN first).
	wgForceHandshake(dev, uapiConfig)

	required := wgRequiredPeers(uapiConfig)
	deadline := time.Now().Add(time.Duration(timeoutSeconds) * time.Second)
	for {
		select {
		case <-sess.done:
			return errors.New("wireguard start stopped")
		default:
		}
		stats := wgPeerStats(dev)
		if wgHandshakeAdvanced(stats, baseline, required) {
			break
		}
		if time.Now().After(deadline) {
			return fail(errors.New("wireguard handshake timeout (endpoint unreachable or key mismatch)"))
		}
		time.Sleep(200 * time.Millisecond)
	}

	log.Infof("wireguard stage=handshake result=ok mtu=%d", mtu)
	if err := wgDataProbe(sess, probeSrcIP, probeDstIP); err != nil {
		select {
		case <-sess.done:
			return errors.New("wireguard start stopped")
		default:
		}
		log.Warnf("wireguard stage=data-probe result=fail mtu=%d err=%v", mtu, err)
		return fail(err)
	}
	log.Infof("wireguard stage=connected mtu=%d", mtu)
	if cb != nil {
		cb.OnState(StateConnected, "wireguard handshake+data", "")
	}
	return nil
}

// wgDataProbe injects DNS queries through the tunnel until an
// authenticated data packet comes back. Empty/invalid probe
// addresses skip the probe (split tunnel without an in-tunnel
// resolver): handshake alone already gated this point.
func wgDataProbe(sess *wgSession, probeSrcIP, probeDstIP string) error {
	src, err1 := netip.ParseAddr(strings.TrimSpace(probeSrcIP))
	dst, err2 := netip.ParseAddr(strings.TrimSpace(probeDstIP))
	if err1 != nil || err2 != nil || src.Is4() != dst.Is4() && !(src.Is4In6() && dst.Is4()) {
		return nil
	}
	var rnd [2]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil // probe is best-effort if entropy fails; handshake held
	}
	txid := binary.BigEndian.Uint16(rnd[:])
	if txid == 0 {
		txid = 1
	}
	const srcPort = 53153
	sess.tun.txid.Store(uint32(txid))
	sess.tun.srcPort.Store(srcPort)
	defer sess.tun.txid.Store(0)

	_, rxBefore, _ := wgTotals(sess.dev)
	pkt := buildDNSProbePacket(src, dst, srcPort, txid)
	deadline := time.Now().Add(6 * time.Second)
	nextSend := time.Time{}
	for {
		select {
		case <-sess.done:
			return errors.New("wireguard start stopped")
		default:
		}
		if sess.tun.seen.Load() {
			return nil
		}
		_, rxNow, _ := wgTotals(sess.dev)
		// rx counts packet+32 (transport header) per packet; a bare
		// keepalive adds exactly 32. Anything beyond that is real
		// data back through the tunnel (DNS reply, ICMP, app
		// traffic already routing via the established TUN).
		if rxNow > rxBefore+32 {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("wireguard handshake ok but no data through tunnel (server forwarding or AllowedIPs mismatch)")
		}
		if time.Now().After(nextSend) {
			select {
			case sess.tun.inject <- pkt:
			default:
			}
			nextSend = time.Now().Add(1500 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type wgPeerStat struct {
	handshakeNano int64
	rx, tx        int64
	keepalive     int64
}

// wgPeerStats parses IpcGet into per-peer stats keyed by public-key hex.
func wgPeerStats(dev *device.Device) map[string]wgPeerStat {
	out := map[string]wgPeerStat{}
	s, err := dev.IpcGet()
	if err != nil {
		return out
	}
	var cur string
	var sec, nsec int64
	flush := func() {
		if cur != "" {
			st := out[cur]
			st.handshakeNano = sec*1e9 + nsec
			out[cur] = st
		}
		sec, nsec = 0, 0
	}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur = v
			if _, exists := out[cur]; !exists {
				out[cur] = wgPeerStat{}
			}
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes", "tx_bytes", "persistent_keepalive_interval":
			if cur == "" {
				continue
			}
			st := out[cur]
			n, _ := strconv.ParseInt(v, 10, 64)
			switch k {
			case "rx_bytes":
				st.rx = n
			case "tx_bytes":
				st.tx = n
			case "persistent_keepalive_interval":
				st.keepalive = n
			}
			out[cur] = st
		}
	}
	flush()
	return out
}

// wgRequiredPeers returns the public-key hexes that must handshake
// before Connected: peers carrying a default route (0.0.0.0/0 or
// ::/0) if any, else every configured peer. A dead default-route peer
// must not be masked by a live split-tunnel peer.
func wgRequiredPeers(uapiConfig string) map[string]bool {
	all := map[string]bool{}
	def := map[string]bool{}
	var cur string
	for _, line := range strings.Split(uapiConfig, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			cur = v
			all[cur] = true
		case "allowed_ip":
			if cur != "" && (v == "0.0.0.0/0" || v == "::/0") {
				def[cur] = true
			}
		}
	}
	if len(def) > 0 {
		return def
	}
	return all
}

func wgHandshakeAdvanced(stats, baseline map[string]wgPeerStat, required map[string]bool) bool {
	if len(required) == 0 {
		return false
	}
	for pub := range required {
		st, ok := stats[pub]
		if !ok || st.handshakeNano <= baseline[pub].handshakeNano || st.handshakeNano == 0 {
			return false
		}
	}
	return true
}

func wgTotals(dev *device.Device) (peers int, rx, tx int64) {
	stats := wgPeerStats(dev)
	for _, st := range stats {
		rx += st.rx
		tx += st.tx
	}
	return len(stats), rx, tx
}

// StopWireGuard closes the device, if running. It also aborts a
// connect still waiting on handshake/probe.
func StopWireGuard() {
	wgMu.Lock()
	sess := wgCurrent
	wgCurrent = nil
	wgBind.Store(nil)
	wgMu.Unlock()
	if sess != nil {
		close(sess.done)
		sess.dev.Close()
	}
}

// IsWireGuardRunning reports whether a device exists (connecting or up).
func IsWireGuardRunning() bool {
	wgMu.Lock()
	defer wgMu.Unlock()
	return wgCurrent != nil
}

// WireGuardByteTotals returns "down,up" (rx,tx) summed over peers.
func WireGuardByteTotals() string {
	wgMu.Lock()
	sess := wgCurrent
	wgMu.Unlock()
	if sess == nil {
		return ""
	}
	_, rx, tx := wgTotals(sess.dev)
	return fmt.Sprintf("%d,%d", rx, tx)
}

// UpdateWireGuardEndpoint repoints a peer endpoint after a network
// change without restarting the tunnel, then forces an immediate
// keepalive/handshake attempt on the new endpoint (endpoint update
// alone sends nothing; with keepalive=0 and no app traffic the peer
// would stay on dead keys until the next packet). endpoint must be
// IP:port — hostnames are rejected here, Kotlin re-resolves first.
func UpdateWireGuardEndpoint(peerPublicKeyHex string, endpoint string) error {
	if len(peerPublicKeyHex) != 64 {
		return errors.New("wireguard peer key must be 64 hex chars")
	}
	if _, err := hex.DecodeString(peerPublicKeyHex); err != nil {
		return errors.New("wireguard peer key must be hex")
	}
	if _, err := netip.ParseAddrPort(endpoint); err != nil {
		return errors.New("wireguard endpoint must be resolved IP:port")
	}
	wgMu.Lock()
	sess := wgCurrent
	wgMu.Unlock()
	if sess == nil {
		return errors.New("wireguard not running")
	}
	dev := sess.dev
	if err := dev.IpcSet("public_key=" + peerPublicKeyHex + "\nendpoint=" + endpoint + "\n"); err != nil {
		return err
	}
	// Toggle persistent keepalive off->on (or on->off->on) so
	// wireguard-go sends a keepalive immediately, which initiates a
	// handshake if the session is stale. Restore the configured value.
	cur := wgPeerStats(dev)[peerPublicKeyHex].keepalive
	set := func(v int64) {
		_ = dev.IpcSet(fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=%d\n", peerPublicKeyHex, v))
	}
	if cur > 0 {
		set(0)
		set(cur)
	} else {
		set(25)
		set(0)
	}
	return nil
}

// wgForceHandshake toggles each peer's persistent keepalive so
// wireguard-go immediately sends a keepalive, which initiates the
// handshake when no session exists. Configured values are restored.
func wgForceHandshake(dev *device.Device, uapiConfig string) {
	stats := wgPeerStats(dev)
	for pub := range wgRequiredPeers(uapiConfig) {
		cur := stats[pub].keepalive
		set := func(v int64) {
			_ = dev.IpcSet(fmt.Sprintf(
				"public_key=%s\npersistent_keepalive_interval=%d\n", pub, v))
		}
		if cur > 0 {
			set(0)
			set(cur)
		} else {
			set(25)
			set(0)
		}
	}
}
