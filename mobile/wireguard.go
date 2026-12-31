package mobile

// WireGuard userspace client (wireguard-go, MIT) embedded in the same
// gomobile AAR / Go runtime as VayDNS+Xray. The app builds the Android
// TUN from the profile's AllowedIPs/DNS/MTU (Builder routes =
// AllowedIPs, MTU 1280 default) and passes the fd here; this side owns
// the device, UAPI config and handshake state.
//
// Loop prevention, two layers: (1) protectBind wraps conn.Bind and
// VpnService.protect()s the UDP socket fds inside Open — before the
// device can send its first handshake packet — and re-checks in Send
// if the callback arrived late, failing closed instead of leaking
// into the TUN; (2) NitrogenVpnService also disallows its own package
// from the TUN. The Xray/combo dialers protect every socket likewise.
//
// Config arrives as UAPI text built in Kotlin from the .conf whitelist
// parser (no PostUp/PreDown scripts ever reach here). Keys/endpoints are
// never logged; the device logger is silent.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var (
	wgMu     sync.Mutex
	wgDevice *device.Device
	wgBind   atomic.Pointer[protectBind] // live bind, for protect invalidation
)

// protectBind wraps a conn.Bind so the underlying UDP sockets are
// VpnService.protect()ed before the first packet can leave.
//
// Open: inner.Open creates the sockets; we then peek their fds
// (conn.PeekLookAtSocketFd, implemented by StdNetBind on Android) and
// protect each one before returning the receive funcs. The device
// only sends after Open returns, so protect strictly precedes the
// first handshake packet. If a protect callback is set but no fd can
// be protected, Open fails closed (inner closed) rather than letting
// WireGuard traffic loop into our own TUN.
//
// Send: if the callback was registered after Open (or replaced, see
// wgProtectInvalidate), protect is (re)done here, before writing; a
// failure returns an error and nothing is sent.
//
// With no callback (desktop/tests) it is a transparent pass-through.
type protectBind struct {
	inner conn.Bind

	mu        sync.Mutex
	protected bool // fds protected for the current callback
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
	b.mu.Unlock()
	if err := b.ensureProtected(); err != nil {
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

// StartWireGuard starts the device on the given TUN fd with UAPI config
// text, then waits up to timeoutSeconds for the first handshake so the
// app only reports Connected when the peer actually answered.
// The fd is owned by the Go side after this call.
func StartWireGuard(uapiConfig string, tunFd int, mtu int, timeoutSeconds int, cb Callback) error {
	wgMu.Lock()
	defer wgMu.Unlock()
	stopWireGuardLocked()
	if mtu <= 0 {
		mtu = 1280
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 20
	}
	file := os.NewFile(uintptr(tunFd), "tun")
	tunDev, err := tun.CreateTUNFromFile(file, mtu)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("wireguard tun: %w", err)
	}
	bind := newProtectBind(conn.NewStdNetBind())
	wgBind.Store(bind)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(uapiConfig); err != nil {
		dev.Close()
		wgBind.Store(nil)
		return fmt.Errorf("wireguard config rejected")
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		wgBind.Store(nil)
		return fmt.Errorf("wireguard up: %w", err)
	}
	wgDevice = dev
	deadline := time.Now().Add(time.Duration(timeoutSeconds) * time.Second)
	for {
		if wgHandshakeDone(dev) {
			if cb != nil {
				cb.OnState(StateConnected, "wireguard handshake", "")
			}
			return nil
		}
		if time.Now().After(deadline) {
			stopWireGuardLocked()
			return errors.New("wireguard handshake timeout (endpoint unreachable or key mismatch)")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func wgHandshakeDone(dev *device.Device) bool {
	s, err := dev.IpcGet()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "last_handshake_time_sec=") {
			v, _ := strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64)
			if v > 0 {
				return true
			}
		}
	}
	return false
}

// StopWireGuard closes the device, if running.
func StopWireGuard() {
	wgMu.Lock()
	defer wgMu.Unlock()
	stopWireGuardLocked()
}

func stopWireGuardLocked() {
	if wgDevice != nil {
		wgDevice.Close()
		wgDevice = nil
	}
	wgBind.Store(nil)
}

// IsWireGuardRunning reports whether the device is up.
func IsWireGuardRunning() bool {
	wgMu.Lock()
	defer wgMu.Unlock()
	return wgDevice != nil
}

// WireGuardByteTotals returns "down,up" (rx,tx) summed over peers.
func WireGuardByteTotals() string {
	wgMu.Lock()
	dev := wgDevice
	wgMu.Unlock()
	if dev == nil {
		return ""
	}
	s, err := dev.IpcGet()
	if err != nil {
		return ""
	}
	var rx, tx int64
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "rx_bytes=") {
			v, _ := strconv.ParseInt(strings.TrimPrefix(line, "rx_bytes="), 10, 64)
			rx += v
		}
		if strings.HasPrefix(line, "tx_bytes=") {
			v, _ := strconv.ParseInt(strings.TrimPrefix(line, "tx_bytes="), 10, 64)
			tx += v
		}
	}
	return fmt.Sprintf("%d,%d", rx, tx)
}

// UpdateWireGuardEndpoint re-resolves/repoints a peer endpoint after a
// network change without restarting the tunnel. peerPublicKeyHex and
// endpoint (host:port, already resolved by the app if DNS changed).
func UpdateWireGuardEndpoint(peerPublicKeyHex string, endpoint string) error {
	wgMu.Lock()
	dev := wgDevice
	wgMu.Unlock()
	if dev == nil {
		return errors.New("wireguard not running")
	}
	uapi := "public_key=" + peerPublicKeyHex + "\nendpoint=" + endpoint + "\n"
	return dev.IpcSet(uapi)
}
