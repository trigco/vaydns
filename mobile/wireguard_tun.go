package mobile

// Android TUN fd handling for WireGuard.
//
// The TUN interface is created by Android's VpnService.Builder,
// which is also the ONLY place its MTU may be set
// (Builder.setMtu(mtu) before establish()). An app process has no
// CAP_NET_ADMIN, so wireguard-go's tun.CreateTUNFromFile — which
// unconditionally issues an SIOCSIFMTU ioctl to apply the mtu
// argument — fails on every Android device with:
//
//	failed to set MTU of TUN device: permission denied
//
// (Md's device, API 27, MTU Auto, reproduced from the screenshot
// error verbatim: tun_linux.go setMTU). CreateTUNFromFile also
// starts netlink + hack listeners an app cannot use.
//
// The Android-correct constructor is
// tun.CreateUnmonitoredTUNFromFD(fd) — the same one the official
// WireGuard Android app uses: it only probes the fd's flags
// (TUNGETIFF, which apps may do), sets it non-blocking for Go's
// netpoller, and never touches the interface MTU, routes or state.
// The mtu argument here is therefore not applied to the kernel at
// all; it is the value Kotlin already gave Builder.setMtu, pinned
// on the device wrapper so wireguard-go's MTU() can never fall
// back to an SIOCGIFMTU ioctl (or to DefaultMTU 1420 when that
// ioctl fails) and silently disagree with the Builder MTU.

import (
	"errors"
	"os"

	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	// wgDefaultMTU is the Auto MTU: safe on carrier paths that
	// drop fragments, still large enough for full-size TCP.
	wgDefaultMTU = 1280
	// wgMinMTU: below this, IPv6 minimum-MTU assumptions break.
	wgMinMTU = 576
	// wgMaxMTU: 1500-byte path minus WireGuard/UDP/IP overhead;
	// a larger TUN MTU blackholes where fragments are dropped.
	wgMaxMTU = 1420
)

// clampWireGuardMTU normalizes a requested MTU (0/negative = Auto)
// to the range Kotlin's Builder.setMtu and this device both use.
// Single source of truth on the Go side; Kotlin mirrors it in
// WireGuardConfig.effectiveMtu.
func clampWireGuardMTU(mtu int) int {
	if mtu <= 0 {
		return wgDefaultMTU
	}
	if mtu < wgMinMTU {
		return wgMinMTU
	}
	if mtu > wgMaxMTU {
		return wgMaxMTU
	}
	return mtu
}

// androidTun wraps the unmonitored TUN device with the Builder MTU
// pinned. MTU() and Name() are answered from memory — no ioctl of
// any kind is issued against the Android TUN after creation.
type androidTun struct {
	tun.Device
	mtu  int
	name string
}

var _ tun.Device = (*androidTun)(nil)

func (t *androidTun) MTU() (int, error) {
	return t.mtu, nil
}

func (t *androidTun) Name() (string, error) {
	return t.name, nil
}

// createTUNFromFD builds the WireGuard TUN device from an
// already-established Android VpnService fd. mtu must be the same
// value passed to Builder.setMtu before establish(); it is clamped
// here and pinned on the device, never ioctl'd into the kernel.
// The fd is owned by the returned device; on error it is closed.
func createTUNFromFD(fd int, mtu int) (tun.Device, error) {
	if fd < 0 {
		return nil, errors.New("wireguard tun: invalid fd")
	}
	mtu = clampWireGuardMTU(mtu)
	inner, name, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		// CreateUnmonitoredTUNFromFD does not close the fd on
		// failure; ownership passed to us, so close it here
		// rather than leaking the VpnService interface.
		_ = os.NewFile(uintptr(fd), "tun").Close()
		return nil, err
	}
	log.Infof("wireguard stage=tun-from-fd name=%s mtu=%d mtuSource=builder", name, mtu)
	return &androidTun{Device: inner, mtu: mtu, name: name}, nil
}
