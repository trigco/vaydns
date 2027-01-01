package mobile

// Regression harness for Md's API 27 screenshot error:
//
//	wireguard tun failed to set MTU of TUN device: permission denied
//
// Root cause was tun.CreateTUNFromFile SIOCSIFMTU-ioctl'ing the
// MTU, which Android denies to apps (no CAP_NET_ADMIN); the MTU
// belongs to VpnService.Builder.setMtu before establish(). These
// tests pin the Android path: unmonitored fd device, Builder MTU
// pinned in memory, MTU()/Name() never ioctl, Auto = 1280, clamp
// 576..1420, and a real two-device handshake through the wrapper
// whose inner device denies every MTU/name ioctl like Android.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func TestClampWireGuardMTU(t *testing.T) {
	cases := []struct{ in, want int }{
		{0, 1280},  // Auto
		{-1, 1280}, // Auto sentinel garbage
		{100, 576}, // below IPv6-safe floor
		{575, 576},
		{576, 576},
		{1280, 1280}, // Auto default passes through
		{1420, 1420},
		{1500, 1420}, // config 1500 capped, not honoured
		{9000, 1420},
	}
	for _, c := range cases {
		if got := clampWireGuardMTU(c.in); got != c.want {
			t.Errorf("clampWireGuardMTU(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

// epermTun simulates the Android TUN as wireguard-go's NativeTun
// behaves under an app uid: any MTU ioctl is permission-denied.
type epermTun struct {
	events  chan tun.Event
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	written int
	closed  bool
}

func newEpermTun() *epermTun {
	return &epermTun{events: make(chan tun.Event, 1), done: make(chan struct{})}
}

func (f *epermTun) File() *os.File { return nil }
func (f *epermTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-f.done
	return 0, errors.New("tun closed")
}
func (f *epermTun) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, b := range bufs {
		total += len(b) - offset
	}
	f.written += total
	return total, nil
}
func (f *epermTun) MTU() (int, error) {
	return 0, fmt.Errorf("failed to set MTU of TUN device: %w", syscall.EPERM)
}
func (f *epermTun) Name() (string, error) {
	return "", fmt.Errorf("failed to get name of TUN device: %w", syscall.EPERM)
}
func (f *epermTun) Events() <-chan tun.Event { return f.events }
func (f *epermTun) BatchSize() int           { return 1 }
func (f *epermTun) Close() error {
	f.once.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		close(f.done)
		close(f.events)
	})
	return nil
}

var _ tun.Device = (*epermTun)(nil)

func TestAndroidTunPinsBuilderMTUNoIoctl(t *testing.T) {
	inner := newEpermTun()
	dev := &androidTun{Device: inner, mtu: clampWireGuardMTU(0), name: "tun0"}

	mtu, err := dev.MTU()
	if err != nil || mtu != 1280 {
		t.Fatalf("MTU() = %d, %v; want pinned Auto 1280, nil", mtu, err)
	}
	name, err := dev.Name()
	if err != nil || name != "tun0" {
		t.Fatalf("Name() = %q, %v; want cached tun0, nil", name, err)
	}
	if dev.BatchSize() != 1 {
		t.Fatalf("BatchSize() = %d, want delegated 1", dev.BatchSize())
	}
	if _, err := dev.Write([][]byte{{0x45, 0, 0, 20}}, 0); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	inner.mu.Lock()
	closed := inner.closed
	inner.mu.Unlock()
	if !closed {
		t.Fatal("Close did not reach inner device")
	}
	if _, ok := <-dev.Events(); ok {
		t.Fatal("Events channel not closed after Close")
	}
}

func TestCreateTUNFromFDRejectsBadFD(t *testing.T) {
	if _, err := createTUNFromFD(-1, 0); err == nil {
		t.Fatal("createTUNFromFD(-1) succeeded")
	}
	// A non-TUN fd (socketpair, like a wrong fd handed over on
	// API 27) must fail plainly and be closed, not leaked.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skipf("socketpair unavailable: %v", err)
	}
	defer syscall.Close(fds[1])
	if _, err := createTUNFromFD(fds[0], 1280); err == nil {
		t.Fatal("createTUNFromFD(socketpair fd) succeeded")
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fds[0]),
		uintptr(syscall.F_GETFD), 0); errno != syscall.EBADF {
		t.Fatalf("fd not closed after failed createTUNFromFD, errno=%v", errno)
	}
}

// memBind is an in-memory conn.Bind pair: the test VM denies UDP
// sends (EPERM), and a real socket is not what this harness proves
// anyway — the TUN/MTU path is. Packets move device-to-device
// through channels, everything above the bind is real wireguard-go.
type memEndpoint struct{ dst string }

func (e *memEndpoint) ClearSrc()           {}
func (e *memEndpoint) SrcToString() string { return "127.0.0.1:51820" }
func (e *memEndpoint) DstToString() string { return e.dst }
func (e *memEndpoint) DstToBytes() []byte  { return []byte(e.dst) }
func (e *memEndpoint) DstIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }
func (e *memEndpoint) SrcIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }

type memPacket struct {
	data []byte
	ep   conn.Endpoint
}

type memBind struct {
	peer   *memBind
	recvCh chan memPacket
	mu     sync.Mutex
	closed chan struct{}
}

func newMemBindPair() (a, b *memBind) {
	a = &memBind{recvCh: make(chan memPacket, 64)}
	b = &memBind{recvCh: make(chan memPacket, 64)}
	a.peer, b.peer = b, a
	return a, b
}

func (m *memBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	m.mu.Lock()
	m.closed = make(chan struct{})
	closed := m.closed
	m.mu.Unlock()
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case pkt := <-m.recvCh:
			sizes[0] = copy(packets[0], pkt.data)
			eps[0] = pkt.ep
			return 1, nil
		case <-closed:
			return 0, net.ErrClosed
		}
	}
	if port == 0 {
		port = 51820
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (m *memBind) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed != nil {
		select {
		case <-m.closed:
		default:
			close(m.closed)
		}
	}
	return nil
}

func (m *memBind) SetMark(uint32) error { return nil }
func (m *memBind) BatchSize() int       { return 1 }
func (m *memBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return &memEndpoint{dst: s}, nil
}

func (m *memBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, buf := range bufs {
		data := make([]byte, len(buf))
		copy(data, buf)
		select {
		case m.peer.recvCh <- memPacket{data: data, ep: &memEndpoint{dst: "127.0.0.1:51820"}}:
		default:
			return errors.New("memBind queue full")
		}
	}
	return nil
}

var _ conn.Bind = (*memBind)(nil)

// Full handshake harness: client device sits on androidTun wrapping
// an EPERM-denied inner (Android), server is a second wireguard-go
// device across an in-memory bind. startWireGuardWithBind must
// reach Connected with MTU Auto — the exact path that died at TUN
// creation on Md's phone.
func TestWireGuardHandshakeOnAndroidTunWrapper(t *testing.T) {
	clientKeys, err := GenerateWireGuardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverKeys, err := GenerateWireGuardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, clientPub, _ := strings.Cut(clientKeys, ",")
	serverPriv, serverPub, _ := strings.Cut(serverKeys, ",")

	clientBind, serverBind := newMemBindPair()
	server := device.NewDevice(
		&androidTun{Device: newEpermTun(), mtu: wgDefaultMTU, name: "tun1"},
		serverBind,
		device.NewLogger(device.LogLevelSilent, ""),
	)
	defer server.Close()
	serverCfg := "private_key=" + serverPriv + "\n" +
		"listen_port=51820\n" +
		"replace_peers=true\n" +
		"public_key=" + clientPub + "\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=10.0.0.2/32\n"
	if err := server.IpcSet(serverCfg); err != nil {
		t.Fatalf("server IpcSet: %v", err)
	}
	if err := server.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}

	clientCfg := "private_key=" + clientPriv + "\n" +
		"replace_peers=true\n" +
		"public_key=" + serverPub + "\n" +
		"endpoint=127.0.0.1:51820\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=0.0.0.0/0\n"
	clientTun := &androidTun{
		Device: newEpermTun(),
		mtu:    clampWireGuardMTU(0), // Auto
		name:   "tun0",
	}
	// No probe addresses: handshake gates Connected here; the
	// data probe has its own coverage. Protect callback unset
	// (desktop) = transparent bind.
	SetProtectCallback(nil)
	err = startWireGuardWithBind(clientCfg, clientTun,
		newProtectBind(clientBind),
		clampWireGuardMTU(0), 10, "", "", nil)
	if err != nil {
		t.Fatalf("startWireGuardWithBind on androidTun: %v", err)
	}
	defer StopWireGuard()
	if !IsWireGuardRunning() {
		t.Fatal("IsWireGuardRunning false after successful start")
	}
}
