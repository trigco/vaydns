package mobile

import (
	"errors"
	"fmt"
	"strconv"
	"sync"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"github.com/xjasonlyu/tun2socks/v2/proxy/socks5"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TUN (VPN) mode: packets from the Android VpnService TUN interface are
// forwarded through the local SOCKS5 endpoint exposed by Start, using
// tun2socks' gVisor netstack. Start must be called first so the SOCKS
// listener exists.

var (
	tunMu     sync.Mutex
	tunDevice device.Device
	tunStack  *stack.Stack
)

// StartTun starts forwarding TUN packets from the given file descriptor
// (from VpnService.Builder.establish().detachFd()) through the local
// SOCKS5 proxy at 127.0.0.1:1080. The fd is owned by the Go side after
// this call and closed by StopTun.
func StartTun(fd int) error {
	tunMu.Lock()
	defer tunMu.Unlock()
	if tunStack != nil {
		return errors.New("tun already running")
	}
	proxy, err := socks5.New("127.0.0.1:1080", "", "")
	if err != nil {
		return fmt.Errorf("socks5 proxy: %w", err)
	}
	tunnel.T().SetProxy(proxy)

	dev, err := fdbased.Open(strconv.Itoa(fd), 1500, 0)
	if err != nil {
		return fmt.Errorf("open tun fd: %w", err)
	}
	st, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tunnel.T(),
	})
	if err != nil {
		dev.Close()
		return fmt.Errorf("create stack: %w", err)
	}
	tunDevice = dev
	tunStack = st
	return nil
}

// StopTun stops TUN forwarding and closes the TUN fd.
func StopTun() {
	tunMu.Lock()
	defer tunMu.Unlock()
	if tunDevice != nil {
		tunDevice.Close()
		tunDevice = nil
	}
	if tunStack != nil {
		tunStack.Close()
		tunStack.Wait()
		tunStack = nil
	}
}

// IsTunRunning reports whether TUN forwarding is active.
func IsTunRunning() bool {
	tunMu.Lock()
	defer tunMu.Unlock()
	return tunStack != nil
}
