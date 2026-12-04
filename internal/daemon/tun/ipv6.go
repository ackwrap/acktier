package tun

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/ackwrap/acktier/pkg/types"
)

type ipv6Device interface {
	ipv6Disabled() bool
}

var ipv6StackSupport = sync.OnceValue(func() types.IPv6Support {
	// A wildcard bind checks the stack without requiring a physical IPv6
	// address, Internet reachability, or privileges.
	conn, err := net.ListenPacket("udp6", "[::]:0")
	if err == nil {
		_ = conn.Close()
		return types.IPv6Supported
	}
	if errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.EPROTONOSUPPORT) ||
		windowsIPv6SocketUnavailable(err) {
		return types.IPv6Unavailable
	}
	return ""
})

func ipv6StackUnavailable() bool { return ipv6StackSupport() == types.IPv6Unavailable }

// IPv6Disabled reports whether IPv6 is disabled for a system tunnel.
// Userspace devices are not limited by host interface settings.
func IPv6Disabled(device Device) bool {
	scoped, ok := device.(ipv6Device)
	return ok && scoped.ipv6Disabled()
}

// EnrollmentIPv6Support checks the tunnel when it exists, otherwise it uses
// the host defaults without creating a tunnel or asking for VPN permission.
func EnrollmentIPv6Support(device Device) types.IPv6Support {
	if _, ok := device.(SystemDevice); ok {
		if IPv6Disabled(device) {
			return types.IPv6Unavailable
		}
	} else if hostIPv6Disabled() {
		return types.IPv6Unavailable
	}
	return ipv6StackSupport()
}

func linuxInterfaceIPv6Disabled(name string) bool {
	value, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv6/conf", name, "disable_ipv6"))
	return err == nil && strings.TrimSpace(string(value)) == "1"
}
