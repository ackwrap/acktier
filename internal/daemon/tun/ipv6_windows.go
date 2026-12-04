package tun

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func hostIPv6Disabled() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	flags, _, err := key.GetIntegerValue("DisabledComponents")
	// Both tunnel and non-tunnel IPv6 are disabled. The IPv4 preference flag
	// does not disable IPv6.
	return err == nil && flags&0x11 == 0x11
}

func windowsIPv6SocketUnavailable(err error) bool {
	return errors.Is(err, windows.WSAEAFNOSUPPORT) || errors.Is(err, windows.WSAEPROTONOSUPPORT)
}

func (d *windowsTUN) ipv6Disabled() bool {
	if d.adapter == 0 {
		return false
	}
	if hostIPv6Disabled() || ipv6StackUnavailable() {
		return true
	}
	_, err := d.luid.IPInterface(windows.AF_INET6)
	if errors.Is(err, windows.ERROR_NOT_SUPPORTED) {
		return true
	}
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		// A removed adapter is an error, not an IPv4-only adapter.
		_, v4Err := d.luid.IPInterface(windows.AF_INET)
		return v4Err == nil
	}
	return false
}
