//go:build !windows

package tun

import "runtime"

func hostIPv6Disabled() bool {
	return runtime.GOOS == "linux" && linuxInterfaceIPv6Disabled("default")
}

func windowsIPv6SocketUnavailable(error) bool {
	return false
}
