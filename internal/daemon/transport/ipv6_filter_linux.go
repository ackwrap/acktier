//go:build linux

package transport

import (
	"net/netip"
	"os"
)

func classifyInterfaceIPv6(ifaceName string, addrs []netip.Addr) []IPv6Candidate {
	if len(addrs) == 0 {
		return nil
	}
	raw, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return classifyInterfaceIPv6Fallback(addrs)
	}
	return classifyInterfaceIPv6FromProc(string(raw), ifaceName, addrs)
}
