//go:build !linux && !windows

package transport

import "net/netip"

func classifyInterfaceIPv6(_ string, addrs []netip.Addr) []IPv6Candidate {
	return classifyInterfaceIPv6Fallback(addrs)
}
