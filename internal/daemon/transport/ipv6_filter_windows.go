//go:build windows

package transport

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func classifyInterfaceIPv6(ifaceName string, addrs []netip.Addr) []IPv6Candidate {
	if len(addrs) == 0 {
		return nil
	}
	byAddr, ok := lookupWindowsInterfaceIPv6(ifaceName)
	if !ok || len(byAddr) == 0 {
		return classifyInterfaceIPv6Fallback(addrs)
	}
	out := make([]IPv6Candidate, 0, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() {
			out = append(out, IPv6Candidate{})
			continue
		}
		norm := addr.Unmap().WithZone("")
		if cand, found := byAddr[norm]; found {
			out = append(out, cand)
		} else {
			out = append(out, IPv6Candidate{Addr: norm})
		}
	}
	return out
}

func lookupWindowsInterfaceIPv6(ifaceName string) (map[netip.Addr]IPv6Candidate, bool) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_DNS_SERVER

	size := uint32(15 * 1024)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(
			windows.AF_INET6,
			flags,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&size,
		)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || size == 0 {
			return nil, false
		}
		buf = nil
	}
	if len(buf) == 0 {
		return nil, false
	}

	byAddr := make(map[netip.Addr]IPv6Candidate)
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if ifaceName != "" && windows.UTF16PtrToString(aa.FriendlyName) != ifaceName {
			continue
		}
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := ua.Address.IP()
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			norm := addr.Unmap().WithZone("")
			if !norm.Is6() {
				continue
			}
			deprecated := ua.PreferredLifetime == 0 ||
				ua.DadState == windows.IpDadStateDeprecated ||
				ua.DadState == windows.IpDadStateDuplicate ||
				ua.DadState == windows.IpDadStateInvalid
			temporary := ua.SuffixOrigin == windows.IpSuffixOriginRandom
			byAddr[norm] = IPv6Candidate{
				Addr:       norm,
				Deprecated: deprecated,
				Temporary:  temporary,
			}
		}
		if ifaceName != "" {
			break
		}
	}
	return byAddr, true
}
