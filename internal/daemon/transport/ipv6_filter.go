package transport

import (
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	defaultMaxPreferredIPv6 = 2

	linuxIFAFTemporary  uint32 = 0x01
	linuxIFAFDeprecated uint32 = 0x20
)

// IPv6Candidate represents a local IPv6 address along with OS-reported
// deprecation and temporary (RFC 4941 privacy extension) flags.
type IPv6Candidate struct {
	Addr       netip.Addr
	Deprecated bool
	Temporary  bool
}

// isPreferredPublicIPv6 reports whether addr is a routable global unicast IPv6
// address suitable for direct peer-to-peer connectivity (excluding IPv4,
// unspecified, loopback, link-local, multicast, and ULA fc00::/7).
func isPreferredPublicIPv6(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if !addr.Is6() {
		return false
	}
	if addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsPrivate() {
		return false
	}
	return addr.IsGlobalUnicast()
}

// FilterPreferredIPv6 filters out invalid, non-IPv6, unspecified, loopback,
// link-local (fe80::/10), multicast, ULA (fc00::/7), and deprecated addresses,
// deduplicates by unmapped IPv6 address, and orders stable global unicast IPv6
// addresses (Temporary == false) ahead of temporary privacy IPv6 addresses
// (Temporary == true) with deterministic tie-breaking.
//
// If maxCount <= 0, it defaults to 2.
func FilterPreferredIPv6(candidates []IPv6Candidate, maxCount int) []netip.Addr {
	if maxCount <= 0 {
		maxCount = defaultMaxPreferredIPv6
	}
	if len(candidates) == 0 {
		return nil
	}

	seen := make(map[netip.Addr]int, len(candidates))
	kept := make([]IPv6Candidate, 0, len(candidates))
	for _, cand := range candidates {
		if cand.Deprecated || !isPreferredPublicIPv6(cand.Addr) {
			continue
		}
		addr := cand.Addr.Unmap().WithZone("")
		if idx, ok := seen[addr]; ok {
			// If the same address is observed as both stable and temporary, prefer stable.
			if !cand.Temporary && kept[idx].Temporary {
				kept[idx].Temporary = false
			}
			continue
		}
		seen[addr] = len(kept)
		kept = append(kept, IPv6Candidate{
			Addr:      addr,
			Temporary: cand.Temporary,
		})
	}
	if len(kept) == 0 {
		return nil
	}

	slices.SortStableFunc(kept, func(a, b IPv6Candidate) int {
		if a.Temporary != b.Temporary {
			if !a.Temporary {
				return -1
			}
			return 1
		}
		return a.Addr.Compare(b.Addr)
	})

	if len(kept) > maxCount {
		kept = kept[:maxCount]
	}
	out := make([]netip.Addr, len(kept))
	for i, c := range kept {
		out[i] = c.Addr
	}
	return out
}

// PreferredPublicIPv6Addrs inspects active non-loopback network interfaces
// (skipping excludeIfName when non-empty), classifies IPv6 flags per platform,
// and returns up to maxPerIface preferred global unicast IPv6 addresses per
// interface (deduplicated across interfaces).
func PreferredPublicIPv6Addrs(excludeIfName string, maxPerIface int) []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	var out []netip.Addr
	globalSeen := make(map[netip.Addr]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if excludeIfName != "" && iface.Name == excludeIfName {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil || len(ifAddrs) == 0 {
			continue
		}

		v6Addrs := make([]netip.Addr, 0, len(ifAddrs))
		for _, a := range ifAddrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				addr = addr.Unmap().WithZone("")
				if addr.Is6() {
					v6Addrs = append(v6Addrs, addr)
				}
			}
		}
		if len(v6Addrs) == 0 {
			continue
		}

		classified := classifyInterfaceIPv6(iface.Name, v6Addrs)
		preferred := FilterPreferredIPv6(classified, maxPerIface)
		for _, addr := range preferred {
			if _, exists := globalSeen[addr]; exists {
				continue
			}
			globalSeen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	return out
}

func classifyInterfaceIPv6Fallback(addrs []netip.Addr) []IPv6Candidate {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]IPv6Candidate, 0, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() {
			out = append(out, IPv6Candidate{})
			continue
		}
		out = append(out, IPv6Candidate{Addr: addr.Unmap().WithZone("")})
	}
	return out
}

// parseProcNetIfInet6 parses Linux /proc/net/if_inet6 text into a nested map:
// interface name -> unmapped IPv6 address -> IPv6Candidate flags.
//
// Each line has 6 whitespace-separated columns:
//
//	<32-hex IPv6> <ifindex-hex> <prefixlen-hex> <scope-hex> <flags-hex> <ifname>
//
// Column 5 (index 4) holds Linux IFA_F_* flags in hex:
//   - 0x01 = IFA_F_TEMPORARY
//   - 0x20 = IFA_F_DEPRECATED
func parseProcNetIfInet6(content string) map[string]map[netip.Addr]IPv6Candidate {
	result := make(map[string]map[netip.Addr]IPv6Candidate)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		addrHex := fields[0]
		if len(addrHex) != 32 {
			continue
		}
		raw, err := hex.DecodeString(addrHex)
		if err != nil || len(raw) != 16 {
			continue
		}
		var b16 [16]byte
		copy(b16[:], raw)
		addr := netip.AddrFrom16(b16).Unmap()

		flags64, err := strconv.ParseUint(fields[4], 16, 32)
		if err != nil {
			continue
		}
		flags := uint32(flags64)
		ifName := fields[5]

		byAddr := result[ifName]
		if byAddr == nil {
			byAddr = make(map[netip.Addr]IPv6Candidate)
			result[ifName] = byAddr
		}
		byAddr[addr] = IPv6Candidate{
			Addr:       addr,
			Deprecated: flags&linuxIFAFDeprecated != 0,
			Temporary:  flags&linuxIFAFTemporary != 0,
		}
	}
	return result
}

// classifyInterfaceIPv6FromProc attaches Linux /proc/net/if_inet6 flags to addrs
// belonging to ifaceName, falling back to non-deprecated/non-temporary when an
// interface or address is absent from the parsed table.
func classifyInterfaceIPv6FromProc(content, ifaceName string, addrs []netip.Addr) []IPv6Candidate {
	if len(addrs) == 0 {
		return nil
	}
	parsed := parseProcNetIfInet6(content)
	byAddr := parsed[ifaceName]
	if len(byAddr) == 0 {
		return classifyInterfaceIPv6Fallback(addrs)
	}
	out := make([]IPv6Candidate, 0, len(addrs))
	for _, addr := range addrs {
		if !addr.IsValid() {
			out = append(out, IPv6Candidate{})
			continue
		}
		norm := addr.Unmap().WithZone("")
		if cand, ok := byAddr[norm]; ok {
			out = append(out, cand)
		} else {
			out = append(out, IPv6Candidate{Addr: norm})
		}
	}
	return out
}
