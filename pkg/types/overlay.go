package types

import (
	"errors"
	"math/bits"
	"net/netip"
)

// Overlay describes a network's virtual address pools. The zero value denotes
// the legacy pools in authorizations issued before address pools were signed.
type Overlay struct {
	IPv4Pool       netip.Prefix `json:"ipv4Pool"` // First /24, including MagicDNS.
	IPv6Pool       netip.Prefix `json:"ipv6Pool"`
	IPv4LastSubnet netip.Addr   `json:"ipv4LastSubnet,omitzero"` // Optional last /24 network address in the same /16.
}

var (
	DefaultPrivateIPv4Pool       = netip.MustParsePrefix("10.77.77.0/24")
	DefaultPrivateIPv4LastSubnet = netip.MustParseAddr("10.77.253.0")
	OfficialRelayIPv4Prefix      = netip.MustParsePrefix("10.77.254.0/23")
	legacyDNS4                   = netip.MustParseAddr("100.100.100.100")
	legacyDNS6                   = netip.MustParseAddr("fd7a:115c:a1e0::53")
)

func (o Overlay) Validate() error {
	if o == (Overlay{}) {
		return nil
	}
	if !o.IPv4Pool.Addr().Is4() || !o.IPv4Pool.Addr().IsPrivate() ||
		o.IPv4Pool.Bits() != 24 || o.IPv4Pool.Masked() != o.IPv4Pool {
		return errors.New("overlay IPv4 pool must be a canonical RFC 1918 /24")
	}
	first, last := o.IPv4Pool.Addr(), o.IPv4LastSubnet
	if last.IsValid() && (!last.Is4() || last.As4()[3] != 0 ||
		last.Compare(first) <= 0 || !netip.PrefixFrom(first, 16).Contains(last)) {
		return errors.New("overlay ipv4LastSubnet must be the network address of a later /24 in the same /16")
	}
	// Keep old signed single-/24 networks valid. New pools cannot expand
	// into the address space reserved for the official relay service.
	if last.IsValid() && o.Overlaps(OfficialRelayIPv4Prefix) {
		return errors.New("overlay IPv4 range overlaps 10.77.254.0/23, reserved for official relays")
	}
	if !o.IPv6Pool.Addr().Is6() || o.IPv6Pool.Addr().As16()[0] != 0xfd ||
		o.IPv6Pool.Bits() != 64 || o.IPv6Pool.Masked() != o.IPv6Pool {
		return errors.New("overlay IPv6 pool must be a canonical locally assigned ULA /64")
	}
	return nil
}

// Pools returns the primary IPv4 prefix and the IPv6 pool. Use IPv4Prefixes
// when installing routes for the full IPv4 range.
func (o Overlay) Pools() (v4, v6 netip.Prefix) {
	if o == (Overlay{}) {
		return OverlayIPv4Prefix, OverlayIPv6Prefix
	}
	return o.IPv4Pool, o.IPv6Pool
}

func (o Overlay) Contains(ip netip.Addr) bool {
	v4, v6 := o.Pools()
	ip = ip.Unmap()
	if v4.Addr().Is4() && o.IPv4LastSubnet.Is4() && ip.Is4() {
		subnet := netip.PrefixFrom(ip, 24).Masked().Addr()
		return subnet.Compare(v4.Addr()) >= 0 && subnet.Compare(o.IPv4LastSubnet) <= 0
	}
	return v4.Contains(ip) || v6.Contains(ip)
}

// Overlaps reports whether a prefix intersects either address pool.
func (o Overlay) Overlaps(p netip.Prefix) bool {
	v4, v6 := o.Pools()
	if v4.Overlaps(p) || v6.Overlaps(p) {
		return true
	}
	// If p starts before the range and overlaps it, it already overlaps v4.
	return o.IPv4LastSubnet.Is4() && p.Addr().Is4() && o.Contains(p.Masked().Addr())
}

// IPv4Prefixes covers the full IPv4 range with the fewest CIDR prefixes.
func (o Overlay) IPv4Prefixes() []netip.Prefix {
	first, _ := o.Pools()
	if !o.IPv4LastSubnet.Is4() || !first.Addr().Is4() {
		return []netip.Prefix{first}
	}
	addr := first.Addr().As4()
	end := int(o.IPv4LastSubnet.As4()[2]) + 1
	var prefixes []netip.Prefix
	for subnet := int(addr[2]); subnet < end; {
		// Take the largest aligned block of /24s that fits before end.
		width := min(bits.TrailingZeros8(byte(subnet)), bits.Len(uint(end-subnet))-1)
		addr[2] = byte(subnet)
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4(addr), 24-width))
		subnet += 1 << width
	}
	return prefixes
}

func (o Overlay) IPv4RangeString() string {
	first, _ := o.Pools()
	if !o.IPv4LastSubnet.Is4() {
		return first.String()
	}
	last := o.IPv4LastSubnet.As4()
	last[3] = 255
	return first.Addr().String() + "–" + netip.AddrFrom4(last).String()
}

// DNSAddrs returns the two reserved MagicDNS addresses. The IPv6 suffix
// is written in hex, matching the decimal IPv4 suffix on sight.
func (o Overlay) DNSAddrs() (v4, v6 netip.Addr) {
	if o == (Overlay{}) {
		return legacyDNS4, legacyDNS6
	}
	if !o.IPv4Pool.Addr().Is4() || !o.IPv6Pool.Addr().Is6() {
		return netip.Addr{}, netip.Addr{}
	}
	a4, a6 := o.IPv4Pool.Addr().As4(), o.IPv6Pool.Addr().As16()
	a4[3], a6[15] = 53, 0x53
	return netip.AddrFrom4(a4), netip.AddrFrom16(a6)
}

func (o Overlay) IsDNSAddr(ip netip.Addr) bool {
	v4, v6 := o.DNSAddrs()
	return ip.IsValid() && (ip == v4 || ip == v6)
}

func (o Overlay) IsMemberAddr(ip netip.Addr) bool {
	if !o.Contains(ip) || ip.Is4In6() || ip.Zone() != "" || o.IsDNSAddr(ip) {
		return false
	}
	if o == (Overlay{}) {
		return true
	}
	if ip.Is4() {
		host := ip.As4()[3]
		return host != 0 && host != 255
	}
	return ip != o.IPv6Pool.Addr()
}

// PairedIPv6 mirrors the IPv4 host number as IPv6 hex digits: .23 -> ::23.
// Additional /24s include the subnet number, e.g. 10.77.78.23 -> ::78:23.
func (o Overlay) PairedIPv6(ip netip.Addr) netip.Addr {
	if o == (Overlay{}) || !ip.Is4() || !o.IsMemberAddr(ip) || !o.IPv6Pool.Addr().Is6() {
		return netip.Addr{}
	}
	v4 := ip.As4()
	a6 := o.IPv6Pool.Addr().As16()
	a6[14], a6[15] = decimalOctet(v4[3])
	if v4[2] != o.IPv4Pool.Addr().As4()[2] {
		a6[12], a6[13] = decimalOctet(v4[2])
	}
	return netip.AddrFrom16(a6)
}

func decimalOctet(n byte) (byte, byte) {
	return n / 100, ((n / 10) % 10 << 4) | n%10
}
