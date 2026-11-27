package types

import (
	"errors"
	"net/netip"
)

// Overlay describes a network's virtual address pools. The zero value denotes
// the legacy pools in authorizations issued before address pools were signed.
type Overlay struct {
	IPv4Pool netip.Prefix `json:"ipv4Pool"`
	IPv6Pool netip.Prefix `json:"ipv6Pool"`
}

var (
	DefaultPrivateIPv4Pool = netip.MustParsePrefix("10.77.77.0/24")
	legacyDNS4             = netip.MustParseAddr("100.100.100.100")
	legacyDNS6             = netip.MustParseAddr("fd7a:115c:a1e0::53")
)

func (o Overlay) Validate() error {
	if o == (Overlay{}) {
		return nil
	}
	if !o.IPv4Pool.Addr().Is4() || !o.IPv4Pool.Addr().IsPrivate() ||
		o.IPv4Pool.Bits() != 24 || o.IPv4Pool.Masked() != o.IPv4Pool {
		return errors.New("overlay IPv4 pool must be a canonical RFC 1918 /24")
	}
	if !o.IPv6Pool.Addr().Is6() || o.IPv6Pool.Addr().As16()[0] != 0xfd ||
		o.IPv6Pool.Bits() != 64 || o.IPv6Pool.Masked() != o.IPv6Pool {
		return errors.New("overlay IPv6 pool must be a canonical locally assigned ULA /64")
	}
	return nil
}

func (o Overlay) Pools() (v4, v6 netip.Prefix) {
	if o == (Overlay{}) {
		return OverlayIPv4Prefix, OverlayIPv6Prefix
	}
	return o.IPv4Pool, o.IPv6Pool
}

func (o Overlay) Contains(ip netip.Addr) bool {
	v4, v6 := o.Pools()
	ip = ip.Unmap()
	return v4.Contains(ip) || v6.Contains(ip)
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
func (o Overlay) PairedIPv6(ip netip.Addr) netip.Addr {
	if o == (Overlay{}) || !ip.Is4() || !o.IsMemberAddr(ip) || !o.IPv6Pool.Addr().Is6() {
		return netip.Addr{}
	}
	host := ip.As4()[3]
	a6 := o.IPv6Pool.Addr().As16()
	a6[14], a6[15] = host/100, ((host/10)%10)<<4|host%10
	return netip.AddrFrom16(a6)
}
