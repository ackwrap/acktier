package owner

import (
	"crypto/rand"
	"fmt"
	"net/netip"

	"github.com/ackwrap/acktier/pkg/types"
)

// NewOverlay generates a private pool and an RFC 4193 ULA with a random
// 40-bit Global ID and a random 16-bit subnet ID.
func NewOverlay(ipv4 netip.Prefix, lastSubnet netip.Addr) (types.Overlay, error) {
	if ipv4.Overlaps(types.OfficialRelayIPv4Prefix) {
		return types.Overlay{}, fmt.Errorf("IPv4 pool overlaps %s, reserved for official relays", types.OfficialRelayIPv4Prefix)
	}
	var ipv6 [16]byte
	ipv6[0] = 0xfd
	if _, err := rand.Read(ipv6[1:8]); err != nil {
		return types.Overlay{}, err
	}
	o := types.Overlay{
		IPv4Pool:       ipv4,
		IPv6Pool:       netip.PrefixFrom(netip.AddrFrom16(ipv6), 64),
		IPv4LastSubnet: lastSubnet,
	}
	return o, o.Validate()
}

// AllocateMemberIPv6 uses only the first /118 of the signed /64 for automatic
// assignments. Manual and previously signed members can use the rest of the /64.
func AllocateMemberIPv6(o types.Overlay, ipv4 netip.Addr, used map[netip.Addr]bool) (netip.Addr, error) {
	base := o.IPv6Pool.Addr()
	if !base.Is6() || !o.IsMemberAddr(ipv4) || !ipv4.Is4() {
		return netip.Addr{}, fmt.Errorf("invalid overlay or member IPv4 for IPv6 allocation")
	}
	pool := netip.PrefixFrom(base, 118)
	if preferred := o.PairedIPv6(ipv4); pool.Contains(preferred) && !used[preferred] {
		return preferred, nil
	}
	_, dns := o.DNSAddrs()
	for ip := base.Next(); pool.Contains(ip); ip = ip.Next() {
		if ip != dns && !used[ip] {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("automatic IPv6 pool %s is exhausted", pool)
}
