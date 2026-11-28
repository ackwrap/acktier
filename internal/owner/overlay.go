package owner

import (
	"crypto/rand"
	"fmt"
	"net/netip"

	"github.com/ackwrap/acktier/pkg/types"
)

// NewOverlay generates a private pool and an RFC 4193 ULA with a random
// 40-bit Global ID. Subnet 0x77 matches the default IPv4 pool's mnemonic.
func NewOverlay(ipv4 netip.Prefix, lastSubnet netip.Addr) (types.Overlay, error) {
	if ipv4.Overlaps(types.OfficialRelayIPv4Prefix) {
		return types.Overlay{}, fmt.Errorf("IPv4 pool overlaps %s, reserved for official relays", types.OfficialRelayIPv4Prefix)
	}
	var ipv6 [16]byte
	ipv6[0], ipv6[7] = 0xfd, 0x77
	if _, err := rand.Read(ipv6[1:6]); err != nil {
		return types.Overlay{}, err
	}
	o := types.Overlay{
		IPv4Pool:       ipv4,
		IPv6Pool:       netip.PrefixFrom(netip.AddrFrom16(ipv6), 64),
		IPv4LastSubnet: lastSubnet,
	}
	return o, o.Validate()
}
