package owner

import (
	"crypto/rand"
	"net/netip"

	"github.com/ackwrap/acktier/pkg/types"
)

// NewOverlay generates a private pool and an RFC 4193 ULA with a random
// 40-bit Global ID. Subnet 0x77 matches the default IPv4 pool's mnemonic.
func NewOverlay(ipv4 netip.Prefix) (types.Overlay, error) {
	var ipv6 [16]byte
	ipv6[0], ipv6[7] = 0xfd, 0x77
	if _, err := rand.Read(ipv6[1:6]); err != nil {
		return types.Overlay{}, err
	}
	o := types.Overlay{
		IPv4Pool: ipv4,
		IPv6Pool: netip.PrefixFrom(netip.AddrFrom16(ipv6), 64),
	}
	return o, o.Validate()
}
