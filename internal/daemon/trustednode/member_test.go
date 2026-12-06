package trustednode

import (
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestNextMemberIPv6RequiresPolicyAndSupport(t *testing.T) {
	policy := owner.Policy{Overlay: types.Overlay{
		IPv4Pool: types.DefaultPrivateIPv4Pool,
		IPv6Pool: netip.MustParsePrefix("fd4a:9d2e:7c81:77::/64"),
	}}
	for _, tc := range []struct {
		name    string
		auto    bool
		support types.IPv6Support
		want    bool
	}{
		{name: "disabled", support: types.IPv6Supported},
		{name: "supported", auto: true, support: types.IPv6Supported, want: true},
		{name: "unavailable", auto: true, support: types.IPv6Unavailable},
		{name: "unreported", auto: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := policy
			policy.AutoIPv6 = tc.auto
			member, err := NextMember(policy, nil, types.PublicKey{1}, "device", tc.support)
			if err != nil || !member.IPv4.Is4() || member.IPv6.IsValid() != tc.want {
				t.Fatalf("unexpected allocation: %+v, %v", member, err)
			}
		})
	}
}
