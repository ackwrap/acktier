package owner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/server/acl"
	"github.com/ackwrap/acktier/pkg/types"
)

// Policy is the human-maintained authorization source that the owner reviews
// and signs locally. The center may store and validate drafts of it, but the
// signed Snapshot is produced only by the owner's CLI.
type Policy struct {
	Members     []Member        `json:"members"`
	ACL         types.ACLPolicy `json:"acl"`
	DNS         types.DNSConfig `json:"dns"`
	Overlay     types.Overlay   `json:"overlay,omitzero"`
	AutoIPv6    bool            `json:"autoIPv6,omitempty"` // Automatically assign IPv6 to new members that support it.
	STUNAddr    string          `json:"stunAddr,omitempty"`
	STUNAltAddr string          `json:"stunAltAddr,omitempty"`
}

// InitialPolicy is used only to create a policy, never to fill in fields of
// a saved policy: a missing autoIPv6 in an existing network still means off.
func InitialPolicy(overlay types.Overlay) Policy {
	return Policy{
		Members:  []Member{},
		ACL:      types.ACLPolicy{ACLs: []types.ACLGrantEntry{}},
		DNS:      types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"},
		Overlay:  overlay,
		AutoIPv6: overlay != (types.Overlay{}),
	}
}

// Peers returns the authorized identities used to resolve ACL selectors.
func (p Policy) Peers() []types.PeerNode {
	nodes := make([]types.PeerNode, 0, len(p.Members))
	for _, m := range p.Members {
		nodes = append(nodes, m.Peer())
	}
	return nodes
}

// Rules compiles the explicit ACL and the default ICMP policy for members.
func (p Policy) Rules() ([]types.FilterRule, error) {
	rules, _, err := p.compileRules(false)
	if err != nil {
		return nil, err
	}
	return withMemberICMP(rules, p.memberICMPRules())
}

func (p Policy) compileRules(withOrigins bool) (rules []types.FilterRule, origins []int, err error) {
	if err := acl.Validate(p.ACL); err != nil {
		return nil, nil, fmt.Errorf("invalid ACL: %w", err)
	}
	if withOrigins {
		rules, origins, err = acl.CompileOverlayWithOrigins(p.ACL, p.Peers(), p.Overlay)
	} else {
		rules, err = acl.CompileOverlay(p.ACL, p.Peers(), p.Overlay)
	}
	if err != nil {
		return nil, nil, err
	}
	if len(rules) == 0 {
		rules = []types.FilterRule{DenyAll()}
	}
	return rules, origins, nil
}

// memberICMPRules uses signed member addresses, never advertised subnets.
func (p Policy) memberICMPRules() []types.FilterRule {
	ipv4 := make([]netip.Prefix, 0, len(p.Members))
	var ipv6 []netip.Prefix
	for _, member := range p.Members {
		if member.IPv4.Is4() {
			ipv4 = append(ipv4, netip.PrefixFrom(member.IPv4, 32))
		}
		if member.IPv6.Is6() {
			ipv6 = append(ipv6, netip.PrefixFrom(member.IPv6, 128))
		}
	}
	var defaults []types.FilterRule
	if len(ipv4) != 0 {
		defaults = append(defaults, types.FilterRule{
			Action: types.FilterAccept, IPProto: pktutil.ProtoICMPv4,
			SrcPrefixes: ipv4, DstPrefixes: ipv4,
		})
	}
	if len(ipv6) != 0 {
		defaults = append(defaults, types.FilterRule{
			Action: types.FilterAccept, IPProto: pktutil.ProtoICMPv6,
			SrcPrefixes: ipv6, DstPrefixes: ipv6,
		})
	}
	return defaults
}

// withMemberICMP adds the fallback before the final implicit deny.
func withMemberICMP(rules, defaults []types.FilterRule) ([]types.FilterRule, error) {
	if len(defaults) == 0 {
		return rules, nil
	}
	explicit := rules[:len(rules)-1]
	switch count := len(explicit) + len(defaults); {
	case count > acl.MaxRules:
		return nil, acl.ErrTooComplex
	case count == acl.MaxRules:
		// With nonempty rules, unmatched packets are already denied.
		return slices.Concat(explicit, defaults), nil
	default:
		return slices.Concat(explicit, defaults, rules[len(explicit):]), nil
	}
}

// Snapshot builds the payload that the owner would sign. NetworkID is filled
// in by Sign from the signing key.
func (p Policy) Snapshot(version uint64, expiresAt time.Time) (Snapshot, error) {
	snap, _, err := p.snapshot(version, expiresAt, false)
	return snap, err
}

// Preview returns the validated, unsigned snapshot with source ACL rule numbers.
func (p Policy) Preview() (Snapshot, []int, error) {
	return p.snapshot(1, time.Now().Add(time.Hour), true)
}

func (p Policy) snapshot(version uint64, expiresAt time.Time, withOrigins bool) (Snapshot, []int, error) {
	rules, origins, err := p.compileRules(withOrigins)
	if err != nil {
		return Snapshot{}, nil, err
	}
	rules, err = withMemberICMP(rules, p.memberICMPRules())
	if err != nil {
		return Snapshot{}, nil, err
	}
	s := p.snapshotWithRules(version, expiresAt, rules)
	return s, origins, s.validate()
}

func (p Policy) snapshotWithRules(version uint64, expiresAt time.Time, rules []types.FilterRule) Snapshot {
	return Snapshot{
		Version: version, ExpiresAt: expiresAt, Members: p.Members,
		PacketFilter: rules, DNS: p.DNS, Overlay: p.Overlay, STUNAddr: p.STUNAddr, STUNAltAddr: p.STUNAltAddr,
	}
}

// MatchesSnapshot reports whether p is the source of a signed snapshot,
// including older snapshots with no default or only the IPv4 default.
func (p Policy) MatchesSnapshot(active Snapshot) bool {
	rules, _, err := p.compileRules(false)
	if err != nil {
		return false
	}
	candidate := p.snapshotWithRules(active.Version, active.ExpiresAt, rules)
	candidate.NetworkID = active.NetworkID
	encoded, err := json.Marshal(active)
	if err != nil {
		return false
	}
	matches := func() bool {
		current, err := json.Marshal(candidate)
		return err == nil && bytes.Equal(current, encoded)
	}
	if matches() {
		return true
	}
	defaults := p.memberICMPRules()
	if len(defaults) == 2 {
		candidate.PacketFilter, err = withMemberICMP(rules, defaults[:1])
		if err == nil && matches() {
			return true
		}
	}
	candidate.PacketFilter, err = withMemberICMP(rules, defaults)
	return err == nil && matches()
}

// Check reports whether the owner's CLI would accept this policy for signing.
func (p Policy) Check() error {
	_, err := p.Snapshot(1, time.Now().Add(time.Hour))
	return err
}
