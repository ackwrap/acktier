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

// Peers returns the authorized identities used to resolve ACL selectors.
func (p Policy) Peers() []types.PeerNode {
	nodes := make([]types.PeerNode, 0, len(p.Members))
	for _, m := range p.Members {
		nodes = append(nodes, m.Peer())
	}
	return nodes
}

// Rules compiles the explicit ACL and the default IPv4 ICMP policy for members.
func (p Policy) Rules() ([]types.FilterRule, error) {
	rules, _, err := p.compileRules(false)
	if err != nil {
		return nil, err
	}
	return p.withMemberICMP(rules), nil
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

// withMemberICMP adds a fallback after explicit rules, before the implicit
// deny. Only signed member addresses qualify, never advertised subnets.
func (p Policy) withMemberICMP(rules []types.FilterRule) []types.FilterRule {
	members := make([]netip.Prefix, 0, len(p.Members))
	for _, member := range p.Members {
		if member.IPv4.Is4() {
			members = append(members, netip.PrefixFrom(member.IPv4, 32))
		}
	}
	if len(members) == 0 {
		return rules
	}
	icmp := types.FilterRule{
		Action: types.FilterAccept, IPProto: pktutil.ProtoICMPv4,
		SrcPrefixes: members, DstPrefixes: members,
	}
	if len(rules) == acl.MaxRules {
		// With nonempty rules, unmatched packets are already denied.
		rules[len(rules)-1] = icmp
		return rules
	}
	return slices.Insert(rules, len(rules)-1, icmp)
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
	s := p.snapshotWithRules(version, expiresAt, p.withMemberICMP(rules))
	return s, origins, s.validate()
}

func (p Policy) snapshotWithRules(version uint64, expiresAt time.Time, rules []types.FilterRule) Snapshot {
	return Snapshot{
		Version: version, ExpiresAt: expiresAt, Members: p.Members,
		PacketFilter: rules, DNS: p.DNS, Overlay: p.Overlay, STUNAddr: p.STUNAddr, STUNAltAddr: p.STUNAltAddr,
	}
}

// MatchesSnapshot reports whether p is the source of a signed snapshot,
// including snapshots published before the member ICMP default was added.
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
	candidate.PacketFilter = p.withMemberICMP(rules)
	return matches()
}

// Check reports whether the owner's CLI would accept this policy for signing.
func (p Policy) Check() error {
	_, err := p.Snapshot(1, time.Now().Add(time.Hour))
	return err
}
