package owner

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/server/acl"
	"github.com/ackwrap/acktier/pkg/types"
)

// Member is an owner-approved identity, not a copy of untrusted PeerNode metadata.
type Member struct {
	ID      types.NodeID    `json:"id"`
	NodeKey types.PublicKey `json:"nodeKey"`
	Name    string          `json:"name"`
	IPv4    netip.Addr      `json:"ipv4"`
	IPv6    netip.Addr      `json:"ipv6,omitempty"`
	Routes  []netip.Prefix  `json:"routes,omitempty"`
	Tags    []string        `json:"tags,omitempty"`
}

// Snapshot is the entire authorization for one network, signed independently
// of dynamic candidate endpoints, link costs and the transport's revision.
type Snapshot struct {
	NetworkID    string             `json:"networkId"`
	Version      uint64             `json:"version"`
	ExpiresAt    time.Time          `json:"expiresAt"`
	Members      []Member           `json:"members"`
	PacketFilter []types.FilterRule `json:"packetFilter"`
	DNS          types.DNSConfig    `json:"dns"`
	Overlay      types.Overlay      `json:"overlay,omitzero"`
	STUNAddr     string             `json:"stunAddr,omitempty"`
	STUNAltAddr  string             `json:"stunAltAddr,omitempty"`
}

// SamePolicy compares all signed fields except the publication version and expiry.
func (s Snapshot) SamePolicy(other Snapshot) bool {
	s.Version, other.Version = 0, 0
	s.ExpiresAt, other.ExpiresAt = time.Time{}, time.Time{}
	return reflect.DeepEqual(s, other)
}

// Peer builds the authorized identity and allowed source prefixes.
func (m Member) Peer() types.PeerNode {
	n := types.PeerNode{
		ID: m.ID, Name: m.Name, NodeKey: m.NodeKey, IPv4: m.IPv4, IPv6: m.IPv6,
		ApprovedRoutes: m.Routes, Tags: m.Tags,
	}
	if m.IPv4.IsValid() {
		n.AllowedIPs = append(n.AllowedIPs, netip.PrefixFrom(m.IPv4, 32))
	}
	if m.IPv6.IsValid() {
		n.AllowedIPs = append(n.AllowedIPs, netip.PrefixFrom(m.IPv6, 128))
	}
	for _, rt := range m.Routes {
		if rt.Bits() > 0 {
			n.AllowedIPs = append(n.AllowedIPs, rt)
		}
	}
	return n
}

func DenyAll() types.FilterRule {
	all := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	return types.FilterRule{Action: types.FilterDrop, SrcPrefixes: all, DstPrefixes: all}
}

func (s Snapshot) validate() error {
	if err := s.Overlay.Validate(); err != nil {
		return err
	}
	if len(s.Members) > 512 {
		return errors.New("owner authorization supports at most 512 members")
	}
	if s.Version == 0 || s.ExpiresAt.IsZero() || len(s.PacketFilter) > acl.MaxRules {
		return errors.New("invalid authorization version, expiry, or size")
	}
	if len(s.PacketFilter) == 0 { // An empty filter in the legacy engine would allow all.
		return errors.New("owner authorization must contain a nonempty packet filter")
	}
	for _, f := range s.PacketFilter {
		if f.Action != types.FilterAccept && f.Action != types.FilterDrop {
			return errors.New("invalid authorization filter action")
		}
		if !validPrefixes(f.SrcPrefixes) || !validPrefixes(f.DstPrefixes) || f.DstPortEnd < f.DstPortStart {
			return errors.New("invalid authorization filter prefixes or ports")
		}
	}
	if s.DNS.MagicDNSSuffix != "" && !isDNSName(s.DNS.MagicDNSSuffix) {
		return errors.New("invalid MagicDNS suffix")
	}
	for _, addr := range []string{s.STUNAddr, s.STUNAltAddr} {
		if addr == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
			return errors.New("signed STUN addresses must be literal IP:port values")
		}
	}
	keys := make(map[types.PublicKey]bool)
	ids := make(map[types.NodeID]bool)
	names := make(map[string]bool)
	ips := make(map[netip.Addr]bool)
	for _, m := range s.Members {
		if m.ID == 0 || m.NodeKey.IsZero() || keys[m.NodeKey] || ids[m.ID] || names[m.Name] ||
			!ValidMemberName(m.Name) {
			return fmt.Errorf("invalid or duplicate authorization member %q", m.Name)
		}
		if !m.IPv4.Is4() || !s.Overlay.IsMemberAddr(m.IPv4) || ips[m.IPv4] {
			return fmt.Errorf("invalid or duplicate member IPv4 for %q", m.Name)
		}
		if m.IPv6.IsValid() {
			if !m.IPv6.Is6() || !s.Overlay.IsMemberAddr(m.IPv6) || ips[m.IPv6] {
				return fmt.Errorf("invalid or duplicate member IPv6 for %q", m.Name)
			}
			ips[m.IPv6] = true
		}
		keys[m.NodeKey], ids[m.ID], names[m.Name], ips[m.IPv4] = true, true, true, true
		if len(m.Routes) > 64 {
			return fmt.Errorf("too many routes for %q", m.Name)
		}
		for _, p := range m.Routes {
			if p != p.Masked() || s.Overlay.OverlapsOrSpecial(p) {
				return fmt.Errorf("invalid approved route %s for %q", p, m.Name)
			}
		}
	}
	return nil
}

// ValidMemberName reports whether name is a single usable MagicDNS label.
func ValidMemberName(name string) bool {
	return name != "localhost" && !strings.Contains(name, ".") && isDNSName(name)
}

func validPrefixes(prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 {
		return false
	}
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() {
			return false
		}
	}
	return true
}

// Project builds a NetMap from verified authority. Only explicitly listed
// transport fields from a dynamic map may influence it, and only by key.
func (v *Verified) Project(hints types.NetMap, self types.PublicKey, relay types.RelayNode) types.NetMap {
	candidates := make(map[types.PublicKey]types.PeerNode)
	for _, p := range hints.Peers {
		if v.Contains(p.NodeKey) {
			candidates[p.NodeKey] = p
		}
	}
	relay.STUNAddr, relay.STUNAltAddr = v.Snapshot.STUNAddr, v.Snapshot.STUNAltAddr
	nm := types.NetMap{
		OwnerNetworkID: v.Snapshot.NetworkID,
		Revision:       hints.Revision, UpdatedAt: hints.UpdatedAt,
		PacketFilter: v.Snapshot.PacketFilter, DNS: v.Snapshot.DNS, Overlay: v.Snapshot.Overlay,
		Relays: []types.RelayNode{relay},
	}
	for _, m := range v.Snapshot.Members {
		p := m.Peer()
		if p.NodeKey == self {
			if hints.Self.NodeKey == self {
				p.Hostname = types.NormalizeHostname(hints.Self.Hostname)
			}
			nm.Self = p
			continue
		}
		hint := candidates[p.NodeKey]
		// A display label is an unsigned hint. Name and routes stay signed.
		p.Hostname = types.NormalizeHostname(hint.Hostname)
		p.Online, p.CanRelay = hint.Online, hint.CanRelay
		p.MeshSourceRoute = hint.MeshSourceRoute
		p.Endpoints = hint.Endpoints
		if hint.Links != nil {
			p.Links = make([]types.PeerLink, 0, len(hint.Links))
		}
		for _, link := range hint.Links {
			if v.Contains(link.Target) {
				p.Links = append(p.Links, link)
			}
		}
		nm.Peers = append(nm.Peers, p)
	}
	return nm
}
