package state

import (
	"bytes"
	"slices"

	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

// DecentralizedState persists zero-Center P2P mesh configuration, pinned owner
// identity, signaling material, and latest verified policy authorization.
// The parent ConfigState file is written via secfile.WritePrivate (0600 owner-only).
type DecentralizedState struct {
	Enabled       bool                      `json:"enabled"`
	IsAdmin       bool                      `json:"isAdmin,omitempty"`
	OwnerPubKey   []byte                    `json:"ownerPubKey,omitempty"`
	OwnerPrivKey  []byte                    `json:"ownerPrivKey,omitempty"`
	RendezvousKey []byte                    `json:"rendezvousKey,omitempty"`
	Policy        *owner.Policy             `json:"policy,omitempty"`
	Authorization *types.OwnerAuthorization `json:"authorization,omitempty"`
	Relays        []string                  `json:"relays,omitempty"`
	Seeds         []string                  `json:"seeds,omitempty"`
	AutoIPv6      bool                      `json:"autoIpv6,omitempty"`
	PendingInvite string                    `json:"pendingInvite,omitempty"`
	Admissions    gossip.Admissions         `json:"admissions,omitempty"`
}

// Clone returns a deep copy of DecentralizedState so callers cannot mutate shared state.
func (d *DecentralizedState) Clone() *DecentralizedState {
	if d == nil {
		return nil
	}
	cp := *d
	cp.OwnerPubKey = bytes.Clone(d.OwnerPubKey)
	cp.OwnerPrivKey = bytes.Clone(d.OwnerPrivKey)
	cp.RendezvousKey = bytes.Clone(d.RendezvousKey)
	cp.Relays = slices.Clone(d.Relays)
	cp.Seeds = slices.Clone(d.Seeds)
	cp.Admissions = d.Admissions.Clone()
	if d.Policy != nil {
		p := cloneOwnerPolicy(*d.Policy)
		cp.Policy = &p
	}
	if d.Authorization != nil {
		auth := types.OwnerAuthorization{
			Payload:   bytes.Clone(d.Authorization.Payload),
			Signature: bytes.Clone(d.Authorization.Signature),
		}
		cp.Authorization = &auth
	}
	return &cp
}

func cloneOwnerPolicy(p owner.Policy) owner.Policy {
	out := p
	if p.Members != nil {
		out.Members = make([]owner.Member, len(p.Members))
		for i, m := range p.Members {
			mc := m
			mc.Routes = slices.Clone(m.Routes)
			mc.Tags = slices.Clone(m.Tags)
			out.Members[i] = mc
		}
	}
	out.DNS.Nameservers = slices.Clone(p.DNS.Nameservers)
	out.ACL.ACLs = slices.Clone(p.ACL.ACLs)
	if p.ACL.Groups != nil {
		out.ACL.Groups = make(map[string][]string, len(p.ACL.Groups))
		for k, v := range p.ACL.Groups {
			out.ACL.Groups[k] = slices.Clone(v)
		}
	}
	if p.ACL.Hosts != nil {
		out.ACL.Hosts = make(map[string]string, len(p.ACL.Hosts))
		for k, v := range p.ACL.Hosts {
			out.ACL.Hosts[k] = v
		}
	}
	return out
}
