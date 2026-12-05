package owner

import (
	"errors"

	"github.com/ackwrap/acktier/pkg/types"
)

const CenterNodeName = "acktier-center"

// IncludeCenterNode reserves the first address in a new network for its center.
// The resulting policy still has to be signed by the selected owner.
func (p *Policy) IncludeCenterNode(key types.PublicKey) error {
	if key.IsZero() {
		return nil
	}
	ip := p.Overlay.IPv4Pool.Addr().Next()
	if !p.Overlay.IsMemberAddr(ip) {
		return errors.New("cannot reserve the first overlay IPv4 for the center node")
	}
	for _, m := range p.Members {
		if m.NodeKey == key && m.ID == 1 && m.IPv4 == ip {
			return nil
		}
		if m.NodeKey == key || m.ID == 1 || m.IPv4 == ip || m.Name == CenterNodeName {
			return errors.New("initial policy must reserve member ID 1 and the first overlay IPv4 for the center node")
		}
	}
	p.Members = append([]Member{{ID: 1, NodeKey: key, Name: CenterNodeName, IPv4: ip}}, p.Members...)
	return nil
}

func (v *Verified) HasFirstCenterNode(key types.PublicKey) bool {
	for _, m := range v.Snapshot.Members {
		if m.NodeKey == key {
			return m.ID == 1 && m.IPv4 == v.Snapshot.Overlay.IPv4Pool.Addr().Next()
		}
	}
	return false
}
