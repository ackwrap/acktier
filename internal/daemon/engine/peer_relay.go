package engine

import (
	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/pkg/types"
)

// PeerPathHop is a single direction of the selected local path.
type PeerPathHop struct {
	From               string   `json:"from"`
	FromKey            string   `json:"fromKey,omitempty"`
	To                 string   `json:"to"`
	ToKey              string   `json:"toKey,omitempty"`
	Protocol           string   `json:"protocol,omitempty"`
	ConfiguredProtocol string   `json:"configuredProtocol,omitempty"`
	AvailableProtocols []string `json:"availableProtocols,omitempty"`
}

func (e *Engine) meshPathHops(self types.PeerNode, path []types.PublicKey, names map[types.PublicKey]string) []PeerPathHop {
	hops := make([]PeerPathHop, 0, len(path))
	previous, previousName := self.NodeKey, self.Name
	for index, key := range path {
		name := names[key]
		if name == "" {
			name = key.ShortString()
		}
		proto := e.meshRouter.LinkProtocol(previous, key)
		if index == 0 {
			if endpoint, ok := e.meshHopEndpoint(key); ok {
				proto = endpoint.Proto
			}
		}
		hops = append(hops, PeerPathHop{From: previousName, To: name, ToKey: key.String(), Protocol: string(proto)})
		previous, previousName = key, name
	}
	return hops
}

func (e *Engine) loadPeerRelays(saved map[string]types.PublicKey) {
	e.loadPeerRelayState(saved, nil)
}

func (e *Engine) pinnedPeerRelay(target types.PublicKey) types.PublicKey {
	if chain := e.configuredPeerRoute(target); len(chain) > 0 {
		return chain[0].Target
	}
	return types.PublicKey{}
}

// SetPeerRelay selects the first transit peer (or comma-separated hop[@proto] chain) for local traffic to target.
// Auto restores regular path selection. Pinned routes enforce matching symmetric return paths.
func (e *Engine) SetPeerRelay(target, via string) error {
	return e.SetPeerRelayPath(target, via, nil)
}

func (e *Engine) outboundMeshRelay(target types.PublicKey) (mesh.Route, bool) {
	if relay := e.pinnedPeerRelay(target); !relay.IsZero() {
		return e.meshRouter.LookupVia(target, relay)
	}
	return e.meshRouter.LookupRelay(target)
}
