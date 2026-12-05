package engine

import (
	"errors"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/pkg/types"
)

// PeerPathHop is a single direction of the selected local path.
type PeerPathHop struct {
	From     string `json:"from"`
	To       string `json:"to"`
	ToKey    string `json:"toKey,omitempty"`
	Protocol string `json:"protocol,omitempty"`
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
	relays := make(map[types.PublicKey]types.PublicKey, len(saved))
	for target, relay := range saved {
		if key, err := types.ParsePublicKey(target); err == nil && !key.IsZero() && !relay.IsZero() && key != relay {
			relays[key] = relay
		}
	}
	e.peerRelays.Store(&relays)
}

func (e *Engine) pinnedPeerRelay(target types.PublicKey) types.PublicKey {
	if relays := e.peerRelays.Load(); relays != nil {
		return (*relays)[target]
	}
	return types.PublicKey{}
}

// SetPeerRelay selects the first transit peer for local traffic to target.
// Auto restores regular path selection. The reverse direction is independent.
func (e *Engine) SetPeerRelay(target, via string) error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if !e.isRunning() {
		return errors.New("node must be authorized to select a peer relay")
	}
	peer, err := e.resolvePeer(strings.ToLower(strings.TrimSpace(target)))
	if err != nil {
		return err
	}

	via = strings.ToLower(strings.TrimSpace(via))
	var relayKey types.PublicKey
	if via != "auto" {
		relay, err := e.resolvePeer(via)
		if err != nil {
			return err
		}
		if relay == peer {
			return errors.New("the relay must differ from the destination")
		}
		if e.peerDirectOnly(peer.nodeKey) || e.manualPeerTransport(peer.nodeKey) != "" {
			return errors.New("set the destination link transport to auto before selecting a relay")
		}
		relay.mu.RLock()
		available := relay.meta.Online && relay.meta.CanRelay
		relay.mu.RUnlock()
		if !available {
			return errors.New("the selected peer is offline or has not enabled relaying")
		}
		relayKey = relay.nodeKey
	}

	relays := e.stateMgr.Get().PeerRelays
	if relayKey.IsZero() {
		delete(relays, peer.nodeKey.String())
	} else {
		if relays == nil {
			relays = make(map[string]types.PublicKey)
		}
		relays[peer.nodeKey.String()] = relayKey
	}
	if err := e.stateMgr.SetPeerRelays(relays); err != nil {
		return err
	}
	peer.resetAutoPathState()
	e.loadPeerRelays(relays)
	e.recomputeMeshRoutes()
	return nil
}

func (e *Engine) outboundMeshRelay(target types.PublicKey) (mesh.Route, bool) {
	if relay := e.pinnedPeerRelay(target); !relay.IsZero() {
		return e.meshRouter.LookupVia(target, relay)
	}
	return e.meshRouter.LookupRelay(target)
}
