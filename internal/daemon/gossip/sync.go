package gossip

import (
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

// PolicyDigest summarizes the currently verified signed policy version and
// payload SHA-256 digest for lightweight peer-to-peer gossip comparison.
type PolicyDigest struct {
	Version uint64 `json:"version"`
	Digest  string `json:"digest"`
}

// PolicySyncer verifies, pins, and deduplicates owner-signed policy snapshots
// received over gossip while preventing version rollbacks and equivocation.
type PolicySyncer struct {
	mu         sync.RWMutex
	trust      owner.Trust
	checkpoint owner.Checkpoint
	env        types.OwnerAuthorization
	verified   *owner.Verified
	hasPolicy  bool
}

// NewPolicySyncer constructs a PolicySyncer pinned to trust.
func NewPolicySyncer(trust owner.Trust) *PolicySyncer {
	return &PolicySyncer{trust: trust}
}

// Apply verifies env against the pinned owner trust, enforces expiry and
// monotonic anti-rollback semantics, and updates the active policy if newer.
func (s *PolicySyncer) Apply(env types.OwnerAuthorization, now time.Time) (bool, *owner.Verified, error) {
	return s.ApplyAndPersist(env, now, nil)
}

// ApplyAndPersist advances the checkpoint only after the new envelope is durable.
func (s *PolicySyncer) ApplyAndPersist(env types.OwnerAuthorization, now time.Time, persist func() error) (bool, *owner.Verified, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	verified, err := owner.Verify(s.trust, env)
	if err != nil {
		return false, nil, err
	}
	if !verified.Snapshot.ExpiresAt.After(now) {
		return false, nil, errors.New("owner authorization has expired")
	}

	floor := s.trust.MinimumVersion
	if floor == 0 {
		floor = 1
	}
	if err := s.checkpoint.Check(verified.Checkpoint, floor); err != nil {
		return false, nil, err
	}

	if s.hasPolicy && verified.Checkpoint.Version == s.checkpoint.Version {
		return false, s.verified, nil
	}

	if persist != nil {
		if err := persist(); err != nil {
			return false, nil, err
		}
	}
	s.env = cloneAuthorization(env)
	s.verified = verified
	s.checkpoint = verified.Checkpoint
	s.hasPolicy = true
	return true, verified, nil
}

// Digest returns the version and digest of the currently applied policy, or
// the zero PolicyDigest before any policy has been applied.
func (s *PolicySyncer) Digest() PolicyDigest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return PolicyDigest{
		Version: s.checkpoint.Version,
		Digest:  s.checkpoint.Digest,
	}
}

// Current returns a copy of the active OwnerAuthorization envelope, its
// verified snapshot, and whether a policy has been applied yet.
func (s *PolicySyncer) Current() (types.OwnerAuthorization, *owner.Verified, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.hasPolicy || s.verified == nil {
		return types.OwnerAuthorization{}, nil, false
	}
	return cloneAuthorization(s.env), s.verified, true
}

// BuildNetMap synthesizes a complete types.NetMap for selfKey from the active
// verified policy snapshot, enriching peers with dynamic endpoints and online
// presence learned via gossip/signaling. It returns an error if no policy is
// loaded or if selfKey is not an authorized member (for example after
// revocation).
func (s *PolicySyncer) BuildNetMap(
	selfKey types.PublicKey,
	endpoints map[types.PublicKey][]types.Endpoint,
	online map[types.PublicKey]bool,
) (types.NetMap, error) {
	if selfKey.IsZero() {
		return types.NetMap{}, errors.New("self node key must not be zero")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if !s.hasPolicy || s.verified == nil {
		return types.NetMap{}, errors.New("no verified policy available")
	}
	if !s.verified.Contains(selfKey) {
		return types.NetMap{}, errors.New("local node is not an authorized member of the active policy")
	}

	snap := s.verified.Snapshot
	envCopy := cloneAuthorization(s.env)
	dnsCopy := snap.DNS
	dnsCopy.Nameservers = slices.Clone(snap.DNS.Nameservers)

	nm := types.NetMap{
		Revision:           snap.Version,
		OwnerNetworkID:     snap.NetworkID,
		OwnerAuthorization: &envCopy,
		DNS:                dnsCopy,
		PacketFilter:       slices.Clone(snap.PacketFilter),
		Overlay:            snap.Overlay,
		UpdatedAt:          time.Now().UTC(),
	}

	nm.Peers = make([]types.PeerNode, 0, max(len(snap.Members)-1, 0))
	for _, m := range snap.Members {
		peer := m.Peer()
		peer.Hostname = m.Name
		if eps := endpoints[m.NodeKey]; len(eps) > 0 {
			peer.Endpoints = slices.Clone(eps)
		}
		if m.NodeKey == selfKey {
			peer.Online = true
			nm.Self = peer
			continue
		}
		peer.Online = online[m.NodeKey]
		nm.Peers = append(nm.Peers, peer)
	}
	return nm, nil
}
