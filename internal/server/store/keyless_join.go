package store

import (
	"encoding/hex"
	"errors"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	keylessRequestTTL = 24 * time.Hour
	maxKeylessPending = 128
)

var ErrKeylessQueueFull = errors.New("too many pending join requests")

// RegisterKeylessNode records a request after the control server has verified
// possession of both device keys. Signed membership supplies its addresses.
func (s *FileStore) RegisterKeylessNode(req types.RegisterRequest) (StoredNode, RegistrationChange, error) {
	var unchanged RegistrationChange
	if req.KeylessProof == nil || req.AuthKey != "" || len(req.KeylessProof.Recovery) != 64 {
		return StoredNode{}, unchanged, ErrInvalidAuthKey
	}
	if _, err := hex.DecodeString(req.KeylessProof.Recovery); err != nil {
		return StoredNode{}, unchanged, ErrInvalidAuthKey
	}
	token := "ntok_" + hashCredential("AckTier keyless node token v1\x00"+req.OwnerNetworkID+"\x00"+
		req.KeylessProof.Recovery+req.MachineKey.String()+req.NodeKey.String())
	s.mu.Lock()
	defer s.finishWrite()
	owner := s.data.Owner
	if owner == nil || (owner.Mode != OwnerTrustedNode && owner.Mode != OwnerManaged) ||
		owner.Trust.NetworkID() != req.OwnerNetworkID {
		return StoredNode{}, unchanged, ErrOwnerNotConfigured
	}
	now := time.Now()
	pending := 0
	for id, node := range s.data.Nodes {
		if !s.keylessPendingLocked(node, now) {
			continue
		}
		if now.Before(node.Node.CreatedAt.Add(keylessRequestTTL)) {
			pending++
			continue
		}
		delete(s.data.Nodes, id)
		s.unindexNodeLocked(node)
		if err := s.commitLocked(stateChange{node: id}); err != nil {
			s.data.Nodes[id] = node
			s.indexNodeLocked(node)
			return StoredNode{}, unchanged, err
		}
	}
	if existing, ok := s.findByMachineKeyLocked(req.MachineKey); ok {
		if !existing.Keyless || existing.Node.NodeKey != req.NodeKey {
			return StoredNode{}, unchanged, ErrNodeAuth
		}
	} else if pending >= maxKeylessPending && (s.owner.verified == nil || !s.owner.verified.Contains(req.NodeKey)) {
		return StoredNode{}, unchanged, ErrKeylessQueueFull
	}
	return s.registerNodeLocked(req, token, nil, nil, true)
}

func (s *FileStore) keylessPendingLocked(sn StoredNode, now time.Time) bool {
	return sn.Keyless && !sn.Node.KeyRevoked && s.data.Owner != nil &&
		(s.owner.verified == nil || !s.owner.verified.Contains(sn.Node.NodeKey)) &&
		!now.Before(s.data.Owner.MemberGrantEnd[sn.Node.NodeKey.String()])
}

func (s *FileStore) keylessRequestExpiredLocked(sn StoredNode, now time.Time) bool {
	return s.keylessPendingLocked(sn, now) && !now.Before(sn.Node.CreatedAt.Add(keylessRequestTTL))
}
