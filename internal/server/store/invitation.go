package store

import (
	"encoding/hex"
	"errors"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

const MaxInvitationTTL = 24 * time.Hour

var ErrInvitationUnavailable = errors.New("invitation was revoked, expired, or is no longer pending for this device")

func (s *FileStore) CreateInvitation(label string, ttl time.Duration, audit ...AuditEntry) (types.PreAuthKey, error) {
	if ttl <= 0 || ttl > MaxInvitationTTL {
		return types.PreAuthKey{}, errors.New("invalid invitation lifetime")
	}
	return s.createPreAuthKey(types.PreAuthKey{Label: label, Direct: true}, ttl, audit...)
}

func inviteToken(req types.RegisterRequest) string {
	if req.AuthKey == "" || len(req.InviteRecovery) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(req.InviteRecovery); err != nil {
		return ""
	}
	return "ntok_" + hashCredential("AckTier invite token v1\x00"+req.AuthKey+"\x00"+req.InviteRecovery+
		req.MachineKey.String()+req.NodeKey.String())
}

func (s *FileStore) recoverInviteTokenLocked(node StoredNode, req types.RegisterRequest) string {
	if node.InviteID == "" || node.Node.KeyRevoked || node.Node.NodeKey != req.NodeKey {
		return ""
	}
	key, ok := s.data.PreAuthKeys[node.InviteID]
	if !ok || !key.Direct || key.Revoked || !time.Now().Before(key.ExpiresAt) ||
		!matchesCredential(key.KeyHash, req.AuthKey) {
		return ""
	}
	token := inviteToken(req)
	if !matchesCredential(node.TokenHash, token) {
		return ""
	}
	return token
}

func (s *FileStore) PendingInvitation(id types.NodeID, key types.PublicKey, now time.Time) (StoredNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pendingInvitationLocked(id, key, now)
}

func (s *FileStore) pendingInvitationLocked(id types.NodeID, key types.PublicKey, now time.Time) (StoredNode, bool) {
	node, ok := s.data.Nodes[id]
	invite := s.data.PreAuthKeys[node.InviteID]
	return node, ok && node.InvitePending && !node.Node.KeyRevoked && node.Node.NodeKey == key &&
		invite.Direct && !invite.Revoked && now.Before(invite.ExpiresAt)
}

// PublishManagedInvitation verifies that both the reviewed policy base and the
// invite claim still match. Publication and completion share one commit.
func (s *FileStore) PublishManagedInvitation(env types.OwnerAuthorization, policy owner.Policy, base owner.Checkpoint,
	id types.NodeID, key types.PublicKey, now time.Time, audit ...AuditEntry,
) ([]types.PublicKey, error) {
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged {
		return nil, ErrOwnerNotConfigured
	}
	if s.owner.verified == nil || s.owner.verified.Checkpoint != base {
		return nil, ErrOwnerChanged
	}
	if _, ok := s.pendingInvitationLocked(id, key, now); !ok {
		return nil, ErrInvitationUnavailable
	}
	_, removed, err := s.publishOwnerLocked(pinned, env, now, publicationUpdate{source: &policy}, audit...)
	return removed, err
}
