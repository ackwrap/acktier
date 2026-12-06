package store

import (
	"errors"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

// PrepareManagedOwner records the expected public key before writing the local
// signer. The trust is not exposed or used to admit nodes until completion.
func (s *FileStore) PrepareManagedOwner(trust owner.Trust) error {
	if err := trust.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.finishWrite()
	prev := s.data.Owner
	if prev != nil && prev.Mode != OwnerManagedPending {
		return ErrOwnerAlreadySet
	}
	s.data.Owner = &storedOwner{Trust: trust, Mode: OwnerManagedPending}
	if err := s.commitLocked(stateChange{owner: true}); err != nil {
		s.data.Owner = prev
		return err
	}
	return nil
}

// AdoptLegacyManagedOwner records the mode of a pre-marker installation after
// the caller has verified its local signer against the pinned trust.
func (s *FileStore) AdoptLegacyManagedOwner(trust owner.Trust) error {
	s.mu.Lock()
	defer s.finishWrite()
	prev := s.data.Owner
	if prev == nil || prev.Mode != OwnerLegacy || prev.Trust != trust {
		return ErrOwnerAlreadySet
	}
	next := *prev
	next.Mode = OwnerManaged
	if s.owner.verified == nil {
		if trust.MinimumVersion != 1 || len(s.data.Publications) != 0 {
			return errors.New("legacy managed owner has no active authorization to adopt")
		}
		next.Mode = OwnerManagedPending
	}
	s.data.Owner = &next
	if err := s.commitLocked(stateChange{owner: true}); err != nil {
		s.data.Owner = prev
		return err
	}
	return nil
}

// CompleteManagedOwner pins the trust and commits the first authorization and
// draft in one transaction. A failed commit leaves the setup resumable.
func (s *FileStore) CompleteManagedOwner(trust owner.Trust, env types.OwnerAuthorization, draft Draft, now time.Time, audit ...AuditEntry) (uint64, error) {
	draft = cloneDraft(draft)
	if err := draft.Policy.Check(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.finishWrite()
	pending := s.data.Owner
	if pending == nil || pending.Mode != OwnerManagedPending || pending.Trust != trust {
		return 0, ErrOwnerAlreadySet
	}
	if len(s.data.Drafts) >= MaxDrafts {
		return 0, ErrTooManyDrafts
	}
	if s.data.Drafts == nil {
		s.data.Drafts = make(map[string]Draft)
	}
	for draft.ID == "" || s.data.Drafts[draft.ID].ID != "" {
		draft.ID = "draft_" + randomHex(6)
	}
	draft.CreatedAt, draft.valid = nextMonotonicTime(time.Time{}, now), true
	pinned := &storedOwner{
		Trust:              trust,
		Mode:               OwnerManaged,
		EncryptedSignerKey: slices.Clone(pending.EncryptedSignerKey),
		Revision:           pending.Revision,
	}
	next, _, err := s.publishOwnerLocked(pinned, env, now, publicationUpdate{draft: &draft}, audit...)
	if err != nil {
		return 0, err
	}
	return next.Checkpoint.Version, nil
}

func (s *FileStore) PublishManagedDraft(env types.OwnerAuthorization, id string, revision, now time.Time, audit ...AuditEntry) (*owner.Verified, []types.PublicKey, error) {
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged || s.owner.verified == nil {
		return nil, nil, ErrOwnerNotConfigured
	}
	draft, ok := s.data.Drafts[id]
	if !ok || !revision.Equal(draft.UpdatedAt) {
		return nil, nil, ErrDraftChanged
	}
	if DraftBaseStale(draft.BaseVersion, pinned.PolicyVersion, s.owner.verified.Checkpoint.Version) {
		return nil, nil, ErrDraftBaseChanged
	}
	return s.publishOwnerLocked(pinned, env, now, publicationUpdate{draft: &draft}, audit...)
}

func (s *FileStore) PublishManagedRenewal(env types.OwnerAuthorization, base owner.Checkpoint, now time.Time, audit ...AuditEntry) (*owner.Verified, []types.PublicKey, error) {
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged {
		return nil, nil, ErrOwnerNotConfigured
	}
	if s.owner.verified == nil || s.owner.verified.Checkpoint != base {
		return nil, nil, ErrOwnerChanged
	}
	return s.publishOwnerLocked(pinned, env, now, publicationUpdate{}, audit...)
}

// PublishManagedPolicy signs and persists an updated managed policy snapshot
// directly against the current verified checkpoint (used by immediate admin actions
// such as one-click member rename).
func (s *FileStore) PublishManagedPolicy(env types.OwnerAuthorization, policy owner.Policy, base owner.Checkpoint, now time.Time, audit ...AuditEntry) (*owner.Verified, []types.PublicKey, error) {
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged {
		return nil, nil, ErrOwnerNotConfigured
	}
	if s.owner.verified == nil {
		if base != (owner.Checkpoint{}) {
			return nil, nil, ErrOwnerChanged
		}
	} else if s.owner.verified.Checkpoint != base {
		return nil, nil, ErrOwnerChanged
	}
	return s.publishOwnerLocked(pinned, env, now, publicationUpdate{source: &policy}, audit...)
}

// PublishManagedRemoval commits the new signed policy and retires the removed
// member's coordination key in the same transaction.
func (s *FileStore) PublishManagedRemoval(env types.OwnerAuthorization, policy owner.Policy, base owner.Checkpoint,
	key types.PublicKey, now time.Time, audit AuditEntry,
) (*owner.Verified, []types.PublicKey, error) {
	if key.IsZero() {
		return nil, nil, ErrOwnerInvalid
	}
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged {
		return nil, nil, ErrOwnerNotConfigured
	}
	if s.owner.verified == nil || s.owner.verified.Checkpoint != base {
		return nil, nil, ErrOwnerChanged
	}
	return s.publishOwnerLocked(pinned, env, now, publicationUpdate{source: &policy, retireKey: key}, audit)
}

// ErrManagedAuthorizationExpired requires renewal before a new approval.
var ErrManagedAuthorizationExpired = errors.New("the current managed authorization has expired")

// PublishManagedApproval rechecks the registration and policy base under the
// same lock as publication. A concurrent revocation must win over a stale review.
func (s *FileStore) PublishManagedApproval(env types.OwnerAuthorization, policy owner.Policy, base owner.Checkpoint,
	id types.NodeID, key types.PublicKey, now time.Time, audit AuditEntry,
) (*owner.Verified, []types.PublicKey, error) {
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged {
		return nil, nil, ErrOwnerNotConfigured
	}
	if s.owner.verified == nil || s.owner.verified.Checkpoint != base {
		return nil, nil, ErrOwnerChanged
	}
	if !now.Before(s.owner.verified.Snapshot.ExpiresAt) {
		return nil, nil, ErrManagedAuthorizationExpired
	}
	rec, ok := s.data.Nodes[id]
	if !ok || rec.Node.KeyRevoked || rec.Node.NodeKey != key {
		return nil, nil, ErrNotFound
	}
	return s.publishOwnerLocked(pinned, env, now, publicationUpdate{source: &policy}, audit)
}

func (s *FileStore) ManagedPolicySource(version uint64) (owner.Policy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode != OwnerManaged || pinned.PolicySource == nil ||
		s.owner.verified == nil || s.owner.verified.Checkpoint.Version != version {
		return owner.Policy{}, false
	}
	return cloneDraft(Draft{Policy: *pinned.PolicySource}).Policy, true
}
