package store

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

var (
	ErrOwnerNotConfigured = errors.New("owner trust is not configured")
	ErrOwnerAlreadySet    = errors.New("owner trust has already been configured")
	ErrOwnerInvalid       = errors.New("invalid owner authorization")
	ErrOwnerChanged       = errors.New("active owner authorization changed")
	ErrDraftBaseChanged   = errors.New("active policy changed since draft review")
)

type OwnerMode string

const (
	OwnerUnbound        OwnerMode = "unbound"
	OwnerExternal       OwnerMode = "external"
	OwnerTrustedNode    OwnerMode = "trusted-node"
	OwnerTrustedWaiting OwnerMode = "trusted-node-waiting"
	OwnerManaged        OwnerMode = "managed"
	OwnerManagedPending OwnerMode = "managed_pending"
	// An older database did not record its signing mode.
	OwnerLegacy OwnerMode = ""
)

type storedOwner struct {
	Trust              owner.Trust               `json:"trust"`
	Mode               OwnerMode                 `json:"mode,omitempty"`
	PolicyVersion      uint64                    `json:"policyVersion,omitempty"`
	AutoIPv6           bool                      `json:"autoIPv6,omitempty"`
	PolicySource       *owner.Policy             `json:"policySource,omitempty"`
	Authorization      *types.OwnerAuthorization `json:"authorization,omitempty"`
	MemberGrantEnd     map[string]time.Time      `json:"memberGrantEnd,omitempty"`
	EncryptedSignerKey []byte                    `json:"encryptedSignerKey,omitempty"`
	PairingHash        string                    `json:"pairingHash,omitempty"`
	PairingExpires     time.Time                 `json:"pairingExpires,omitzero"`
	Revision           uint64                    `json:"revision,omitempty"`
}

// Stored and verified publications are immutable once installed.
type ownerPublication struct {
	envelope *types.OwnerAuthorization
	verified *owner.Verified
}

func (s *FileStore) restoreOwner() error {
	pinned := s.data.Owner
	if pinned == nil {
		return nil
	}
	if pinned.Mode == OwnerTrustedWaiting {
		if len(pinned.PairingHash) != 64 || pinned.PairingExpires.IsZero() ||
			pinned.Authorization != nil || len(s.data.Publications) != 0 {
			return errors.New("invalid pending trusted node setup")
		}
		return nil
	}
	if err := pinned.Trust.Validate(); err != nil {
		return err
	}
	switch pinned.Mode {
	case OwnerManagedPending:
		if pinned.Authorization != nil || pinned.PolicyVersion != 0 || len(s.data.Publications) != 0 {
			return errors.New("pending managed owner has a published authorization")
		}
		return nil
	case OwnerManaged, OwnerTrustedNode:
		if pinned.Authorization == nil {
			return errors.New("bound signing mode is missing its initial authorization")
		}
	case OwnerLegacy, OwnerExternal:
	default:
		return errors.New("invalid stored owner mode")
	}
	if pinned.MemberGrantEnd == nil {
		// Older databases only retained the signed publication history.
		pinned.MemberGrantEnd = make(map[string]time.Time)
		now := time.Now()
		for _, publication := range s.data.Publications {
			if now.Before(publication.ExpiresAt) {
				if verified, err := owner.Verify(pinned.Trust, publication.Envelope); err == nil {
					recordMemberGrants(pinned.MemberGrantEnd, verified)
				}
			}
		}
	}
	if pinned.Authorization == nil {
		return nil
	}
	verified, err := owner.Verify(pinned.Trust, *pinned.Authorization)
	if err != nil {
		return err
	}
	if err := (owner.Checkpoint{}).Check(verified.Checkpoint, pinned.Trust.MinimumVersion); err != nil {
		return err
	}
	if pinned.PolicyVersion > verified.Checkpoint.Version {
		return errors.New("stored policy version exceeds active authorization")
	}
	if pinned.PolicyVersion == 0 {
		pinned.PolicyVersion = verified.Checkpoint.Version
	}
	recordMemberGrants(pinned.MemberGrantEnd, verified)
	s.owner = ownerPublication{envelope: pinned.Authorization, verified: verified}
	return nil
}

// ConfigureOwner pins a public key supplied by the local operator, or raises
// the minimum version for an existing pin. It does not replace the key.
func (s *FileStore) ConfigureOwner(trust owner.Trust) error {
	return s.configureOwner(trust, OwnerExternal, false)
}

// InitializeOwner pins a public key exactly once. The Web installer cannot
// replace a root or change its minimum version after installation.
func (s *FileStore) InitializeOwner(trust owner.Trust, audit ...AuditEntry) error {
	return s.configureOwner(trust, OwnerExternal, true, audit...)
}

func (s *FileStore) configureOwner(trust owner.Trust, mode OwnerMode, firstOnly bool, audit ...AuditEntry) error {
	if err := trust.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.finishWrite()
	prev, publication := s.data.Owner, s.owner
	next := &storedOwner{Trust: trust, Mode: mode}
	if prev != nil {
		if firstOnly || prev.Mode == OwnerManaged || prev.Mode == OwnerManagedPending || prev.Mode == OwnerTrustedNode || prev.Mode == OwnerTrustedWaiting {
			return ErrOwnerAlreadySet
		}
		if prev.Trust.PublicKey != trust.PublicKey {
			return errors.New("configured owner key does not match the pinned server state")
		}
		if trust.MinimumVersion <= prev.Trust.MinimumVersion {
			return nil
		}
		next.Mode = prev.Mode
		next.MemberGrantEnd = prev.MemberGrantEnd
		next.EncryptedSignerKey = slices.Clone(prev.EncryptedSignerKey)
		next.Revision = prev.Revision + 1
		if publication.verified != nil && publication.verified.Checkpoint.Version >= trust.MinimumVersion {
			next.Authorization = prev.Authorization
			next.PolicyVersion = prev.PolicyVersion
		}
	} else {
		next.Revision = 1
	}
	s.data.Owner = next
	if err := s.commitLocked(stateChange{owner: true}, audit...); err != nil {
		s.data.Owner = prev
		return err
	}
	if next.Authorization == nil {
		s.owner = ownerPublication{}
	}
	return nil
}

// SetEncryptedSignerKey persists the envelope-encrypted managed Ed25519
// signing key on the tenant's owner record.
func (s *FileStore) SetEncryptedSignerKey(sealed []byte) error {
	s.mu.Lock()
	defer s.finishWrite()
	prev := s.data.Owner
	if prev == nil {
		return ErrOwnerNotConfigured
	}
	next := *prev
	if len(sealed) == 0 {
		next.EncryptedSignerKey = nil
	} else {
		next.EncryptedSignerKey = slices.Clone(sealed)
	}
	next.Revision = prev.Revision + 1
	s.data.Owner = &next
	if err := s.commitLocked(stateChange{owner: true}); err != nil {
		s.data.Owner = prev
		return err
	}
	return nil
}

// EncryptedSignerKey returns a copy of the envelope-encrypted managed Ed25519
// signing key if one is stored for this tenant.
func (s *FileStore) EncryptedSignerKey() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.Owner == nil || len(s.data.Owner.EncryptedSignerKey) == 0 {
		return nil
	}
	return slices.Clone(s.data.Owner.EncryptedSignerKey)
}

func (s *FileStore) OwnerTrust() (owner.Trust, bool) {
	trust, mode := s.OwnerSetup()
	if mode == OwnerUnbound || mode == OwnerManagedPending || mode == OwnerTrustedWaiting {
		return owner.Trust{}, false
	}
	return trust, true
}

func (s *FileStore) signedMapsLocked() bool {
	return s.data.Owner != nil && s.data.Owner.Mode != OwnerManagedPending && s.data.Owner.Mode != OwnerTrustedWaiting && s.data.Owner.Mode != OwnerUnbound
}

// OwnerSetup also returns any prepared, but not yet pinned, managed trust.
func (s *FileStore) OwnerSetup() (owner.Trust, OwnerMode) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.Owner == nil {
		return owner.Trust{}, OwnerUnbound
	}
	return s.data.Owner.Trust, s.data.Owner.Mode
}

// Overlay returns the published network pools, or the initial plan while the
// owner has yet to issue a snapshot.
func (s *FileStore) Overlay() types.Overlay {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.owner.verified != nil {
		return s.owner.verified.Snapshot.Overlay
	}
	if s.data.Owner != nil && s.data.Owner.Mode != OwnerManagedPending && s.data.Owner.Mode != OwnerTrustedWaiting {
		return s.data.Owner.Trust.Overlay
	}
	return types.Overlay{}
}

// OwnerTopology returns a consistent publication and its coordination records.
// Callers must treat returned snapshots as read-only.
func (s *FileStore) OwnerTopology() (*types.OwnerAuthorization, *owner.Verified, []StoredNode) {
	env, verified, _, nodes := s.OwnerMapTopology()
	return env, verified, nodes
}

// OwnerPolicyTopology includes the first version of the currently active policy.
func (s *FileStore) OwnerPolicyTopology() (*owner.Verified, []StoredNode, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.owner.verified, s.listNodesLocked(), s.policyVersionLocked()
}

// ManagedAutoIPv6 reports the allocation preference published at version.
func (s *FileStore) ManagedAutoIPv6(version uint64) (enabled, current bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.owner.verified
	if v == nil || v.Checkpoint.Version != version || s.data.Owner.Mode != OwnerManaged {
		return false, false
	}
	return s.data.Owner.AutoIPv6, true
}

func (s *FileStore) policyVersionLocked() uint64 {
	if s.owner.verified == nil {
		return 0
	}
	return s.data.Owner.PolicyVersion
}

// DraftBaseStale accepts a base in the current policy's version range, which
// includes versions that only renewed the signature without changing policy.
func DraftBaseStale(base, policyVersion, active uint64) bool {
	return base < policyVersion || base > active
}

// OwnerMapTopology also returns the immutable expiration index for prior
// grants, so a reconnecting node can receive a signed withdrawal.
func (s *FileStore) OwnerMapTopology() (*types.OwnerAuthorization, *owner.Verified, map[string]time.Time, []StoredNode) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var grants map[string]time.Time
	if s.data.Owner != nil {
		grants = s.data.Owner.MemberGrantEnd
	}
	return s.owner.envelope, s.owner.verified, grants, s.listNodesLocked()
}

// OwnerRelayExpiry returns the active owner authorization expiry if key may use
// the center relay at now. A zero expiry with allowed=true means legacy non-owner
// mode (no owner snapshot expiry).
func (s *FileStore) OwnerRelayExpiry(key types.PublicKey, now time.Time) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data.Owner == nil {
		return time.Time{}, true
	}
	v := s.owner.verified
	if v == nil || !now.Before(v.Snapshot.ExpiresAt) || !v.Contains(key) {
		return time.Time{}, false
	}
	return v.Snapshot.ExpiresAt, true
}

func (s *FileStore) OwnerAllowsRelay(key types.PublicKey, now time.Time) bool {
	_, ok := s.OwnerRelayExpiry(key, now)
	return ok
}

// OwnerWithdrawal returns the current signed publication for an excluded node
// that may still hold an unexpired grant. It is safe to share only with that
// authenticated node. The returned publication is immutable.
func (s *FileStore) OwnerWithdrawal(key types.PublicKey, now time.Time) *types.OwnerAuthorization {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.owner.verified
	if v == nil || !now.Before(s.data.Owner.MemberGrantEnd[key.String()]) ||
		(now.Before(v.Snapshot.ExpiresAt) && v.Contains(key)) {
		return nil
	}
	return s.owner.envelope
}

func recordMemberGrants(grants map[string]time.Time, v *owner.Verified) {
	until := v.Snapshot.ExpiresAt
	for _, member := range v.Snapshot.Members {
		key := member.NodeKey.String()
		if until.After(grants[key]) {
			grants[key] = until
		}
	}
}

type OwnerPublicationChange struct {
	Changed bool
	Removed []types.PublicKey
}

// PublishOwner validates and persists before the control server may distribute
// a new snapshot. An idempotent retry returns the version without changes.
func (s *FileStore) PublishOwner(env types.OwnerAuthorization, now time.Time, audit ...AuditEntry) (uint64, OwnerPublicationChange, error) {
	s.mu.Lock()
	defer s.finishWrite()
	pinned := s.data.Owner
	if pinned == nil || pinned.Mode == OwnerManagedPending || pinned.Mode == OwnerTrustedWaiting {
		return 0, OwnerPublicationChange{}, ErrOwnerNotConfigured
	}
	previous := s.owner.verified
	next, removed, err := s.publishOwnerLocked(pinned, env, now, publicationUpdate{}, audit...)
	if err != nil {
		return 0, OwnerPublicationChange{}, err
	}
	changed := previous == nil || previous.Checkpoint != next.Checkpoint
	return next.Checkpoint.Version, OwnerPublicationChange{Changed: changed, Removed: removed}, nil
}

type publicationUpdate struct {
	draft     *Draft
	source    *owner.Policy
	retireKey types.PublicKey
}

func (s *FileStore) publishOwnerLocked(pinned *storedOwner, env types.OwnerAuthorization, now time.Time, update publicationUpdate, audit ...AuditEntry) (*owner.Verified, []types.PublicKey, error) {
	draft := update.draft
	next, err := owner.Verify(pinned.Trust, env)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrOwnerInvalid, err)
	}
	var mark owner.Checkpoint
	prev := s.owner
	if prev.verified != nil {
		mark = prev.verified.Checkpoint
	}
	if err := mark.Check(next.Checkpoint, pinned.Trust.MinimumVersion); err != nil {
		return nil, nil, err
	}
	if !now.Before(next.Snapshot.ExpiresAt) {
		return nil, nil, fmt.Errorf("%w: snapshot has expired", ErrOwnerInvalid)
	}
	if !update.retireKey.IsZero() &&
		(prev.verified == nil || !prev.verified.Contains(update.retireKey) || next.Contains(update.retireKey)) {
		return nil, nil, fmt.Errorf("%w: revoked key must be removed from the signed membership", ErrOwnerInvalid)
	}
	idempotent := mark == next.Checkpoint
	audit = slices.Clone(audit)
	for i := range audit {
		if audit[i].Target != "" {
			continue
		}
		audit[i].Target = fmt.Sprintf("v%d", next.Checkpoint.Version)
		audit[i].Detail = next.Checkpoint.Digest[:16]
		if idempotent {
			audit[i].Detail += " (幂等重传)"
		}
	}
	if idempotent {
		if len(audit) != 0 {
			if err := s.commitLocked(stateChange{}, audit...); err != nil {
				return nil, nil, err
			}
		}
		return prev.verified, nil, nil
	}
	copyEnv := &types.OwnerAuthorization{Payload: slices.Clone(env.Payload), Signature: slices.Clone(env.Signature)}
	previousOwner := s.data.Owner
	nextOwner := *pinned
	grants := make(map[string]time.Time)
	for key, until := range pinned.MemberGrantEnd {
		if now.Before(until) {
			grants[key] = until
		}
	}
	recordMemberGrants(grants, next)
	nextOwner.MemberGrantEnd = grants
	nextOwner.Authorization = copyEnv
	nextOwner.Revision = pinned.Revision + 1
	if draft != nil {
		nextOwner.AutoIPv6 = draft.Policy.AutoIPv6
		update.source = &draft.Policy
	}
	policyChanged := prev.verified == nil || !prev.verified.Snapshot.SamePolicy(next.Snapshot)
	if pinned.Mode == OwnerManaged {
		if update.source != nil {
			source := cloneDraft(Draft{Policy: *update.source}).Policy
			nextOwner.PolicySource = &source
			nextOwner.AutoIPv6 = source.AutoIPv6
		} else if policyChanged {
			nextOwner.PolicySource = nil
		}
	}
	if policyChanged || nextOwner.AutoIPv6 != pinned.AutoIPv6 {
		nextOwner.PolicyVersion = next.Checkpoint.Version
	}
	s.data.Owner = &nextOwner
	prevHistory := s.data.Publications
	record := publicationRecord(copyEnv, next, now)
	change := stateChange{owner: true, publication: &record}
	var previousNode StoredNode
	if !update.retireKey.IsZero() {
		previousNode, _ = s.findByNodeKeyLocked(update.retireKey)
		s.retireNodeKeyLocked(update.retireKey, previousNode, &change)
	}
	for id, node := range s.data.Nodes {
		if node.InvitePending && next.Contains(node.Node.NodeKey) {
			node.InvitePending = false
			s.data.Nodes[id] = node
			change.completedInvites = append(change.completedInvites, id)
		}
	}
	var prevDraft Draft
	if draft != nil {
		prevDraft = s.data.Drafts[draft.ID]
		saved := *draft
		saved.BaseVersion = next.Checkpoint.Version
		saved.Revision = prevDraft.Revision + 1
		saved.UpdatedAt = nextMonotonicTime(prevDraft.UpdatedAt, now)
		s.data.Drafts[saved.ID] = saved
		change.draft = saved.ID
	}
	s.data.Publications = append(slices.Clone(prevHistory), record)
	if over := len(s.data.Publications) - maxPublications; over > 0 {
		change.prunedVersion = s.data.Publications[over-1].Version
		s.data.Publications = slices.Delete(s.data.Publications, 0, over)
	}
	if err := s.commitLocked(change, audit...); err != nil {
		s.data.Owner = previousOwner
		s.data.Publications = prevHistory
		if !update.retireKey.IsZero() {
			s.undoNodeRetirementLocked(change, previousNode)
		}
		for _, id := range change.completedInvites {
			node := s.data.Nodes[id]
			node.InvitePending = true
			s.data.Nodes[id] = node
		}
		if draft != nil {
			if prevDraft.ID == "" {
				delete(s.data.Drafts, draft.ID)
			} else {
				s.data.Drafts[draft.ID] = prevDraft
			}
		}
		return nil, nil, err
	}
	s.owner = ownerPublication{envelope: copyEnv, verified: next}
	var removed []types.PublicKey
	if prev.verified != nil {
		for _, member := range prev.verified.Snapshot.Members {
			if !next.Contains(member.NodeKey) {
				removed = append(removed, member.NodeKey)
			}
		}
	}
	return next, removed, nil
}
