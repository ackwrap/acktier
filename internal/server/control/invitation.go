package control

import (
	"errors"
	"log"
	"slices"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

var errInvitationPolicySource = errors.New("active policy source is unavailable")

// invitationPolicy is called while holding managedMu, just like other callers
// that sign against the currently published policy.
func (s *Server) invitationPolicy(active *owner.Verified) (owner.Policy, error) {
	if active == nil {
		return owner.Policy{}, errInvitationPolicySource
	}
	version := active.Checkpoint.Version
	policy, ok := s.store.ManagedPolicySource(version)
	if !ok {
		// Databases created before policy sources were retained alongside
		// publications can still use the existing matching draft.
		history := s.store.Publications()
		drafts := slices.DeleteFunc(s.store.ListDrafts(), func(d store.Draft) bool {
			return !slices.ContainsFunc(history, func(p store.PublicationRecord) bool {
				return d.BaseVersion == p.Version && d.UpdatedAt.Equal(p.PublishedAt)
			})
		})
		policy, ok = activePolicySource(active.Snapshot, drafts)
		if !ok {
			return owner.Policy{}, errInvitationPolicySource
		}
	}
	enabled, current := s.store.ManagedAutoIPv6(version)
	if !current {
		return owner.Policy{}, store.ErrOwnerChanged
	}
	policy.AutoIPv6 = enabled
	policy.Overlay = active.Snapshot.Overlay
	return policy, nil
}

func (s *Server) createManagedInvitation(req createEnrollmentRequest, actor string) (types.PreAuthKey, error) {
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	if s.managed == nil || s.OwnerMode() != "managed" {
		return types.PreAuthKey{}, ErrManagedOwnerDisabled
	}
	_, active, _ := s.store.OwnerTopology()
	if _, err := s.invitationPolicy(active); err != nil {
		return types.PreAuthKey{}, err
	}
	trust, ok := s.ExportCurrentTrust()
	if !ok {
		return types.PreAuthKey{}, ErrManagedOwnerDisabled
	}
	suffix, err := owner.EnrollmentTrustSuffix(trust)
	if err != nil {
		return types.PreAuthKey{}, err
	}
	key, err := s.store.CreateInvitation(req.Label, time.Duration(req.TTLHours)*time.Hour,
		store.AuditEntry{Actor: actor, Action: "invitation.create", Result: "success"})
	if err != nil {
		return types.PreAuthKey{}, err
	}
	key.Key += suffix
	return key, nil
}

// redeemManagedInvitation is retried on registration with the original claim.
// A signing or storage failure leaves an ordinary waiting registration map.
func (s *Server) redeemManagedInvitation(node store.StoredNode) bool {
	if !node.InvitePending {
		return false
	}
	s.managedMu.Lock()
	defer s.managedMu.Unlock()
	if s.managed == nil {
		return false
	}
	id, key := node.Node.ID, node.Node.NodeKey
	current, ok := s.store.PendingInvitation(id, key, time.Now())
	if !ok {
		return false
	}
	if err := s.publishManagedInvitation(current); err != nil {
		if !errors.Is(err, store.ErrInvitationUnavailable) {
			log.Printf("[control] could not redeem invitation %s for node %d: %v", current.InviteID, id, err)
		}
		return false
	}
	return true
}

func (s *Server) publishManagedInvitation(node store.StoredNode) error {
	_, active, _ := s.store.OwnerTopology()
	policy, err := s.invitationPolicy(active)
	if err != nil {
		return err
	}
	member, err := nextMember(policy, active, &node.Node, owner.Member{NodeKey: node.Node.NodeKey})
	if err != nil {
		return err
	}
	policy.Members = append(slices.Clone(policy.Members), member)
	version, now := s.nextManagedVersionLocked(), time.Now().UTC()
	snapshot, err := policy.Snapshot(version, now.Add(s.managedValidFor()))
	if err != nil {
		return err
	}
	env, err := owner.Sign(snapshot, s.managed.key, now)
	if err != nil {
		return err
	}
	if err := s.reserveManagedVersionLocked(version, snapshot.Overlay); err != nil {
		return err
	}
	removed, err := s.store.PublishManagedInvitation(env, policy, active.Checkpoint, node.Node.ID,
		node.Node.NodeKey, time.Now().UTC(),
		store.AuditEntry{Actor: "managed-center", Action: "invitation.redeem", Target: node.InviteID,
			Result: "success", Detail: node.Node.NodeKey.String()})
	if err != nil {
		return err
	}
	s.notifyOwnerPublication(removed)
	return nil
}
