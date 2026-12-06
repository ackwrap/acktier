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

var errManagedPolicySource = errors.New("active policy source is unavailable")

// managedActivePolicy loads only the source of the verified publication.
// Mutations hold managedMu while loading and using this source.
func (rt *tenantRuntime) managedActivePolicy(active *owner.Verified) (owner.Policy, error) {
	if active == nil {
		return owner.Policy{}, errManagedPolicySource
	}
	version := active.Checkpoint.Version
	policy, ok := rt.store.ManagedPolicySource(version)
	if !ok {
		// Databases created before policy sources were retained alongside
		// publications can still use the existing matching draft.
		history := rt.store.Publications()
		drafts := slices.DeleteFunc(rt.store.ListDrafts(), func(d store.Draft) bool {
			return !slices.ContainsFunc(history, func(p store.PublicationRecord) bool {
				return d.BaseVersion == p.Version && d.UpdatedAt.Equal(p.PublishedAt)
			})
		})
		policy, ok = activePolicySource(active.Snapshot, drafts)
		if !ok {
			return owner.Policy{}, errManagedPolicySource
		}
	}
	enabled, current := rt.store.ManagedAutoIPv6(version)
	if !current {
		return owner.Policy{}, store.ErrOwnerChanged
	}
	policy.AutoIPv6 = enabled
	policy.Overlay = active.Snapshot.Overlay
	return policy, nil
}

func (rt *tenantRuntime) createManagedInvitation(req createEnrollmentRequest, actor string) (types.PreAuthKey, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil || rt.OwnerMode() != "managed" {
		return types.PreAuthKey{}, ErrManagedOwnerDisabled
	}
	_, active, _ := rt.store.OwnerTopology()
	if _, err := rt.managedActivePolicy(active); err != nil {
		return types.PreAuthKey{}, err
	}
	trust, ok := rt.ExportCurrentTrust()
	if !ok {
		return types.PreAuthKey{}, ErrManagedOwnerDisabled
	}
	suffix, err := owner.EnrollmentTrustSuffix(trust)
	if err != nil {
		return types.PreAuthKey{}, err
	}
	key, err := rt.store.CreateInvitation(req.Label, time.Duration(req.TTLHours)*time.Hour,
		store.AuditEntry{Actor: actor, Action: "invitation.create", Result: "success"})
	if err != nil {
		return types.PreAuthKey{}, err
	}
	key.Key += suffix
	return key, nil
}

// redeemManagedInvitation is retried on registration with the original claim.
// A signing or storage failure leaves an ordinary waiting registration map.
func (rt *tenantRuntime) redeemManagedInvitation(node store.StoredNode) bool {
	if !node.InvitePending {
		return false
	}
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil {
		return false
	}
	id, key := node.Node.ID, node.Node.NodeKey
	current, ok := rt.store.PendingInvitation(id, key, time.Now())
	if !ok {
		return false
	}
	if err := rt.publishManagedInvitation(current); err != nil {
		if !errors.Is(err, store.ErrInvitationUnavailable) {
			log.Printf("[control] tenant=%s could not redeem invitation %s for node %d: %v", rt.tenantID, current.InviteID, id, err)
		}
		return false
	}
	return true
}

func (rt *tenantRuntime) publishManagedInvitation(node store.StoredNode) error {
	_, active, _ := rt.store.OwnerTopology()
	policy, err := rt.managedActivePolicy(active)
	if err != nil {
		return err
	}
	member, err := nextMember(policy, active, &node.Node, owner.Member{NodeKey: node.Node.NodeKey})
	if err != nil {
		return err
	}
	policy.Members = append(slices.Clone(policy.Members), member)
	env, err := rt.signManagedPolicyLocked(policy, time.Now().UTC())
	if err != nil {
		return err
	}
	removed, err := rt.store.PublishManagedInvitation(env, policy, active.Checkpoint, node.Node.ID,
		node.Node.NodeKey, time.Now().UTC(),
		store.AuditEntry{Actor: "managed-center", Action: "invitation.redeem", Target: node.InviteID,
			Result: "success", Detail: node.Node.NodeKey.String()})
	if err != nil {
		return err
	}
	rt.notifyOwnerPublication(removed)
	return nil
}
