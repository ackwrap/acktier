package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

// RevokeAndRemoveNode revokes a node's coordination public key (disconnecting
// active sessions and rejecting future registrations for that key) and, when
// running in center-managed signing mode, also removes the node from the
// active signed policy and broadcasts the updated snapshot immediately.
func (rt *tenantRuntime) RevokeAndRemoveNode(nodeKey types.PublicKey, actorID string) (bool, uint64, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()

	_, active, _ := rt.store.OwnerTopology()
	if active == nil || !active.Contains(nodeKey) || rt.OwnerMode() != "managed" {
		if err := rt.store.RevokeNodeKey(nodeKey, store.AuditEntry{
			Actor: actorID, Action: "node.revoke", Target: nodeKey.String(), Result: "success",
		}); err != nil {
			return false, 0, err
		}
		rt.disconnectNodeSessions(nodeKey)
		if rt.server.presence != nil {
			rt.server.presence.Delete(rt.tenantID, nodeKey)
		}
		rt.broadcastTopologyChange()
		return false, 0, nil
	}
	if rt.managed == nil {
		return false, 0, ErrManagedOwnerDisabled
	}
	pol, err := rt.managedActivePolicy(active)
	if err != nil {
		return false, 0, err
	}

	idx := slices.IndexFunc(pol.Members, func(m owner.Member) bool {
		return m.NodeKey == nodeKey
	})
	if idx < 0 {
		return false, 0, errManagedPolicySource
	}

	removedName := pol.Members[idx].Name
	pol.Members = slices.Delete(slices.Clone(pol.Members), idx, idx+1)

	now := time.Now().UTC()
	env, err := rt.signManagedPolicyLocked(pol, now)
	if err != nil {
		return false, 0, err
	}
	next, removed, err := rt.store.PublishManagedRemoval(env, pol, active.Checkpoint, nodeKey, now, store.AuditEntry{
		Actor:  actorID,
		Action: "member.revoke_remove",
		Target: nodeKey.String(),
		Result: "success",
		Detail: removedName,
	})
	if err != nil {
		return false, 0, err
	}
	rt.disconnectNodeSessions(nodeKey)
	if rt.server.presence != nil {
		rt.server.presence.Delete(rt.tenantID, nodeKey)
	}
	rt.notifyOwnerPublication(removed)
	return true, next.Checkpoint.Version, nil
}

// UpdateManagedMember updates a signed member's name, overlay IPv4/IPv6, ACL
// tags, and approved routes in the active managed policy in a single atomic
// sign-and-broadcast step.
func (rt *tenantRuntime) UpdateManagedMember(nodeKey types.PublicKey, patch owner.Member, baseVersion uint64, actorID string) (owner.Member, uint64, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil || rt.OwnerMode() != "managed" {
		return owner.Member{}, 0, ErrManagedOwnerDisabled
	}

	verified, records, policyVer := rt.store.OwnerPolicyTopology()
	if verified == nil || verified.Checkpoint.Version != baseVersion {
		return owner.Member{}, 0, store.ErrOwnerChanged
	}
	pol, err := rt.managedActivePolicy(verified)
	if err != nil {
		return owner.Member{}, 0, err
	}
	idx := slices.IndexFunc(pol.Members, func(m owner.Member) bool {
		return m.NodeKey == nodeKey
	})
	if idx < 0 {
		return owner.Member{}, 0, store.ErrNotFound
	}

	members := slices.Clone(pol.Members)
	cur := members[idx]
	if patch.Name != "" {
		cur.Name = patch.Name
	}
	if patch.IPv4.IsValid() {
		cur.IPv4 = patch.IPv4
	}
	cur.IPv6 = patch.IPv6
	cur.Tags = patch.Tags
	cur.Routes = patch.Routes
	members[idx] = cur
	pol.Members = members

	analysis := analyzePolicy(pol, verified.Checkpoint.Version, verified, records, policyVer)
	if !analysis.Valid {
		msg := "Invalid member settings."
		if len(analysis.Issues) > 0 && analysis.Issues[0].Message != "" {
			msg = analysis.Issues[0].Message
		}
		return owner.Member{}, 0, fmt.Errorf("%w: %s", store.ErrOwnerInvalid, msg)
	}

	now := time.Now().UTC()
	env, err := rt.signManagedPolicyLocked(pol, now)
	if err != nil {
		return owner.Member{}, 0, err
	}
	next, removed, err := rt.store.PublishManagedPolicy(env, pol, verified.Checkpoint, now, store.AuditEntry{
		Actor:  actorID,
		Action: "member.update",
		Target: nodeKey.String(),
		Result: "success",
		Detail: cur.Name,
	})
	if err != nil {
		return owner.Member{}, 0, err
	}
	rt.notifyOwnerPublication(removed)
	return cur, next.Checkpoint.Version, nil
}

func (a *webAdmin) revokeNode(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	nk, err := types.ParsePublicKey(r.PathValue("key"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_key", "Invalid node public key.")
		return
	}
	removedFromPolicy, version, err := rt.RevokeAndRemoveNode(nk, actor(s))
	if err != nil {
		switch {
		case errors.Is(err, ErrManagedOwnerDisabled):
			apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
		case errors.Is(err, store.ErrNotFound):
			apiError(w, http.StatusNotFound, "not_found", "Node was not found.")
		case errors.Is(err, store.ErrOwnerChanged):
			apiError(w, http.StatusConflict, "owner_changed", "The active policy changed. Refresh and try again.")
		case errors.Is(err, errManagedPolicySource):
			apiError(w, http.StatusConflict, "policy_source_required", activePolicySourceRequired)
		case errors.Is(err, store.ErrOwnerInvalid):
			apiError(w, http.StatusConflict, "invalid_policy", friendlyPolicyError(err))
		default:
			apiError(w, http.StatusInternalServerError, "revoke_failed", err.Error())
		}
		return
	}
	resp := map[string]any{
		"ok":                true,
		"removedFromPolicy": removedFromPolicy,
	}
	if version > 0 {
		resp["version"] = version
		resp["versionText"] = strconv.FormatUint(version, 10)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *webAdmin) managedUpdateMember(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	nk, err := types.ParsePublicKey(r.PathValue("key"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_key", "Invalid node public key.")
		return
	}
	var req struct {
		BaseVersion *json.Number `json:"baseVersion"`
		Name        string       `json:"name"`
		IPv4        string       `json:"ipv4"`
		IPv6        string       `json:"ipv6"`
		Tags        []string     `json:"tags"`
		Routes      []string     `json:"routes"`
	}
	if err := readStrict(w, r, 16<<10, &req); err != nil || req.Tags == nil || req.Routes == nil {
		apiError(w, http.StatusBadRequest, "bad_request", "Invalid member update request.")
		return
	}
	base, ok := readPolicyBaseVersion(w, req.BaseVersion)
	if !ok {
		return
	}
	patch := owner.Member{
		NodeKey: nk,
		Name:    strings.ToLower(strings.TrimSpace(req.Name)),
	}
	if !owner.ValidMemberName(patch.Name) {
		apiError(w, http.StatusBadRequest, "bad_name", "Use 1–63 lowercase letters, digits, or hyphens. Start and end with a letter or digit.")
		return
	}
	v4, err := netip.ParseAddr(strings.TrimSpace(req.IPv4))
	if err != nil || !v4.Is4() || v4.Zone() != "" {
		apiError(w, http.StatusBadRequest, "invalid_ipv4", "Invalid overlay IPv4 address.")
		return
	}
	patch.IPv4 = v4
	if rawV6 := strings.TrimSpace(req.IPv6); rawV6 != "" {
		v6, err := netip.ParseAddr(rawV6)
		if err != nil || !v6.Is6() || v6.Is4In6() || v6.Zone() != "" {
			apiError(w, http.StatusBadRequest, "invalid_ipv6", "Invalid overlay IPv6 address.")
			return
		}
		patch.IPv6 = v6
	}
	for _, tg := range req.Tags {
		if clean := strings.TrimSpace(tg); clean != "" {
			patch.Tags = append(patch.Tags, clean)
		}
	}
	for _, rtStr := range req.Routes {
		if clean := strings.TrimSpace(rtStr); clean != "" {
			pfx, err := netip.ParsePrefix(clean)
			if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() {
				apiError(w, http.StatusBadRequest, "invalid_route", fmt.Sprintf("Invalid route CIDR: %s", clean))
				return
			}
			patch.Routes = append(patch.Routes, pfx.Masked())
		}
	}

	updated, version, err := rt.UpdateManagedMember(nk, patch, base, actor(s))
	if err != nil {
		switch {
		case errors.Is(err, ErrManagedOwnerDisabled):
			apiError(w, http.StatusForbidden, "managed_mode_required", managedOnlyMessage)
		case errors.Is(err, store.ErrNotFound):
			apiError(w, http.StatusNotFound, "not_found", "Member not found.")
		case errors.Is(err, store.ErrOwnerChanged):
			apiError(w, http.StatusConflict, "owner_changed", "The active policy changed. Refresh and try again.")
		case errors.Is(err, errManagedPolicySource):
			apiError(w, http.StatusConflict, "policy_source_required", activePolicySourceRequired)
		case errors.Is(err, store.ErrOwnerInvalid):
			apiError(w, http.StatusBadRequest, "invalid_policy", friendlyPolicyError(err))
		default:
			apiError(w, http.StatusInternalServerError, "update_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"member":      updated,
		"version":     version,
		"versionText": strconv.FormatUint(version, 10),
	})
}
