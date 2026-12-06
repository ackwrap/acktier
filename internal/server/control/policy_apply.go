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

const activePolicySourceRequired = "The active policy source is unavailable. Import the complete policy.json before making changes."

// resolveActivePolicy returns the source of the verified snapshot, or a
// display-only projection when the source is unavailable.
func (rt *tenantRuntime) resolveActivePolicy(verified *owner.Verified) (owner.Policy, bool) {
	if verified == nil {
		return owner.Policy{}, false
	}
	if rt.OwnerMode() == "managed" {
		if pol, err := rt.managedActivePolicy(verified); err == nil {
			normalizePolicySlices(&pol)
			return pol, true
		}
	} else if pol, ok := activePolicySource(verified.Snapshot, rt.store.ListDrafts()); ok {
		normalizePolicySlices(&pol)
		return pol, true
	}
	snap := verified.Snapshot
	members := slices.Clone(snap.Members)
	if members == nil {
		members = []owner.Member{}
	}
	return owner.Policy{
		Overlay:     snap.Overlay,
		Members:     members,
		ACL:         types.ACLPolicy{ACLs: []types.ACLGrantEntry{}},
		DNS:         snap.DNS,
		STUNAddr:    snap.STUNAddr,
		STUNAltAddr: snap.STUNAltAddr,
	}, false
}

// ApplyManagedPolicy validates, signs, persists, and immediately broadcasts a
// new owner.Policy in managed owner mode without creating intermediate drafts.
func (rt *tenantRuntime) ApplyManagedPolicy(pol owner.Policy, baseVersion uint64, replace bool, action, actorID string) (*owner.Verified, owner.Policy, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil || rt.OwnerMode() != "managed" {
		return nil, owner.Policy{}, ErrManagedOwnerDisabled
	}

	verified, records, policyVer := rt.store.OwnerPolicyTopology()
	var base owner.Checkpoint
	if verified != nil {
		base = verified.Checkpoint
	}
	if base.Version != baseVersion {
		return nil, owner.Policy{}, store.ErrOwnerChanged
	}
	if verified != nil && !replace {
		if _, err := rt.managedActivePolicy(verified); err != nil {
			return nil, owner.Policy{}, err
		}
	}
	if pol.Members == nil || pol.ACL.ACLs == nil {
		return nil, owner.Policy{}, fmt.Errorf("%w: provide both members and ACL rules, even when empty", store.ErrOwnerInvalid)
	}
	if pol.Overlay == (types.Overlay{}) {
		if verified != nil && verified.Snapshot.Overlay != (types.Overlay{}) {
			pol.Overlay = verified.Snapshot.Overlay
		} else {
			pol.Overlay = rt.managed.overlay
		}
	}

	analysis := analyzePolicy(pol, baseVersion, verified, records, policyVer)
	if !analysis.Valid {
		msg := "Fix the policy validation errors before applying."
		if len(analysis.Issues) > 0 && analysis.Issues[0].Message != "" {
			msg = analysis.Issues[0].Message
		}
		return nil, owner.Policy{}, fmt.Errorf("%w: %s", store.ErrOwnerInvalid, msg)
	}

	now := time.Now().UTC()
	env, err := rt.signManagedPolicyLocked(pol, now)
	if err != nil {
		return nil, owner.Policy{}, err
	}
	auditAction := strings.TrimSpace(action)
	if replace {
		auditAction = "policy.import"
	} else if auditAction == "" {
		auditAction = "policy.apply"
	}
	next, removed, err := rt.store.PublishManagedPolicy(env, pol, base, now, store.AuditEntry{
		Actor:  actorID,
		Action: auditAction,
		Result: "success",
	})
	if err != nil {
		return nil, owner.Policy{}, err
	}
	rt.notifyOwnerPublication(removed)
	return next, pol, nil
}

// UpdateManagedMemberRoutes updates a signed member's approved routes in the
// active managed policy, signs a new snapshot, and broadcasts it immediately.
func (rt *tenantRuntime) UpdateManagedMemberRoutes(nodeKey types.PublicKey, routes []netip.Prefix, baseVersion uint64, actorID string) (uint64, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil || rt.OwnerMode() != "managed" {
		return 0, ErrManagedOwnerDisabled
	}

	_, active, _ := rt.store.OwnerTopology()
	if active == nil || active.Checkpoint.Version != baseVersion {
		return 0, store.ErrOwnerChanged
	}
	pol, err := rt.managedActivePolicy(active)
	if err != nil {
		return 0, err
	}

	idx := slices.IndexFunc(pol.Members, func(m owner.Member) bool {
		return m.NodeKey == nodeKey
	})
	if idx < 0 {
		return 0, store.ErrNotFound
	}

	cleanRoutes := make([]netip.Prefix, 0, len(routes))
	seen := make(map[netip.Prefix]bool, len(routes))
	for _, pfx := range routes {
		masked := pfx.Masked()
		if !seen[masked] {
			seen[masked] = true
			cleanRoutes = append(cleanRoutes, masked)
		}
	}

	members := slices.Clone(pol.Members)
	member := members[idx]
	member.Routes = cleanRoutes
	members[idx] = member
	pol.Members = members

	now := time.Now().UTC()
	env, err := rt.signManagedPolicyLocked(pol, now)
	if err != nil {
		return 0, err
	}
	next, removed, err := rt.store.PublishManagedPolicy(env, pol, active.Checkpoint, now, store.AuditEntry{
		Actor:  actorID,
		Action: "member.routes",
		Target: nodeKey.String(),
		Result: "success",
		Detail: member.Name,
	})
	if err != nil {
		return 0, err
	}
	rt.notifyOwnerPublication(removed)
	return next.Checkpoint.Version, nil
}

func readPolicyBaseVersion(w http.ResponseWriter, raw *json.Number) (uint64, bool) {
	if raw != nil {
		if version, err := strconv.ParseUint(raw.String(), 10, 64); err == nil {
			return version, true
		}
	}
	apiError(w, http.StatusBadRequest, "invalid_policy_version", "Include a valid base policy version.")
	return 0, false
}

func (a *webAdmin) managedApplyActivePolicy(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	if !rt.ManagedOwnerEnabled() {
		apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
		return
	}
	var req struct {
		BaseVersion *json.Number  `json:"baseVersion"`
		Policy      *owner.Policy `json:"policy"`
		Replace     bool          `json:"replace"`
		Action      string        `json:"action"`
	}
	if err := readStrict(w, r, adminPolicyLimit, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid_json", "策略 JSON 格式无效："+err.Error())
		return
	}
	base, ok := readPolicyBaseVersion(w, req.BaseVersion)
	if !ok {
		return
	}
	if req.Policy == nil {
		apiError(w, http.StatusBadRequest, "invalid_policy", "Include the complete policy before applying.")
		return
	}
	next, savedPol, err := rt.ApplyManagedPolicy(*req.Policy, base, req.Replace, req.Action, actor(s))
	if err != nil {
		switch {
		case errors.Is(err, ErrManagedOwnerDisabled):
			apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
		case errors.Is(err, store.ErrOwnerChanged):
			apiError(w, http.StatusConflict, "owner_changed", "The active policy changed. Refresh and try again.")
		case errors.Is(err, errManagedPolicySource):
			apiError(w, http.StatusConflict, "policy_source_required", activePolicySourceRequired)
		case errors.Is(err, store.ErrOwnerInvalid):
			apiError(w, http.StatusBadRequest, "invalid_policy", friendlyPolicyError(err))
		default:
			status, code, reason := explainPublishError(err)
			apiError(w, status, code, reason)
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"version":               next.Checkpoint.Version,
		"versionText":           strconv.FormatUint(next.Checkpoint.Version, 10),
		"ownerMode":             "managed",
		"authorization":         authMeta(next, time.Now()),
		"policy":                savedPol,
		"policySourceAvailable": true,
		"snapshot":              next.Snapshot,
	})
}

func (a *webAdmin) exportActivePolicy(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	_, verified, _ := rt.store.OwnerTopology()
	var pol owner.Policy
	if verified != nil {
		var hasSource bool
		pol, hasSource = rt.resolveActivePolicy(verified)
		if !hasSource {
			apiError(w, http.StatusConflict, "policy_source_required", activePolicySourceRequired)
			return
		}
	} else {
		pol = a.initialPolicy(rt)
	}
	raw, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		apiError(w, http.StatusInternalServerError, "encode", "Could not serialize policy.json.")
		return
	}
	rt.audit(actor(s), "policy.export", "", "success", "")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="policy.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(raw, '\n'))
}

func (a *webAdmin) managedUpdateNodeRoutes(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	nk, err := types.ParsePublicKey(r.PathValue("key"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_key", "Invalid node public key.")
		return
	}
	var req struct {
		BaseVersion *json.Number `json:"baseVersion"`
		Routes      []string     `json:"routes"`
	}
	if err := readStrict(w, r, 16<<10, &req); err != nil || req.Routes == nil {
		apiError(w, http.StatusBadRequest, "bad_request", "Invalid route update request.")
		return
	}
	base, ok := readPolicyBaseVersion(w, req.BaseVersion)
	if !ok {
		return
	}
	parsed := make([]netip.Prefix, 0, len(req.Routes))
	for _, raw := range req.Routes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(trimmed)
		if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() {
			apiError(w, http.StatusBadRequest, "invalid_route", fmt.Sprintf("Invalid route CIDR: %s", trimmed))
			return
		}
		parsed = append(parsed, pfx.Masked())
	}
	version, err := rt.UpdateManagedMemberRoutes(nk, parsed, base, actor(s))
	if err != nil {
		switch {
		case errors.Is(err, ErrManagedOwnerDisabled):
			apiError(w, http.StatusForbidden, "managed_mode_required", managedOnlyMessage)
		case errors.Is(err, store.ErrNotFound):
			apiError(w, http.StatusNotFound, "not_found", "Node is not an authorized member.")
		case errors.Is(err, errManagedPolicySource):
			apiError(w, http.StatusConflict, "policy_source_required", activePolicySourceRequired)
		case errors.Is(err, store.ErrOwnerChanged):
			apiError(w, http.StatusConflict, "owner_changed", "The active policy changed. Refresh and try again.")
		case errors.Is(err, store.ErrOwnerInvalid):
			apiError(w, http.StatusBadRequest, "invalid_policy", friendlyPolicyError(err))
		default:
			apiError(w, http.StatusInternalServerError, "routes_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"version":     version,
		"versionText": strconv.FormatUint(version, 10),
	})
}
