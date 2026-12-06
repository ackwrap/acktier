package control

import (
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

var errApprovalMemberConflict = errors.New("cannot allocate a member")

// approveManagedRequest adds one registered device (with optional custom
// name, IPv4, tags, and routes) to the active managed policy immediately.
func (rt *tenantRuntime) approveManagedRequest(key types.PublicKey, seed owner.Member, actorID string) (owner.Member, uint64, error) {
	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil || rt.OwnerMode() != "managed" {
		return owner.Member{}, 0, ErrManagedOwnerDisabled
	}
	_, active, records := rt.store.OwnerTopology()
	idx := slices.IndexFunc(records, func(record store.StoredNode) bool {
		return record.Node.NodeKey == key && !record.Node.KeyRevoked
	})
	if idx < 0 {
		return owner.Member{}, 0, store.ErrNotFound
	}
	if active == nil {
		return owner.Member{}, 0, errManagedPolicySource
	}
	now := time.Now().UTC()
	if !now.Before(active.Snapshot.ExpiresAt) {
		return owner.Member{}, 0, store.ErrManagedAuthorizationExpired
	}
	for _, member := range active.Snapshot.Members {
		if member.NodeKey == key {
			return member, active.Checkpoint.Version, nil
		}
	}
	policy, err := rt.managedActivePolicy(active)
	if err != nil {
		return owner.Member{}, 0, err
	}
	node := &records[idx].Node
	seed.NodeKey = key
	member, err := nextMember(policy, active, node, seed)
	if err != nil {
		return owner.Member{}, 0, fmt.Errorf("%w: %v", errApprovalMemberConflict, err)
	}
	policy.Members = append(policy.Members, member)
	env, err := rt.signManagedPolicyLocked(policy, now)
	if err != nil {
		return owner.Member{}, 0, err
	}
	verified, removed, err := rt.store.PublishManagedApproval(env, policy, active.Checkpoint, node.ID, key, time.Now().UTC(),
		store.AuditEntry{Actor: actorID, Action: "member.approve", Target: key.String(), Result: "success", Detail: member.Name})
	if err != nil {
		return owner.Member{}, 0, err
	}
	rt.notifyOwnerPublication(removed)
	return member, verified.Checkpoint.Version, nil
}

func (a *webAdmin) managedApproveRequest(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	key, ok := parseKeyParam(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "bad_key", "Invalid node public key.")
		return
	}
	var req struct {
		Confirmed bool     `json:"confirmed"`
		Name      string   `json:"name"`
		IPv4      string   `json:"ipv4"`
		Tags      []string `json:"tags"`
		Routes    []string `json:"routes"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil || !req.Confirmed {
		apiError(w, http.StatusBadRequest, "confirmation_required", "Verify and confirm the device public key before approving.")
		return
	}
	seed := owner.Member{
		NodeKey: key,
		Name:    strings.ToLower(strings.TrimSpace(req.Name)),
	}
	if rawIP := strings.TrimSpace(req.IPv4); rawIP != "" {
		ip, err := netip.ParseAddr(rawIP)
		if err != nil || !ip.Is4() || ip.Zone() != "" {
			apiError(w, http.StatusBadRequest, "invalid_ipv4", "Invalid overlay IPv4 address.")
			return
		}
		seed.IPv4 = ip
	}
	for _, tg := range req.Tags {
		if clean := strings.TrimSpace(tg); clean != "" {
			seed.Tags = append(seed.Tags, clean)
		}
	}
	for _, rtStr := range req.Routes {
		if clean := strings.TrimSpace(rtStr); clean != "" {
			pfx, err := netip.ParsePrefix(clean)
			if err != nil || pfx.Addr().Zone() != "" || pfx.Addr().Is4In6() {
				apiError(w, http.StatusBadRequest, "invalid_route", fmt.Sprintf("Invalid route CIDR: %s", clean))
				return
			}
			seed.Routes = append(seed.Routes, pfx.Masked())
		}
	}
	member, version, err := rt.approveManagedRequest(key, seed, actor(s))
	if err != nil {
		switch {
		case errors.Is(err, ErrManagedOwnerDisabled), errors.Is(err, store.ErrOwnerNotConfigured):
			apiError(w, http.StatusForbidden, "managed_mode_required", "Only a managed center can approve this device directly.")
		case errors.Is(err, store.ErrNotFound):
			apiError(w, http.StatusNotFound, "request_not_found", "The device registration was not found or has been revoked.")
		case errors.Is(err, errManagedPolicySource):
			apiError(w, http.StatusConflict, "policy_source_required", "The active policy source is missing. Review and publish it before approving this device.")
		case errors.Is(err, store.ErrManagedAuthorizationExpired):
			apiError(w, http.StatusConflict, "authorization_expired", "Renew the current authorization before approving this device.")
		case errors.Is(err, store.ErrOwnerChanged):
			apiError(w, http.StatusConflict, "owner_changed", "The active policy changed. Refresh and try again.")
		case errors.Is(err, errApprovalMemberConflict), errors.Is(err, store.ErrOwnerInvalid):
			apiError(w, http.StatusConflict, "member_conflict", friendlyPolicyError(err))
		default:
			apiError(w, http.StatusInternalServerError, "approval_failed", "Could not sign or save the device approval.")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"member": member, "version": version, "versionText": strconv.FormatUint(version, 10),
	})
}
