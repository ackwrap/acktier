package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/server/store"
)

const managedOnlyMessage = "Center-managed signing is required."

func (a *webAdmin) setupManaged(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	var req struct {
		Confirm        bool   `json:"confirm"`
		IPv4Pool       string `json:"ipv4Pool"`
		IPv4LastSubnet string `json:"ipv4LastSubnet"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "Could not read the managed setup request.")
		return
	}
	if !req.Confirm {
		apiError(w, http.StatusBadRequest, "unconfirmed", "Confirm that the center will hold the signing key locally before continuing.")
		return
	}
	var ipv4 netip.Prefix
	var lastSubnet netip.Addr
	var err error
	if raw := strings.TrimSpace(req.IPv4Pool); raw != "" {
		ipv4, err = netip.ParsePrefix(raw)
		if err != nil {
			apiError(w, http.StatusBadRequest, "invalid_overlay", "Use a private IPv4 prefix such as 10.77.77.0/24.")
			return
		}
	}
	if raw := strings.TrimSpace(req.IPv4LastSubnet); raw != "" {
		lastSubnet, err = netip.ParseAddr(raw)
		if err != nil {
			apiError(w, http.StatusBadRequest, "invalid_overlay", "Use an IPv4 address such as 10.77.253.0 for the last subnet.")
			return
		}
	}

	trust, version, err := rt.InitializeManagedOwner(ipv4, lastSubnet, actor(s))
	switch {
	case errors.Is(err, store.ErrOwnerAlreadySet):
		rt.audit(actor(s), "owner.bind_managed", "", "failure", "already_bound")
		apiError(w, http.StatusConflict, "already_bound", "The center already has a signing mode.")
		return
	case errors.Is(err, ErrManagedSignerExists):
		rt.audit(actor(s), "owner.bind_managed", "", "failure", "signer_exists")
		apiError(w, http.StatusConflict, "signer_exists", "A managed signer file already exists on the center. Check its storage before setup.")
		return
	case errors.Is(err, ErrManagedSetupOverlay):
		apiError(w, http.StatusConflict, "invalid_overlay", "Managed setup is incomplete. Retry with the same address pool settings.")
		return
	case err != nil:
		log.Printf("[web-admin] tenant=%s initialize managed owner: %v", rt.tenantID, err)
		rt.audit(actor(s), "owner.bind_managed", "", "failure", err.Error())
		if strings.Contains(err.Error(), "pool") || strings.Contains(err.Error(), "subnet") || strings.Contains(err.Error(), "overlay") {
			apiError(w, http.StatusBadRequest, "invalid_overlay", "The overlay address pool is invalid.")
			return
		}
		apiError(w, http.StatusInternalServerError, "storage", "Could not initialize center-managed mode. Check center storage permissions.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"networkId":      trust.NetworkID(),
		"publicKey":      trust.PublicKey,
		"minimumVersion": trust.MinimumVersion,
		"ownerMode":      "managed",
		"version":        version,
	})
}

func (a *webAdmin) downloadTrust(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	if rt.OwnerMode() == "trusted-node" {
		apiError(w, http.StatusForbidden, "trusted_node_required", "Get trust.json directly from the trusted node.")
		return
	}
	trust, ok := rt.ExportCurrentTrust()
	if !ok {
		apiError(w, http.StatusConflict, "setup_required", "The center has not finished setup.")
		return
	}
	raw, err := json.MarshalIndent(trust, "", "  ")
	if err != nil {
		apiError(w, http.StatusInternalServerError, "encode", "Could not serialize trust.json.")
		return
	}
	rt.audit(actor(s), "trust.download", trust.NetworkID(), "success", fmt.Sprintf("minVersion=v%d", trust.MinimumVersion))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="trust.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(raw, '\n'))
}

func (a *webAdmin) managedPublishDraft(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	if !rt.ManagedOwnerEnabled() {
		apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
		return
	}
	if r.URL.Query().Get("revision") == "" {
		apiError(w, http.StatusBadRequest, "bad_revision", "Invalid draft revision. Refresh the page and try again.")
		return
	}
	d, ok := a.draftAtRevision(w, r)
	if !ok {
		return
	}
	verified, records, policyVersion := rt.store.OwnerPolicyTopology()
	analysis := analyzePolicy(d.Policy, d.BaseVersion, verified, records, policyVersion)
	if analysis.BaseStale {
		status, code, reason := explainPublishError(store.ErrDraftBaseChanged)
		apiError(w, status, code, reason)
		return
	}
	if !analysis.Valid {
		apiError(w, http.StatusConflict, "invalid_draft", "Fix the draft validation errors before publishing.")
		return
	}
	next, err := rt.ManagedPublishDraft(d, actor(s))
	if err != nil {
		if errors.Is(err, ErrManagedOwnerDisabled) {
			apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
			return
		}
		status, code, reason := explainPublishError(err)
		rt.audit(actor(s), "authorization.managed_publish", d.ID, "failure", code)
		apiError(w, status, code, reason)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       next.Checkpoint.Version,
		"ownerMode":     "managed",
		"authorization": authMeta(next, time.Now()),
	})
}

func (a *webAdmin) managedRenewAuthorization(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	if !rt.ManagedOwnerEnabled() {
		apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
		return
	}
	version, next, renewed, err := rt.RenewManagedAuthorization(actor(s), true)
	if err != nil {
		if errors.Is(err, ErrManagedOwnerDisabled) {
			apiError(w, http.StatusConflict, "managed_mode_required", managedOnlyMessage)
			return
		}
		status, code, reason := explainPublishError(err)
		rt.audit(actor(s), "authorization.managed_renew", "", "failure", code)
		apiError(w, status, code, reason)
		return
	}
	if next == nil {
		apiError(w, http.StatusConflict, "no_active_authorization", "No active authorization to renew. Publish a draft first.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       version,
		"renewed":       renewed,
		"ownerMode":     "managed",
		"authorization": authMeta(next, time.Now()),
	})
}
