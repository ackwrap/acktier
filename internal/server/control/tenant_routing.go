package control

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
)

type tenantContextKey struct{}

func withTenantRuntime(ctx context.Context, rt *tenantRuntime) context.Context {
	return context.WithValue(ctx, tenantContextKey{}, rt)
}

func (s *Server) runtimeFromRequest(r *http.Request) *tenantRuntime {
	if r != nil {
		if rt, ok := r.Context().Value(tenantContextKey{}).(*tenantRuntime); ok && rt != nil {
			return rt
		}
	}
	return s.tenantRuntime
}

// extractSubdomain extracts a single-label tenant slug from host when it is a
// subdomain of baseDomain (e.g. "acme.center.example.com" -> "acme", true).
// An exact match to baseDomain, IP literals, or unrelated domains return ("", false).
func extractSubdomain(hostHeader, baseDomain string) (slug string, isSubdomain bool, invalid bool) {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(baseDomain), "."))
	if base == "" {
		return "", false, false
	}
	host := strings.TrimSpace(hostHeader)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" || host == base {
		return "", false, false
	}
	suffix := "." + base
	if !strings.HasSuffix(host, suffix) {
		return "", false, false
	}
	sub := strings.TrimSuffix(host, suffix)
	if sub == "" || strings.Contains(sub, ".") {
		return "", true, true
	}
	return sub, true, false
}

func writeTenantSuspendedError(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "tenant_suspended",
		"code":  "tenant_suspended",
	})
}

func writeTenantNotFoundError(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{
		"error": "tenant_not_found",
		"code":  "tenant_not_found",
	})
}

// resolveHostSubdomain resolves Priority 1 (subdomain routing via Host header).
// matched==true means the request targeted a subdomain (resolved to rt if ok==true;
// error response already written if ok==false).
func (s *Server) resolveHostSubdomain(w http.ResponseWriter, r *http.Request) (rt *tenantRuntime, rec store.TenantRecord, matched bool, ok bool) {
	if s.platform == nil || strings.TrimSpace(s.cfg.BaseDomain) == "" {
		return nil, store.TenantRecord{}, false, true
	}
	slug, isSub, invalid := extractSubdomain(r.Host, s.cfg.BaseDomain)
	if !isSub {
		return nil, store.TenantRecord{}, false, true
	}
	if invalid {
		writeTenantNotFoundError(w)
		return nil, store.TenantRecord{}, true, false
	}
	rec, err := s.platform.ResolveTenantBySlug(r.Context(), slug)
	if err != nil {
		if errors.Is(err, store.ErrTenantNotFound) {
			writeTenantNotFoundError(w)
		} else {
			writeError(w, http.StatusInternalServerError, "could not resolve tenant")
		}
		return nil, store.TenantRecord{}, true, false
	}
	if rec.Status == store.TenantStatusSuspended {
		writeTenantSuspendedError(w)
		return nil, rec, true, false
	}
	rt, err = s.tenantRuntimeFor(rec.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load tenant runtime")
		return nil, rec, true, false
	}
	return rt, rec, true, true
}

func (s *Server) resolveTenantRecordRuntime(w http.ResponseWriter, rec store.TenantRecord) (*tenantRuntime, store.TenantRecord, bool) {
	if rec.Status == store.TenantStatusSuspended {
		writeTenantSuspendedError(w)
		return nil, rec, false
	}
	rt, err := s.tenantRuntimeFor(rec.ID)
	if err != nil {
		if errors.Is(err, store.ErrTenantNotFound) {
			writeTenantNotFoundError(w)
		} else {
			writeError(w, http.StatusInternalServerError, "could not load tenant runtime")
		}
		return nil, rec, false
	}
	return rt, rec, true
}

func (s *Server) resolveDefaultTenant(w http.ResponseWriter, ctx context.Context) (*tenantRuntime, store.TenantRecord, bool) {
	if s.platform == nil {
		return s.tenantRuntime, store.TenantRecord{
			ID:     store.DefaultTenantID,
			Slug:   store.DefaultTenantID,
			Status: store.TenantStatusActive,
		}, true
	}
	rec, err := s.platform.GetTenant(ctx, s.defaultTenantID())
	if err != nil {
		writeTenantNotFoundError(w)
		return nil, store.TenantRecord{}, false
	}
	return s.resolveTenantRecordRuntime(w, rec)
}

// resolveNodeTenant implements the hybrid 3-tier tenant resolution for node
// control endpoints:
//  1. Subdomain from Host when BaseDomain is configured.
//  2. Explicit protocol identifiers: ownerNetworkID, embedded .trust1. trust in
//     authKey, or tenant-tagged bearer token (ntok_<tid>_<secret>).
//  3. Fallback to Platform.DefaultTenantID().
func (s *Server) resolveNodeTenant(w http.ResponseWriter, r *http.Request, networkID, authKey, bearer string) (*tenantRuntime, store.TenantRecord, bool) {
	if s.platform == nil {
		return s.tenantRuntime, store.TenantRecord{
			ID:     store.DefaultTenantID,
			Slug:   store.DefaultTenantID,
			Status: store.TenantStatusActive,
		}, true
	}
	if rt, rec, matched, ok := s.resolveHostSubdomain(w, r); matched {
		return rt, rec, ok
	}

	ctx := r.Context()
	netID := strings.TrimSpace(networkID)
	if netID == "" && authKey != "" {
		if _, trust, err := owner.SplitEnrollmentCode(authKey); err == nil && trust != nil {
			netID = trust.NetworkID()
		}
	}
	if netID != "" {
		if rec, err := s.platform.ResolveTenantByNetworkID(ctx, netID); err == nil {
			return s.resolveTenantRecordRuntime(w, rec)
		}
		// Unknown network ID: fall through to default tenant so checkOwnerNetwork
		// returns the standard 403 mismatch error without leaking tenant existence.
		return s.resolveDefaultTenant(w, ctx)
	}
	if bearer != "" {
		if tag, _, tagged := unwrapTenantToken(bearer); tagged {
			rec, err := s.resolveTenantByTag(ctx, tag)
			if err != nil {
				if errors.Is(err, store.ErrTenantNotFound) {
					writeError(w, http.StatusUnauthorized, "unauthorized node")
				} else {
					writeError(w, http.StatusInternalServerError, "could not resolve tenant")
				}
				return nil, store.TenantRecord{}, false
			}
			return s.resolveTenantRecordRuntime(w, rec)
		}
	}
	return s.resolveDefaultTenant(w, ctx)
}

// resolvePairingTenant resolves the tenant for trusted-node pairing endpoints.
func (s *Server) resolvePairingTenant(w http.ResponseWriter, r *http.Request) (*tenantRuntime, bool) {
	if s.platform == nil {
		return s.tenantRuntime, true
	}
	if rt, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
		return rt, ok
	}
	if code := r.Header.Get(owner.TrustedNodePairCodeHeader); code != "" {
		hash := trustedNodePairingHash(code)
		if rec, err := s.platform.ResolveTenantByPairingHash(r.Context(), hash, time.Now()); err == nil {
			rt, _, ok := s.resolveTenantRecordRuntime(w, rec)
			return rt, ok
		}
	}
	rt, _, ok := s.resolveDefaultTenant(w, r.Context())
	return rt, ok
}

// resolveControllerTenant resolves the tenant for trusted-node and signed
// delegated controller API endpoints (and legacy Bearer /api/v1/admin/*).
func (s *Server) resolveControllerTenant(w http.ResponseWriter, r *http.Request) (*tenantRuntime, bool) {
	if s.platform == nil {
		return s.tenantRuntime, true
	}
	if rt, _, matched, ok := s.resolveHostSubdomain(w, r); matched {
		return rt, ok
	}
	ctx := r.Context()
	tid := r.PathValue("tenant")
	if tid == "" {
		tid = strings.TrimSpace(r.Header.Get("X-AckTier-Tenant-ID"))
	}
	if tid != "" {
		rec, err := s.resolveTenantByTag(ctx, tid)
		if err != nil {
			writeTenantNotFoundError(w)
			return nil, false
		}
		rt, _, ok := s.resolveTenantRecordRuntime(w, rec)
		return rt, ok
	}
	netID := strings.TrimSpace(r.URL.Query().Get("networkId"))
	if netID == "" {
		netID = strings.TrimSpace(r.Header.Get("X-AckTier-Network-ID"))
	}
	if netID != "" {
		if rec, err := s.platform.ResolveTenantByNetworkID(ctx, netID); err == nil {
			rt, _, ok := s.resolveTenantRecordRuntime(w, rec)
			return rt, ok
		}
	}
	rt, _, ok := s.resolveDefaultTenant(w, ctx)
	return rt, ok
}
