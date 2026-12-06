package control

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/server/store"
)

type sessionUserInfo struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

type tenantSummary struct {
	ID           string    `json:"id"`
	Slug         string    `json:"slug"`
	Name         string    `json:"name"`
	NetworkID    string    `json:"networkId,omitempty"`
	Status       string    `json:"status"`
	OwnerMode    string    `json:"ownerMode"`
	MaxNodes     int       `json:"maxNodes,omitempty"`
	MaxRelayMbps float64   `json:"maxRelayMbps,omitempty"`
	NodeCount    int       `json:"nodeCount"`
	OnlineNodes  int       `json:"onlineNodes"`
	CreatedAt    time.Time `json:"createdAt,omitzero"`
	UpdatedAt    time.Time `json:"updatedAt,omitzero"`
}

func (a *webAdmin) currentSession(r *http.Request) (webSession, bool) {
	id := adminSessionID(r)
	if id == "" {
		return webSession{}, false
	}
	now := time.Now()
	if a.server.platform == nil {
		return a.sessions.get(id, now, a.server.store.AdminPasswordUpdatedAt())
	}
	session, ok := a.sessions.getRaw(id, now)
	if !ok {
		return webSession{}, false
	}
	if session.userID == "" {
		// Legacy password-only session on a platform store before bootstrap user creation.
		if !session.passwordAt.Equal(a.server.store.AdminPasswordUpdatedAt()) {
			a.sessions.revoke(id)
			return webSession{}, false
		}
		return session, true
	}
	user, err := a.server.platform.GetUser(r.Context(), session.userID)
	if err != nil || user.Disabled || user.PasswordGen != session.passwordGen {
		a.sessions.revoke(id)
		return webSession{}, false
	}
	session.username = user.Username
	session.role = user.Role
	session.tenantIDs = slices.Clone(user.TenantIDs)
	return session, true
}

func (a *webAdmin) startUserSession(w http.ResponseWriter, r *http.Request, user store.UserRecord) webSession {
	a.sessions.revoke(adminSessionID(r))
	id, session := a.sessions.createForUser(time.Now(), user, r.RemoteAddr)
	c := adminCookie(r)
	c.Value = id
	c.Expires = session.expires
	http.SetCookie(w, &c)
	return session
}

func requestedAdminTenantID(r *http.Request) string {
	if tid := strings.TrimSpace(r.Header.Get("X-AckTier-Tenant-ID")); tid != "" {
		return tid
	}
	return strings.TrimSpace(r.URL.Query().Get("tenantId"))
}

// resolveAdminTenant resolves the target tenant for an authenticated Web console
// request and verifies RBAC authorization.
func (a *webAdmin) resolveAdminTenant(w http.ResponseWriter, r *http.Request, s webSession) (*tenantRuntime, bool) {
	reqTID := requestedAdminTenantID(r)
	if a.server.platform == nil {
		if reqTID != "" && reqTID != store.DefaultTenantID {
			apiError(w, http.StatusNotFound, "tenant_not_found", "找不到指定的租户。")
			return nil, false
		}
		return a.server.tenantRuntime, true
	}

	tid := reqTID
	if tid == "" {
		defID := a.server.defaultTenantID()
		if s.canAccessTenant(defID) {
			tid = defID
		} else if len(s.tenantIDs) > 0 {
			tid = s.tenantIDs[0]
		} else {
			apiError(w, http.StatusForbidden, "forbidden", "当前账号没有可访问的租户。")
			return nil, false
		}
	}
	if !s.canAccessTenant(tid) {
		apiError(w, http.StatusForbidden, "forbidden", "无权访问该租户。")
		return nil, false
	}
	rt, err := a.server.tenantRuntimeFor(tid)
	if err != nil {
		if errors.Is(err, store.ErrTenantNotFound) {
			apiError(w, http.StatusNotFound, "tenant_not_found", "找不到指定的租户。")
		} else {
			apiError(w, http.StatusInternalServerError, "storage", "加载租户运行时失败。")
		}
		return nil, false
	}
	return rt, true
}

// tenantAuth requires a live session, CSRF check for writes, and an authorized tenant.
func (a *webAdmin) tenantAuth(next adminHandler) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request, s webSession) {
		rt, ok := a.resolveAdminTenant(w, r, s)
		if !ok {
			return
		}
		next(w, r.WithContext(withTenantRuntime(r.Context(), rt)), s)
	})
}

// superAdmin enforces role == "super_admin" (returning 403 for tenant_admin).
func (a *webAdmin) superAdmin(next adminHandler) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request, s webSession) {
		if !s.isSuperAdmin() {
			apiError(w, http.StatusForbidden, "forbidden", "仅平台超级管理员可执行此操作。")
			return
		}
		next(w, r, s)
	})
}

func (a *webAdmin) storageDriverName() string {
	if a.server.platform != nil {
		return a.server.platform.Driver()
	}
	return "sqlite"
}

func (a *webAdmin) buildTenantSummary(rec store.TenantRecord) tenantSummary {
	sum := tenantSummary{
		ID:           rec.ID,
		Slug:         rec.Slug,
		Name:         rec.Name,
		NetworkID:    rec.NetworkID,
		Status:       rec.Status,
		OwnerMode:    "unbound",
		MaxNodes:     rec.MaxNodes,
		MaxRelayMbps: rec.MaxRelayMbps,
		CreatedAt:    rec.CreatedAt,
		UpdatedAt:    rec.UpdatedAt,
	}
	if rt, err := a.server.tenantRuntimeFor(rec.ID); err == nil {
		sum.OwnerMode = rt.OwnerMode()
		if trust, ok := rt.store.OwnerTrust(); ok && sum.NetworkID == "" {
			sum.NetworkID = trust.NetworkID()
		}
		nodes := rt.store.ListNodes()
		activeNodes := 0
		for _, sn := range nodes {
			if !sn.Node.KeyRevoked {
				activeNodes++
			}
		}
		sum.NodeCount = activeNodes
		if a.server.presence != nil {
			sum.OnlineNodes = a.server.presence.OnlineCount(rec.ID)
		}
	}
	return sum
}

func (a *webAdmin) accessibleTenantSummaries(ctx context.Context, s webSession) []tenantSummary {
	if a.server.platform == nil {
		rec := store.TenantRecord{
			ID:     store.DefaultTenantID,
			Slug:   store.DefaultTenantID,
			Name:   "Default",
			Status: store.TenantStatusActive,
		}
		return []tenantSummary{a.buildTenantSummary(rec)}
	}
	all, err := a.server.platform.ListTenants(ctx)
	if err != nil {
		return nil
	}
	out := make([]tenantSummary, 0, len(all))
	for _, rec := range all {
		if s.canAccessTenant(rec.ID) {
			out = append(out, a.buildTenantSummary(rec))
		}
	}
	return out
}

func (a *webAdmin) passwordConfigured(ctx context.Context) bool {
	if a.server.store.HasAdminPassword() {
		return true
	}
	if a.server.platform != nil {
		users, err := a.server.platform.ListUsers(ctx)
		return err == nil && len(users) > 0
	}
	return false
}

func (a *webAdmin) infoFor(r *http.Request, session *webSession, rt *tenantRuntime) sessionInfo {
	if rt == nil {
		rt = a.server.tenantRuntime
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	mode := rt.OwnerMode()
	out := sessionInfo{
		SetupPending:       mode == "unbound" || mode == "trusted-node-waiting",
		OwnerMode:          mode,
		PasswordConfigured: a.passwordConfigured(ctx),
		MultiTenant:        a.server.platform != nil,
		StorageDriver:      a.storageDriverName(),
		ActiveTenantID:     rt.tenantID,
		DefaultTenantID:    a.server.defaultTenantID(),
	}
	if session != nil {
		out.Authenticated, out.CSRF = true, session.csrf
		out.ExpiresAt = session.expires.UTC().Format(time.RFC3339)
		role := session.role
		if role == "" {
			role = store.RoleSuperAdmin
		}
		username := session.username
		if username == "" {
			username = "admin"
		}
		out.User = &sessionUserInfo{
			ID:       session.userID,
			Username: username,
			Role:     role,
		}
		out.Tenants = a.accessibleTenantSummaries(ctx, *session)
		eff := a.server.effectiveEndpoints()
		if addr := eff.RelayAddr; out.SetupPending && addr != "" {
			scheme := "http"
			if eff.UseTLS {
				scheme = "https"
			}
			host := addr
			if a.server.platform != nil && strings.TrimSpace(a.server.cfg.BaseDomain) != "" && rt.tenantID != a.server.defaultTenantID() {
				if rec, err := a.server.platform.GetTenant(ctx, rt.tenantID); err == nil && rec.Slug != "" {
					if _, port, err := strings.Cut(addr, ":"); err && port != "" {
						host = rec.Slug + "." + strings.TrimSpace(a.server.cfg.BaseDomain) + ":" + port
					} else {
						host = rec.Slug + "." + strings.TrimSpace(a.server.cfg.BaseDomain)
					}
				}
			}
			out.NodeControlURL = (&url.URL{Scheme: scheme, Host: host}).String()
		}
	}
	return out
}
