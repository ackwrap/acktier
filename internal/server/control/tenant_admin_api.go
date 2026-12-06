package control

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/server/store"
)

type userSummary struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	TenantIDs []string  `json:"tenantIds"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func userSummaryOf(u store.UserRecord) userSummary {
	tids := slices.Clone(u.TenantIDs)
	if tids == nil {
		tids = []string{}
	}
	return userSummary{
		ID:        u.ID,
		Username:  u.Username,
		Role:      u.Role,
		TenantIDs: tids,
		Disabled:  u.Disabled,
		CreatedAt: u.CreatedAt,
		UpdatedAt: u.UpdatedAt,
	}
}

func (a *webAdmin) mountPlatformAdminAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/tenants", a.superAdmin(a.listTenants))
	mux.HandleFunc("POST /admin/api/tenants", a.superAdmin(a.createTenant))
	mux.HandleFunc("PATCH /admin/api/tenants/{id}", a.superAdmin(a.updateTenant))
	mux.HandleFunc("DELETE /admin/api/tenants/{id}", a.superAdmin(a.deleteTenant))

	mux.HandleFunc("GET /admin/api/users", a.superAdmin(a.listUsers))
	mux.HandleFunc("POST /admin/api/users", a.superAdmin(a.createUser))
	mux.HandleFunc("PATCH /admin/api/users/{id}", a.superAdmin(a.updateUser))
	mux.HandleFunc("DELETE /admin/api/users/{id}", a.superAdmin(a.deleteUser))
}

func (a *webAdmin) requirePlatformStore(w http.ResponseWriter) bool {
	if a.server.platform == nil {
		apiError(w, http.StatusNotImplemented, "multi_tenant_disabled", "当前服务端未启用多租户平台存储。")
		return false
	}
	return true
}

func (a *webAdmin) listTenants(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	all, err := a.server.platform.ListTenants(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, "storage", "读取租户列表失败。")
		return
	}
	items := make([]tenantSummary, 0, len(all))
	for _, rec := range all {
		items = append(items, a.buildTenantSummary(rec))
	}
	stats := a.server.relay.GlobalStats()
	endpoints := a.server.effectiveEndpoints()
	writeJSON(w, http.StatusOK, map[string]any{
		"tenants":         items,
		"defaultTenantId": a.server.defaultTenantID(),
		"storageDriver":   a.storageDriverName(),
		"relay":           map[string]any{"clients": stats.ActiveSessions, "frames": stats.ForwardedFrames, "bytes": stats.ForwardedBytes, "signalingOnly": a.server.cfg.DisableRelayData},
		"center":          map[string]any{"relayAddr": endpoints.RelayAddr, "stunAddr": endpoints.STUNAddr, "stunAltAddr": endpoints.STUNAltAddr, "useTLS": endpoints.UseTLS},
	})
}

func (a *webAdmin) createTenant(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	var req struct {
		Slug         string  `json:"slug"`
		Name         string  `json:"name"`
		MaxNodes     int     `json:"maxNodes"`
		MaxRelayMbps float64 `json:"maxRelayMbps"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "租户参数格式不正确。")
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	rec, err := a.server.platform.CreateTenant(r.Context(), store.CreateTenantRequest{
		ID:           generateTenantID(slug),
		Slug:         slug,
		Name:         strings.TrimSpace(req.Name),
		MaxNodes:     req.MaxNodes,
		MaxRelayMbps: req.MaxRelayMbps,
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidTenantSlug):
			apiError(w, http.StatusBadRequest, "invalid_slug", "租户标识仅允许小写字母、数字和连字符，且不能为保留名称。")
		case errors.Is(err, store.ErrInvalidTenant):
			apiError(w, http.StatusBadRequest, "invalid_tenant", "租户配额或名称无效。")
		case errors.Is(err, store.ErrTenantExists):
			apiError(w, http.StatusConflict, "tenant_exists", "该租户标识已存在。")
		default:
			apiError(w, http.StatusInternalServerError, "storage", "创建租户失败。")
		}
		return
	}
	a.server.applyTenantQuota(rec)
	a.server.tenantRuntime.audit(actor(s), "tenant.create", rec.ID, "success", rec.Slug)
	writeJSON(w, http.StatusCreated, map[string]any{
		"tenant": a.buildTenantSummary(rec),
	})
}

func (a *webAdmin) updateTenant(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Name         *string  `json:"name"`
		Status       *string  `json:"status"`
		MaxNodes     *int     `json:"maxNodes"`
		MaxRelayMbps *float64 `json:"maxRelayMbps"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "更新租户请求格式不正确。")
		return
	}
	updated, err := a.server.platform.UpdateTenant(r.Context(), id, func(rec *store.TenantRecord) error {
		if req.Name != nil {
			rec.Name = strings.TrimSpace(*req.Name)
		}
		if req.Status != nil {
			rec.Status = strings.ToLower(strings.TrimSpace(*req.Status))
		}
		if req.MaxNodes != nil {
			rec.MaxNodes = *req.MaxNodes
		}
		if req.MaxRelayMbps != nil {
			rec.MaxRelayMbps = *req.MaxRelayMbps
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrTenantNotFound):
			apiError(w, http.StatusNotFound, "tenant_not_found", "找不到指定的租户。")
		case errors.Is(err, store.ErrInvalidTenant), errors.Is(err, store.ErrInvalidTenantSlug):
			apiError(w, http.StatusBadRequest, "invalid_tenant", "租户状态或配额参数无效。")
		case errors.Is(err, store.ErrTenantExists):
			apiError(w, http.StatusConflict, "tenant_exists", "租户标识冲突。")
		default:
			apiError(w, http.StatusInternalServerError, "storage", "更新租户失败。")
		}
		return
	}
	if updated.Status == store.TenantStatusSuspended {
		a.server.suspendTenant(updated.ID)
	} else {
		a.server.applyTenantQuota(updated)
	}
	a.server.tenantRuntime.audit(actor(s), "tenant.update", updated.ID, "success", updated.Status)
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant": a.buildTenantSummary(updated),
	})
}

func (a *webAdmin) deleteTenant(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == store.DefaultTenantID || id == a.server.defaultTenantID() {
		apiError(w, http.StatusForbidden, "cannot_delete_default", "默认租户不允许删除。")
		return
	}
	if err := a.server.platform.DeleteTenant(r.Context(), id); err != nil {
		switch {
		case errors.Is(err, store.ErrTenantNotFound):
			apiError(w, http.StatusNotFound, "tenant_not_found", "找不到指定的租户。")
		case errors.Is(err, store.ErrCannotDeleteTenant):
			apiError(w, http.StatusConflict, "cannot_delete_tenant", "无法删除默认租户或最后一个活跃租户。")
		default:
			apiError(w, http.StatusInternalServerError, "storage", "删除租户失败。")
		}
		return
	}
	a.server.evictTenant(id)
	a.server.tenantRuntime.audit(actor(s), "tenant.delete", id, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *webAdmin) listUsers(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	users, err := a.server.platform.ListUsers(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, "storage", "读取用户列表失败。")
		return
	}
	out := make([]userSummary, 0, len(users))
	for _, u := range users {
		out = append(out, userSummaryOf(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (a *webAdmin) createUser(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	var req struct {
		Username  string   `json:"username"`
		Password  string   `json:"password"`
		Role      string   `json:"role"`
		TenantIDs []string `json:"tenantIds"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "创建用户请求格式不正确。")
		return
	}
	if !a.reservePasswordWork(w, r) {
		return
	}
	user, err := a.server.platform.CreateUser(r.Context(), req.Username, req.Password, req.Role, req.TenantIDs)
	a.logins.release()
	if err != nil {
		switch {
		case errors.Is(err, store.ErrUserExists):
			apiError(w, http.StatusConflict, "user_exists", "该用户名已存在。")
		case errors.Is(err, store.ErrInvalidRole):
			apiError(w, http.StatusBadRequest, "invalid_role", "角色必须为 super_admin 或 tenant_admin。")
		case errors.Is(err, store.ErrWeakPassword):
			apiError(w, http.StatusBadRequest, "weak_password", "密码至少 12 个字符，最多 256 字节。")
		case errors.Is(err, store.ErrTenantNotFound):
			apiError(w, http.StatusBadRequest, "tenant_not_found", "绑定的租户不存在。")
		default:
			apiError(w, http.StatusBadRequest, "invalid_user", err.Error())
		}
		return
	}
	a.server.tenantRuntime.audit(actor(s), "user.create", user.Username, "success", user.Role)
	writeJSON(w, http.StatusCreated, map[string]any{"user": userSummaryOf(user)})
}

func (a *webAdmin) updateUser(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Role      *string   `json:"role"`
		TenantIDs *[]string `json:"tenantIds"`
		Disabled  *bool     `json:"disabled"`
		Password  string    `json:"password"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "更新用户请求格式不正确。")
		return
	}
	if id == s.userID && ((req.Disabled != nil && *req.Disabled) || (req.Role != nil && *req.Role != store.RoleSuperAdmin)) {
		apiError(w, http.StatusForbidden, "cannot_lock_self", "不能禁用或降级当前登录的超级管理员账号。")
		return
	}
	update := store.UpdateUserRequest{Role: req.Role, TenantIDs: req.TenantIDs, Disabled: req.Disabled}
	if req.Password != "" {
		if !a.reservePasswordWork(w, r) {
			return
		}
		defer a.logins.release()
		update.Password = &req.Password
	}
	updated, err := a.server.platform.UpdateUser(r.Context(), id, update)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrWeakPassword):
			apiError(w, http.StatusBadRequest, "weak_password", "密码至少 12 个字符，最多 256 字节。")
		case errors.Is(err, store.ErrUserNotFound):
			apiError(w, http.StatusNotFound, "user_not_found", "找不到该用户。")
		case errors.Is(err, store.ErrInvalidRole):
			apiError(w, http.StatusBadRequest, "invalid_role", "角色必须为 super_admin 或 tenant_admin。")
		case errors.Is(err, store.ErrTenantNotFound):
			apiError(w, http.StatusBadRequest, "tenant_not_found", "绑定的租户不存在。")
		default:
			apiError(w, http.StatusInternalServerError, "storage", "更新用户失败。")
		}
		return
	}
	a.server.tenantRuntime.audit(actor(s), "user.update", updated.Username, "success", updated.Role)
	writeJSON(w, http.StatusOK, map[string]any{"user": userSummaryOf(updated)})
}

func (a *webAdmin) deleteUser(w http.ResponseWriter, r *http.Request, s webSession) {
	if !a.requirePlatformStore(w) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		apiError(w, http.StatusBadRequest, "bad_request", "用户 ID 不能为空。")
		return
	}
	if id == s.userID {
		apiError(w, http.StatusForbidden, "cannot_delete_self", "不能删除当前登录的管理员账号。")
		return
	}
	if err := a.server.platform.DeleteUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			apiError(w, http.StatusNotFound, "user_not_found", "找不到该用户。")
			return
		}
		apiError(w, http.StatusInternalServerError, "storage", "删除用户失败。")
		return
	}
	a.server.tenantRuntime.audit(actor(s), "user.delete", id, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
