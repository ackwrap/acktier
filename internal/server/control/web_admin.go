package control

import (
	"bytes"
	"embed"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
)

const (
	adminURL         = "/admin/"
	adminAPIPrefix   = "/admin/api/"
	adminJSONLimit   = 64 << 10
	adminPolicyLimit = owner.MaxPayload
	csrfHeader       = "X-CSRF-Token"
)

//go:embed web
var adminAssets embed.FS

var errAdminBody = errors.New("invalid request body")

type webAdmin struct {
	server   *Server
	sessions webSessions
	logins   loginLimiter
}

type adminHandler func(http.ResponseWriter, *http.Request, webSession)

// AdminHandler serves the browser console and its session API. It is meant
// for a separate, loopback-by-default listener; the node listener never
// mounts these routes.
func (s *Server) AdminHandler() http.Handler {
	a := &webAdmin{server: s, sessions: webSessions{live: make(map[string]webSession)}}
	mux := http.NewServeMux()
	assets, _ := fs.Sub(adminAssets, "web/assets")
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, adminURL, http.StatusFound)
	})
	mux.HandleFunc("GET /admin/{$}", a.index)
	mux.Handle("GET /admin/assets/", http.StripPrefix("/admin/assets/", http.FileServerFS(assets)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ownerSetupRequired": s.ownerSetupPending()})
	})

	mux.HandleFunc("GET /admin/api/session", a.session)
	mux.HandleFunc("POST /admin/api/login", a.login)
	mux.HandleFunc("POST /admin/api/logout", a.auth(a.logout))
	mux.HandleFunc("POST /admin/api/password", a.auth(a.changePassword))
	mux.HandleFunc("POST /admin/api/setup/trusted-node", a.tenantAuth(a.beginTrustedNodePairing))
	mux.HandleFunc("POST /admin/api/setup/trusted-node/cancel", a.tenantAuth(a.cancelTrustedNodePairing))
	mux.HandleFunc("POST /admin/api/setup/managed", a.tenantAuth(a.setupManaged))
	mux.HandleFunc("GET /admin/api/trust", a.pinned(a.downloadTrust))
	mux.HandleFunc("PUT /admin/api/policy/active", a.pinned(a.managedApplyActivePolicy))
	mux.HandleFunc("GET /admin/api/policy/export", a.pinned(a.exportActivePolicy))
	mux.HandleFunc("POST /admin/api/drafts/{id}/publish", a.pinned(a.managedPublishDraft))
	mux.HandleFunc("POST /admin/api/authorization/renew", a.pinned(a.managedRenewAuthorization))
	mux.HandleFunc("POST /admin/api/requests/{key}/approve", a.pinned(a.managedApproveRequest))
	mux.HandleFunc("POST /admin/api/nodes/{key}/rename", a.pinned(a.managedRenameNode))
	mux.HandleFunc("POST /admin/api/nodes/{key}/routes", a.pinned(a.managedUpdateNodeRoutes))
	mux.HandleFunc("PUT /admin/api/nodes/{key}/member", a.pinned(a.managedUpdateMember))
	mux.HandleFunc("POST /admin/api/nodes/{key}/revoke", a.pinned(a.revokeNode))

	a.mountPlatformAdminAPI(mux)
	a.mountConsoleAPI(mux)
	a.mountPolicyAPI(mux)
	s.mountDelegatedControllerAPI(mux)
	mux.HandleFunc("/admin/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "not_found", "接口不存在。")
	})

	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAdminHeaders(w)
		if !adminTransportOK(r) {
			http.Error(w, "Web management requires HTTPS or local loopback HTTP", http.StatusForbidden)
			return
		}
		protected.ServeHTTP(w, r)
	})
}

func setAdminHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cache-Control", "no-store")
	h.Set("Vary", "Sec-Fetch-Site, Origin, Cookie")
}

func (a *webAdmin) index(w http.ResponseWriter, r *http.Request) {
	page, err := adminAssets.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "console assets missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page)
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func apiError(w http.ResponseWriter, status int, code, message string) {
	var body apiErrorBody
	body.Error.Code, body.Error.Message = code, message
	writeJSON(w, status, body)
}

// readBody reads a bounded request body.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return nil, errAdminBody
	}
	return raw, nil
}

// readStrict decodes exactly one JSON value and rejects unknown fields.
func readStrict(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	raw, err := readBody(w, r, limit)
	if err != nil {
		return err
	}
	if err := owner.DecodeJSON(bytes.NewReader(raw), dst); err != nil {
		return err
	}
	return nil
}

// auth requires a live session and, for state changes, the session's CSRF
// token in a request header in addition to same-origin protection.
func (a *webAdmin) auth(next adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := a.currentSession(r)
		if !ok {
			apiError(w, http.StatusUnauthorized, "unauthenticated", "请先登录管理台。")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !secretEqual(session.csrf, r.Header.Get(csrfHeader)) {
			apiError(w, http.StatusForbidden, "csrf", "页面已失效，请刷新后重试。")
			return
		}
		next(w, r, session)
	}
}

// pinned additionally requires an authorized tenant with a bound owner.
func (a *webAdmin) pinned(next adminHandler) http.HandlerFunc {
	return a.tenantAuth(func(w http.ResponseWriter, r *http.Request, s webSession) {
		rt := a.server.runtimeFromRequest(r)
		if _, ok := rt.store.OwnerTrust(); !ok {
			apiError(w, http.StatusConflict, "setup_required", "请先绑定所有者。")
			return
		}
		if rt.OwnerMode() == "trusted-node" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			apiError(w, http.StatusForbidden, "trusted_node_required", "The center is read-only in trusted node mode. Make changes on the trusted node.")
			return
		}
		next(w, r, s)
	})
}

func actor(s webSession) string {
	if s.userID != "" && s.username != "" {
		return s.username + "@" + clientKey(s.remote)
	}
	return "web@" + clientKey(s.remote)
}

func (rt *tenantRuntime) audit(actor, action, target, result, detail string) {
	if err := rt.store.AppendAudit(store.AuditEntry{Actor: actor, Action: action, Target: target, Result: result, Detail: detail}); err != nil {
		log.Printf("[audit] tenant=%s persist entry %s: %v", rt.tenantID, action, err)
	}
}

type sessionInfo struct {
	Authenticated      bool             `json:"authenticated"`
	SetupPending       bool             `json:"setupPending"`
	OwnerMode          string           `json:"ownerMode"`
	PasswordConfigured bool             `json:"passwordConfigured"`
	NodeControlURL     string           `json:"nodeControlUrl,omitempty"`
	CSRF               string           `json:"csrf,omitempty"`
	ExpiresAt          string           `json:"expiresAt,omitempty"`
	MultiTenant        bool             `json:"multiTenant"`
	StorageDriver      string           `json:"storageDriver,omitempty"`
	ActiveTenantID     string           `json:"activeTenantId,omitempty"`
	DefaultTenantID    string           `json:"defaultTenantId,omitempty"`
	User               *sessionUserInfo `json:"user,omitempty"`
	Tenants            []tenantSummary  `json:"tenants,omitempty"`
}

func (a *webAdmin) info(session *webSession) sessionInfo {
	return a.infoFor(nil, session, a.server.tenantRuntime)
}

func (a *webAdmin) session(w http.ResponseWriter, r *http.Request) {
	if s, ok := a.currentSession(r); ok {
		rt, ok := a.resolveAdminTenant(w, r, s)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, a.infoFor(r, &s, rt))
		return
	}
	writeJSON(w, http.StatusOK, a.infoFor(r, nil, a.server.tenantRuntime))
}

func (a *webAdmin) startSession(w http.ResponseWriter, r *http.Request, passwordAt time.Time) webSession {
	a.sessions.revoke(adminSessionID(r))
	id, session := a.sessions.create(time.Now(), passwordAt, r.RemoteAddr)
	c := adminCookie(r)
	c.Value = id
	c.Expires = session.expires
	http.SetCookie(w, &c)
	return session
}

func (a *webAdmin) reservePasswordWork(w http.ResponseWriter, r *http.Request) bool {
	if !a.logins.reserve(r.RemoteAddr, time.Now()) {
		w.Header().Set("Retry-After", "60")
		apiError(w, http.StatusTooManyRequests, "rate_limited", "密码验证繁忙，请稍后重试。")
		return false
	}
	return true
}

func (a *webAdmin) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "无法读取登录信息。")
		return
	}
	ctx := r.Context()
	username := strings.TrimSpace(req.Username)

	if a.server.platform != nil {
		users, listErr := a.server.platform.ListUsers(ctx)
		if listErr == nil && len(users) > 0 {
			if username == "" {
				username = "admin"
			}
			if !a.reservePasswordWork(w, r) {
				return
			}
			user, err := a.server.platform.AuthenticateUser(ctx, username, req.Password)
			a.logins.release()
			if errors.Is(err, store.ErrUserDisabled) {
				a.server.audit(username+"@"+clientKey(r.RemoteAddr), "login", "", "failure", "disabled")
				apiError(w, http.StatusForbidden, "user_disabled", "该管理员账号已被禁用。")
				return
			}
			if err != nil {
				a.server.audit(username+"@"+clientKey(r.RemoteAddr), "login", "", "failure", "")
				apiError(w, http.StatusUnauthorized, "bad_password", "用户名或密码不正确。")
				return
			}
			session := a.startUserSession(w, r, user)
			a.server.audit(actor(session), "login", "", "success", "")
			rt := a.server.tenantRuntime
			if !session.canAccessTenant(rt.tenantID) && len(session.tenantIDs) > 0 {
				if firstRT, err := a.server.tenantRuntimeFor(session.tenantIDs[0]); err == nil {
					rt = firstRT
				}
			}
			writeJSON(w, http.StatusOK, a.infoFor(r, &session, rt))
			return
		}
	}

	if !a.server.store.HasAdminPassword() {
		apiError(w, http.StatusServiceUnavailable, "no_password", "中心尚未设置管理员密码，请在中心主机上使用 -reset-admin-password 设置。")
		return
	}
	if username != "" && !strings.EqualFold(username, "admin") {
		apiError(w, http.StatusUnauthorized, "bad_password", "管理员密码不正确。")
		return
	}
	if !a.reservePasswordWork(w, r) {
		return
	}
	passwordAt, matched := a.server.store.CheckAdminPassword(req.Password)
	a.logins.release()
	if !matched {
		a.server.audit("web@"+clientKey(r.RemoteAddr), "login", "", "failure", "")
		apiError(w, http.StatusUnauthorized, "bad_password", "管理员密码不正确。")
		return
	}
	if !passwordAt.Equal(a.server.store.AdminPasswordUpdatedAt()) {
		apiError(w, http.StatusUnauthorized, "password_changed", "密码已更新，请使用新密码登录。")
		return
	}
	// Lazily bootstrap the super_admin user record on upgraded SQLite platform stores.
	if a.server.platform != nil {
		if user, err := a.server.platform.CreateUser(ctx, "admin", req.Password, store.RoleSuperAdmin, nil); err == nil {
			session := a.startUserSession(w, r, user)
			a.server.audit(actor(session), "login", "", "success", "")
			writeJSON(w, http.StatusOK, a.infoFor(r, &session, a.server.tenantRuntime))
			return
		} else if existing, gerr := a.server.platform.GetUserByUsername(ctx, "admin"); gerr == nil {
			session := a.startUserSession(w, r, existing)
			a.server.audit(actor(session), "login", "", "success", "")
			writeJSON(w, http.StatusOK, a.infoFor(r, &session, a.server.tenantRuntime))
			return
		}
	}
	session := a.startSession(w, r, passwordAt)
	a.server.audit(actor(session), "login", "", "success", "")
	writeJSON(w, http.StatusOK, a.infoFor(r, &session, a.server.tenantRuntime))
}

func (a *webAdmin) logout(w http.ResponseWriter, r *http.Request, s webSession) {
	a.sessions.revoke(adminSessionID(r))
	c := adminCookie(r)
	c.MaxAge = -1
	http.SetCookie(w, &c)
	a.server.audit(actor(s), "logout", "", "success", "")
	writeJSON(w, http.StatusOK, a.infoFor(r, nil, a.server.tenantRuntime))
}

func (a *webAdmin) changePassword(w http.ResponseWriter, r *http.Request, s webSession) {
	var req struct {
		Current string `json:"current"`
		Next    string `json:"next"`
	}
	if err := readStrict(w, r, 8<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "无法读取请求。")
		return
	}
	if !a.reservePasswordWork(w, r) {
		return
	}
	defer a.logins.release()

	if a.server.platform != nil && s.userID != "" {
		ctx := r.Context()
		if _, err := a.server.platform.AuthenticateUser(ctx, s.username, req.Current); err != nil {
			a.server.audit(actor(s), "password.change", s.username, "failure", "当前密码错误")
			apiError(w, http.StatusForbidden, "bad_password", "当前密码不正确。")
			return
		}
		updated, err := a.server.platform.SetUserPassword(ctx, s.userID, req.Next)
		if errors.Is(err, store.ErrWeakPassword) {
			apiError(w, http.StatusBadRequest, "weak_password", "新密码至少 12 个字符，最多 256 字节。")
			return
		} else if err != nil {
			log.Printf("[web-admin] persist user password: %v", err)
			apiError(w, http.StatusInternalServerError, "storage", "保存密码失败，请检查中心的存储。")
			return
		}
		if s.isSuperAdmin() && strings.EqualFold(s.username, "admin") {
			_ = a.server.store.SetAdminPassword(req.Next, store.AuditEntry{
				Actor: actor(s), Action: "password.change", Result: "success", Detail: "已撤销其他会话",
			})
		} else {
			a.server.audit(actor(s), "password.change", s.username, "success", "已撤销其他会话")
		}
		session := a.startUserSession(w, r, updated)
		rt := a.server.tenantRuntime
		if !session.canAccessTenant(rt.tenantID) && len(session.tenantIDs) > 0 {
			if firstRT, err := a.server.tenantRuntimeFor(session.tenantIDs[0]); err == nil {
				rt = firstRT
			}
		}
		writeJSON(w, http.StatusOK, a.infoFor(r, &session, rt))
		return
	}

	passwordAt, matched := a.server.store.CheckAdminPassword(req.Current)
	if !matched {
		a.server.audit(actor(s), "password.change", "", "failure", "当前密码错误")
		apiError(w, http.StatusForbidden, "bad_password", "当前密码不正确。")
		return
	}
	if !passwordAt.Equal(s.passwordAt) {
		apiError(w, http.StatusUnauthorized, "password_changed", "密码已更新，请重新登录。")
		return
	}
	nextAt, err := a.server.store.RotateAdminPassword(req.Next, passwordAt, store.AuditEntry{
		Actor: actor(s), Action: "password.change", Result: "success", Detail: "已撤销其他会话",
	})
	if errors.Is(err, store.ErrWeakPassword) {
		apiError(w, http.StatusBadRequest, "weak_password", "新密码至少 12 个字符，最多 256 字节。")
		return
	} else if errors.Is(err, store.ErrPasswordChanged) {
		apiError(w, http.StatusUnauthorized, "password_changed", "密码已更新，请重新登录。")
		return
	} else if err != nil {
		log.Printf("[web-admin] persist password: %v", err)
		apiError(w, http.StatusInternalServerError, "storage", "保存密码失败，请检查中心的存储。")
		return
	}
	session := a.startSession(w, r, nextAt)
	writeJSON(w, http.StatusOK, a.infoFor(r, &session, a.server.tenantRuntime))
}

func shortKey(k string) string {
	k = strings.TrimPrefix(k, "nodekey:")
	if len(k) > 16 {
		return k[:16] + "…"
	}
	return k
}
