package control

import (
	"net/http"
	"strings"
)

func (s *Server) adminTenantMatches(r *http.Request, tenant string) bool {
	targets := r.Header.Values("X-AckTier-Tenant-ID")
	if target := r.PathValue("tenant"); target != "" {
		targets = append([]string{target}, targets...)
	}
	for _, requested := range targets {
		if requested == tenant {
			continue
		}
		rec, err := s.resolveTenantByTag(r.Context(), requested)
		if requested == "" || err != nil || rec.ID != tenant {
			return false
		}
	}
	return true
}

func (s *Server) mountBearerAdmin(mux *http.ServeMux) {
	mount := func(pattern string, handler http.HandlerFunc) {
		protected := s.requireAdmin(handler)
		mux.HandleFunc(pattern, protected)
		mux.HandleFunc(strings.Replace(pattern, "/api/v1/admin/", "/api/v1/tenants/{tenant}/admin/", 1), protected)
	}
	mount("GET /api/v1/admin/status", s.handleAdminStatus)
	mount("GET /api/v1/admin/nodes", s.handleAdminListNodes)
	mount("DELETE /api/v1/admin/nodes/{id}", s.legacyPolicyOnly(s.handleAdminDeleteNode))
	mount("POST /api/v1/admin/nodes/{id}/rekey", s.legacyPolicyOnly(s.handleAdminRekeyNode))
	mount("POST /api/v1/admin/nodes/{id}/rename", s.legacyPolicyOnly(s.handleAdminRenameNode))
	mount("POST /api/v1/admin/nodes/{id}/routes/approve", s.legacyPolicyOnly(s.handleAdminApproveRoutes))
	mount("GET /api/v1/admin/keys", s.handleAdminListKeys)
	mount("POST /api/v1/admin/keys", s.handleAdminCreateKey)
	mount("DELETE /api/v1/admin/keys/{id}", s.handleAdminRevokeKey)
	mount("GET /api/v1/admin/acl", s.legacyPolicyOnly(s.handleAdminGetACL))
	mount("PUT /api/v1/admin/acl", s.legacyPolicyOnly(s.handleAdminPutACL))
	mount("PUT /api/v1/admin/dns", s.legacyPolicyOnly(s.handleAdminPutDNS))
	mount("GET /api/v1/admin/owner/requests", s.handleOwnerRequests)
	mount("DELETE /api/v1/admin/owner/requests/{key}", s.handleRejectOwnerRequest)
	mount("PUT /api/v1/admin/owner/authorization", s.handleOwnerPublication)
	mount("GET /api/v1/admin/owner/authorization", s.handleGetOwnerPublication)
}
