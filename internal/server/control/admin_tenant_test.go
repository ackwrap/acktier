package control_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
)

func TestBearerAdminMutationChecksTargetTenant(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(control.NewServer(control.Config{AdminToken: "test-admin"}, st).Handler())
	defer server.Close()
	admin := client.NewAdminClient(server.URL, "test-admin", server.Client())
	admin.SetTenant("other")
	if _, err := admin.CreatePreAuthKey(t.Context(), client.CreateKeyOptions{}); err == nil {
		t.Fatal("unexpected success for unknown tenant")
	}
	if len(st.ListPreAuthKeys()) != 0 {
		t.Fatal("unknown tenant request changed the current store")
	}
	admin.SetTenant(store.DefaultTenantID)
	if _, err := admin.CreatePreAuthKey(t.Context(), client.CreateKeyOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestBearerAdminSelectsOneTenant(t *testing.T) {
	ps, err := store.OpenPlatformStore(t.Context(), store.PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	rec, err := ps.CreateTenant(t.Context(), store.CreateTenantRequest{Slug: "east"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := control.NewMultiTenantServer(control.Config{AdminToken: "test-admin"}, ps)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	admin := client.NewAdminClient(server.URL, "test-admin", server.Client())
	admin.SetTenant(rec.Slug)
	if _, err := admin.CreatePreAuthKey(t.Context(), client.CreateKeyOptions{}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+rec.ID+"/admin/keys", nil)
	req.Header.Set("Authorization", "Bearer test-admin")
	req.Header.Set(client.AdminTenantIDHeader, store.DefaultTenantID)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("conflicting tenant selectors: HTTP %d", w.Code)
	}
	target, err := ps.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(target.ListPreAuthKeys()) != 1 || len(ps.DefaultTenant().ListPreAuthKeys()) != 0 {
		t.Fatal("key was not confined to the selected tenant")
	}
}
