package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/internal/server/vault"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type adminTestClient struct {
	t      *testing.T
	base   string
	client *http.Client
	csrf   string
}

func newAdminTestClient(t *testing.T, baseURL string) *adminTestClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &adminTestClient{
		t:      t,
		base:   strings.TrimRight(baseURL, "/"),
		client: &http.Client{Jar: jar, Timeout: 10 * time.Second},
	}
}

func (c *adminTestClient) do(method, path, tenantID string, body any) (*http.Response, []byte) {
	c.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead && c.csrf != "" {
		req.Header.Set(csrfHeader, c.csrf)
	}
	if tenantID != "" {
		req.Header.Set("X-AckTier-Tenant-ID", tenantID)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("read %s %s: %v", method, path, err)
	}
	return resp, raw
}

func (c *adminTestClient) login(username, password string) sessionInfo {
	c.t.Helper()
	resp, raw := c.do(http.MethodPost, "/admin/api/login", "", map[string]string{
		"username": username,
		"password": password,
	})
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("login(%q) status = %d: %s", username, resp.StatusCode, raw)
	}
	var info sessionInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		c.t.Fatalf("decode login session: %v", err)
	}
	c.csrf = info.CSRF
	return info
}

func newMultiTenantTestEnv(t *testing.T, baseDomain string) (*store.PlatformStore, *vault.Vault, *Server, *httptest.Server, *httptest.Server) {
	t.Helper()
	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), "state")
	dbPath := filepath.Join(stateDir, "platform.sqlite")
	ps, err := store.OpenPlatformStore(ctx, store.PlatformConfig{Driver: "sqlite", DSN: dbPath})
	if err != nil {
		t.Fatalf("open platform store: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })

	keyVault, err := vault.LoadOrCreateFile(filepath.Join(stateDir, "master.key"))
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	const superPass = "super-admin-secret-pw-123"
	if err := ps.DefaultTenant().SetAdminPassword(superPass); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.CreateUser(ctx, "admin", superPass, store.RoleSuperAdmin, nil); err != nil {
		t.Fatal(err)
	}

	srv, err := NewMultiTenantServer(Config{
		RequireOwner: true,
		Vault:        keyVault,
		BaseDomain:   baseDomain,
		PublicHost:   "127.0.0.1",
		RelayAddr:    "127.0.0.1:8080",
	}, ps)
	if err != nil {
		t.Fatalf("NewMultiTenantServer: %v", err)
	}
	t.Cleanup(srv.Close)

	nodeTS := httptest.NewServer(srv.Handler())
	t.Cleanup(nodeTS.Close)
	adminTS := httptest.NewServer(srv.AdminHandler())
	t.Cleanup(adminTS.Close)

	return ps, keyVault, srv, nodeTS, adminTS
}

func dialRelayTestSession(t *testing.T, nodeURL string, nodeKey types.PublicKey, token string) (net.Conn, *bufio.Reader) {
	t.Helper()
	u, err := url.Parse(nodeURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		t.Fatalf("dial relay %s: %v", u.Host, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req := "GET /relay HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: acktier-relay\r\nConnection: Upgrade\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("relay upgrade failed: status=%q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read upgrade headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if err := protocol.WriteFrame(conn, protocol.EncodeRelayBind(nodeKey, token)); err != nil {
		t.Fatalf("write relay bind frame: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	ackFrame, err := protocol.ReadFrame(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("read relay bind ack: %v", err)
	}
	ok, msg, err := protocol.DecodeRelayBindAck(ackFrame)
	if err != nil || !ok {
		t.Fatalf("relay bind rejected: ok=%v msg=%q err=%v", ok, msg, err)
	}
	return conn, br
}

func TestMultiTenantIsolationHybridRoutingVaultAndRelay(t *testing.T) {
	ps, keyVault, srv, nodeTS, adminTS := newMultiTenantTestEnv(t, "center.example.com")
	super := newAdminTestClient(t, adminTS.URL)
	super.login("admin", "super-admin-secret-pw-123")

	// 1. Create two isolated tenants: acme and beta.
	for _, slug := range []string{"acme", "beta"} {
		resp, raw := super.do(http.MethodPost, "/admin/api/tenants", "", map[string]any{
			"slug": slug, "name": strings.ToUpper(slug),
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create tenant %s: status=%d body=%s", slug, resp.StatusCode, raw)
		}
	}

	// 2. Initialize independent managed owners for both tenants (vault-encrypted keys).
	initTenant := func(tid string) string {
		resp, raw := super.do(http.MethodPost, "/admin/api/setup/managed", tid, map[string]any{"confirm": true})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("setup managed %s: status=%d body=%s", tid, resp.StatusCode, raw)
		}
		var out struct {
			NetworkID string `json:"networkId"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.NetworkID == "" {
			t.Fatalf("invalid setup response for %s: %s", tid, raw)
		}
		return out.NetworkID
	}
	acmeNetID := initTenant("acme")
	betaNetID := initTenant("beta")
	if acmeNetID == betaNetID {
		t.Fatalf("acme and beta generated identical NetworkID %s", acmeNetID)
	}

	// Verify both signers are envelope-encrypted in DB and tenant-bound via Vault AAD.
	acmeStore, err := ps.Tenant("acme")
	if err != nil {
		t.Fatal(err)
	}
	betaStore, err := ps.Tenant("beta")
	if err != nil {
		t.Fatal(err)
	}
	acmeSealed := acmeStore.EncryptedSignerKey()
	betaSealed := betaStore.EncryptedSignerKey()
	if len(acmeSealed) == 0 || len(betaSealed) == 0 {
		t.Fatalf("expected encrypted signer keys in DB: acme=%d beta=%d", len(acmeSealed), len(betaSealed))
	}
	if _, err := keyVault.OpenSignerKey("acme", acmeSealed); err != nil {
		t.Fatalf("open acme signer key failed: %v", err)
	}
	if _, err := keyVault.OpenSignerKey("beta", acmeSealed); err == nil {
		t.Fatal("vault opened acme sealed key under beta tenant ID!")
	}

	// Verify restart restores both vault-encrypted managed signers cleanly.
	restarted, err := NewMultiTenantServer(Config{RequireOwner: true, Vault: keyVault, BaseDomain: "center.example.com"}, ps)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := restarted.LoadManagedSigner(); err != nil {
		t.Fatalf("restarted LoadManagedSigner failed: %v", err)
	}
	for _, tid := range []string{"acme", "beta"} {
		rt, err := restarted.tenantRuntimeFor(tid)
		if err != nil || !rt.ManagedOwnerEnabled() {
			t.Fatalf("restarted tenant %s managed signer not loaded: err=%v", tid, err)
		}
	}

	// 3. Create one-time direct invitations (with .trust1. suffix) in both tenants.
	createInvite := func(tid, label string) string {
		resp, raw := super.do(http.MethodPost, "/admin/api/keys", tid, map[string]any{
			"label": label, "ttlHours": 4, "direct": true,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create invite %s/%s: status=%d body=%s", tid, label, resp.StatusCode, raw)
		}
		var out struct {
			Key string `json:"key"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode invite response: %s", raw)
		}
		if _, trust, err := owner.SplitEnrollmentCode(out.Key); err != nil || trust == nil {
			t.Fatalf("expected valid .trust1. invitation key, got %q (err=%v)", out.Key, err)
		}
		return out.Key
	}

	// Verify unknown subdomain is rejected with 404.
	unknownReq, _ := http.NewRequest(http.MethodGet, nodeTS.URL+"/api/v1/node/owner-trust", nil)
	unknownReq.Host = "ghost.center.example.com"
	unknownResp, err := nodeTS.Client().Do(unknownReq)
	if err != nil {
		t.Fatal(err)
	}
	unknownResp.Body.Close()
	if unknownResp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown subdomain status = %d, want 404", unknownResp.StatusCode)
	}

	registerNode := func(hostOverride string, mk, nk types.PublicKey, hostname, netID, authKey string) types.RegisterResponse {
		t.Helper()
		raw, _ := json.Marshal(types.RegisterRequest{
			MachineKey:     mk,
			NodeKey:        nk,
			Hostname:       hostname,
			OwnerNetworkID: netID,
			AuthKey:        authKey,
		})
		req, err := http.NewRequest(http.MethodPost, nodeTS.URL+"/api/v1/node/register", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if hostOverride != "" {
			req.Host = hostOverride
		}
		resp, err := nodeTS.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("register %s (host=%q): status=%d body=%s", hostname, hostOverride, resp.StatusCode, body)
		}
		var out types.RegisterResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Shared keypair used in BOTH acme AND beta with the exact same NodeKey and Hostname!
	sharedMK, _ := types.GeneratePrivateKey()
	sharedNK, _ := types.GeneratePrivateKey()
	acmePeerMK, _ := types.GeneratePrivateKey()
	acmePeerNK, _ := types.GeneratePrivateKey()
	betaOnlyMK, _ := types.GeneratePrivateKey()
	betaOnlyNK, _ := types.GeneratePrivateKey()

	// Register acme-shared via SUBDOMAIN routing (acme.center.example.com)
	acmeShared := registerNode("acme.center.example.com", sharedMK.Public(), sharedNK.Public(), "shared-box", acmeNetID, createInvite("acme", "acme-shared"))
	// Register acme-peer via SINGLE-ORIGIN OwnerNetworkID + .trust1. routing (no subdomain!)
	acmePeer := registerNode("", acmePeerMK.Public(), acmePeerNK.Public(), "acme-peer", acmeNetID, createInvite("acme", "acme-peer"))
	// Register beta-shared (SAME NodeKey & Hostname!) via SINGLE-ORIGIN routing
	betaShared := registerNode("", sharedMK.Public(), sharedNK.Public(), "shared-box", betaNetID, createInvite("beta", "beta-shared"))
	// Register beta-only via SUBDOMAIN routing (beta.center.example.com)
	betaOnly := registerNode("beta.center.example.com", betaOnlyMK.Public(), betaOnlyNK.Public(), "beta-only", betaNetID, createInvite("beta", "beta-only"))

	// Verify tenant-tagged tokens parse via vault.ParseTenantToken.
	if tid, ok := vault.ParseTenantToken(acmeShared.NodeToken); !ok || tid != "acme" {
		t.Fatalf("acme token not tenant-tagged: %q (tid=%q ok=%v)", acmeShared.NodeToken, tid, ok)
	}
	if tid, ok := vault.ParseTenantToken(betaShared.NodeToken); !ok || tid != "beta" {
		t.Fatalf("beta token not tenant-tagged: %q (tid=%q ok=%v)", betaShared.NodeToken, tid, ok)
	}

	// Verify NetMap isolation: acmePeer must see acmeShared, NEVER betaOnly; betaOnly sees betaShared, NEVER acmePeer.
	hasPeer := func(nm types.NetMap, key types.PublicKey) bool {
		for _, p := range nm.Peers {
			if p.NodeKey == key {
				return true
			}
		}
		return false
	}
	if !hasPeer(acmePeer.NetMap, sharedNK.Public()) || hasPeer(acmePeer.NetMap, betaOnlyNK.Public()) {
		t.Fatalf("acme NetMap leaked or missed peers: %+v", acmePeer.NetMap.Peers)
	}
	if !hasPeer(betaOnly.NetMap, sharedNK.Public()) || hasPeer(betaOnly.NetMap, acmePeerNK.Public()) {
		t.Fatalf("beta NetMap leaked or missed peers: %+v", betaOnly.NetMap.Peers)
	}

	// 4. Verify Heartbeat updates live PresenceStore with ZERO durable DB writes!
	rtAcme, err := srv.tenantRuntimeFor("acme")
	if err != nil {
		t.Fatal(err)
	}
	durableBefore := rtAcme.hbDurableWriteCount.Load()
	sendHB := func(hostOverride, netID, token string, nk types.PublicKey, eps []types.Endpoint, routes []netip.Prefix) int {
		raw, _ := json.Marshal(types.HeartbeatRequest{
			NodeKey:          nk,
			OwnerNetworkID:   netID,
			Endpoints:        eps,
			AdvertisedRoutes: routes,
		})
		req, _ := http.NewRequest(http.MethodPost, nodeTS.URL+"/api/v1/node/heartbeat", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if hostOverride != "" {
			req.Host = hostOverride
		}
		resp, err := nodeTS.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	epAcme := []types.Endpoint{{Proto: types.ProtoUDP, Addr: "198.51.100.42:51820"}}
	if code := sendHB("", acmeNetID, acmeShared.NodeToken, sharedNK.Public(), epAcme, nil); code != http.StatusOK {
		t.Fatalf("acme heartbeat status = %d", code)
	}
	if got := rtAcme.hbDurableWriteCount.Load() - durableBefore; got != 0 {
		t.Fatalf("ephemeral heartbeat performed %d durable DB writes, want 0", got)
	}
	pAcme, ok := srv.Presence().Get("acme", sharedNK.Public())
	if !ok || !pAcme.Online || len(pAcme.Endpoints) != 1 || pAcme.Endpoints[0].Addr != "198.51.100.42:51820" {
		t.Fatalf("PresenceStore did not reflect live acme heartbeat: ok=%v p=%+v", ok, pAcme)
	}
	// Verify beta's copy of the SAME NodeKey was NOT affected by acme's heartbeat!
	pBeta, _ := srv.Presence().Get("beta", sharedNK.Public())
	if len(pBeta.Endpoints) != 0 {
		t.Fatalf("acme heartbeat leaked endpoints into beta presence: %+v", pBeta.Endpoints)
	}
	// Cross-tenant token presentation must be rejected with 401!
	if code := sendHB("beta.center.example.com", betaNetID, acmeShared.NodeToken, sharedNK.Public(), epAcme, nil); code != http.StatusUnauthorized {
		t.Fatalf("cross-tenant heartbeat with acme token on beta got %d, want 401", code)
	}
	// Durable AdvertisedRoutes change MUST persist once!
	if code := sendHB("", acmeNetID, acmeShared.NodeToken, sharedNK.Public(), epAcme, []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}); code != http.StatusOK {
		t.Fatalf("acme route heartbeat status = %d", code)
	}
	if got := rtAcme.hbDurableWriteCount.Load() - durableBefore; got != 1 {
		t.Fatalf("AdvertisedRoutes change performed %d durable DB writes, want 1", got)
	}

	// 5. Verify /relay isolation between acme and beta (even with shared NodeKey!).
	connAcmePeer, _ := dialRelayTestSession(t, nodeTS.URL, acmePeerNK.Public(), acmePeer.NodeToken)
	connAcmeShared, brAcmeShared := dialRelayTestSession(t, nodeTS.URL, sharedNK.Public(), acmeShared.NodeToken)
	connBetaShared, brBetaShared := dialRelayTestSession(t, nodeTS.URL, sharedNK.Public(), betaShared.NodeToken)
	connBetaOnly, brBetaOnly := dialRelayTestSession(t, nodeTS.URL, betaOnlyNK.Public(), betaOnly.NodeToken)

	// Send frame from acmePeer -> sharedNK: MUST arrive at acmeShared, NEVER at betaShared!
	wantPayload := []byte("acme-secret-payload")
	if err := protocol.WriteFrame(connAcmePeer, protocol.EncodeRelayForward(protocol.DefaultHopTTL, acmePeerNK.Public(), sharedNK.Public(), wantPayload)); err != nil {
		t.Fatal(err)
	}
	_ = connAcmeShared.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotFrame, err := protocol.ReadFrame(brAcmeShared)
	_ = connAcmeShared.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("acmeShared did not receive intra-tenant relay frame: %v", err)
	}
	_, src, dst, inner, err := protocol.DecodeRelayForward(gotFrame)
	if err != nil || src != acmePeerNK.Public() || dst != sharedNK.Public() || !bytes.Equal(inner, wantPayload) {
		t.Fatalf("unexpected intra-tenant relay frame: src=%v dst=%v inner=%q err=%v", src, dst, string(inner), err)
	}
	// Send frame from acmePeer -> betaOnlyNK: MUST be dropped (not delivered to betaOnly)!
	if err := protocol.WriteFrame(connAcmePeer, protocol.EncodeRelayForward(protocol.DefaultHopTTL, acmePeerNK.Public(), betaOnlyNK.Public(), []byte("cross-tenant-attack"))); err != nil {
		t.Fatal(err)
	}
	// Verify neither betaShared nor betaOnly received anything.
	for name, pair := range map[string]struct {
		c  net.Conn
		br *bufio.Reader
	}{
		"betaShared": {connBetaShared, brBetaShared},
		"betaOnly":   {connBetaOnly, brBetaOnly},
	} {
		_ = pair.c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		_, rerr := protocol.ReadFrame(pair.br)
		_ = pair.c.SetReadDeadline(time.Time{})
		if rerr == nil {
			t.Fatalf("SECURITY VIOLATION: %s received cross-tenant relay frame!", name)
		}
	}
}

func TestMultiTenantRBACAndSuperAdminGuard(t *testing.T) {
	_, _, _, _, adminTS := newMultiTenantTestEnv(t, "center.example.com")
	super := newAdminTestClient(t, adminTS.URL)
	superSess := super.login("admin", "super-admin-secret-pw-123")
	if !superSess.MultiTenant || superSess.User == nil || superSess.User.Role != store.RoleSuperAdmin {
		t.Fatalf("unexpected super_admin session: %+v", superSess)
	}

	for _, slug := range []string{"acme", "beta"} {
		resp, raw := super.do(http.MethodPost, "/admin/api/tenants", "", map[string]any{"slug": slug, "name": slug})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create tenant %s: %d %s", slug, resp.StatusCode, raw)
		}
		resp, raw = super.do(http.MethodPost, "/admin/api/setup/managed", slug, map[string]any{"confirm": true})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("setup tenant %s: %d %s", slug, resp.StatusCode, raw)
		}
	}

	// Create tenant_admin "alice" bound ONLY to "acme".
	resp, raw := super.do(http.MethodPost, "/admin/api/users", "", map[string]any{
		"username":  "alice",
		"password":  "alice-tenant-admin-pw-123",
		"role":      store.RoleTenantAdmin,
		"tenantIds": []string{"acme"},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user alice: status=%d body=%s", resp.StatusCode, raw)
	}
	var createdUser struct {
		User userSummary `json:"user"`
	}
	if err := json.Unmarshal(raw, &createdUser); err != nil {
		t.Fatal(err)
	}

	// Login as alice.
	resp, raw = super.do(http.MethodPatch, "/admin/api/users/"+createdUser.User.ID, "", map[string]any{
		"disabled": true, "tenantIds": []string{}, "password": "short",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid combined account edit: %d %s", resp.StatusCode, raw)
	}
	alice := newAdminTestClient(t, adminTS.URL)
	aliceSess := alice.login("alice", "alice-tenant-admin-pw-123")
	if aliceSess.User == nil || aliceSess.User.Role != store.RoleTenantAdmin || len(aliceSess.Tenants) != 1 || aliceSess.Tenants[0].ID != "acme" {
		t.Fatalf("unexpected alice session: %+v", aliceSess)
	}

	// alice CAN manage acme.
	if r, body := alice.do(http.MethodGet, "/admin/api/overview", "acme", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("alice acme overview: %d %s", r.StatusCode, body)
	}
	if r, body := alice.do(http.MethodPost, "/admin/api/keys", "acme", map[string]any{"label": "alice-key", "ttlHours": 2}); r.StatusCode != http.StatusCreated {
		t.Fatalf("alice acme create key: %d %s", r.StatusCode, body)
	}

	// alice MUST receive 403 on beta!
	for _, tc := range []struct {
		method, path, tid string
		body              any
	}{
		{http.MethodGet, "/admin/api/overview", "beta", nil},
		{http.MethodGet, "/admin/api/nodes", "beta", nil},
		{http.MethodGet, "/admin/api/session?tenantId=beta", "", nil},
		{http.MethodPost, "/admin/api/keys", "beta", map[string]any{"label": "intrude", "ttlHours": 1}},
	} {
		if r, body := alice.do(tc.method, tc.path, tc.tid, tc.body); r.StatusCode != http.StatusForbidden {
			t.Fatalf("alice %s %s (tid=%s) got %d, want 403: %s", tc.method, tc.path, tc.tid, r.StatusCode, body)
		}
	}

	// alice MUST receive 403 on super_admin platform endpoints (/tenants, /users, /cftunnel)!
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/admin/api/tenants", nil},
		{http.MethodPost, "/admin/api/tenants", map[string]any{"slug": "rogue", "name": "Rogue"}},
		{http.MethodGet, "/admin/api/users", nil},
		{http.MethodPost, "/admin/api/users", map[string]any{"username": "bob", "password": "bob-password-1234", "role": "super_admin"}},
		{http.MethodGet, "/admin/api/cftunnel", nil},
		{http.MethodPut, "/admin/api/cftunnel", map[string]any{"mode": "off"}},
	} {
		if r, body := alice.do(tc.method, tc.path, "", tc.body); r.StatusCode != http.StatusForbidden {
			t.Fatalf("alice %s %s got %d, want 403: %s", tc.method, tc.path, r.StatusCode, body)
		}
	}

	// Super-admin CAN access /admin/api/cftunnel.
	if r, body := super.do(http.MethodGet, "/admin/api/cftunnel", "", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("super_admin GET /cftunnel got %d: %s", r.StatusCode, body)
	}

	// Super-admin rotates alice's password -> alice's existing session is immediately invalidated!
	if r, body := super.do(http.MethodPatch, "/admin/api/users/"+createdUser.User.ID, "", map[string]any{
		"password": "alice-rotated-password-456",
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("super_admin rotate alice password: %d %s", r.StatusCode, body)
	}
	if r, _ := alice.do(http.MethodGet, "/admin/api/overview", "acme", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("alice stale session after password rotation got %d, want 401", r.StatusCode)
	}

	// Super-admin cannot delete self.
	if r, _ := super.do(http.MethodDelete, "/admin/api/users/"+superSess.User.ID, "", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("super_admin delete self got %d, want 403", r.StatusCode)
	}
}

func TestUnassignedUserSession(t *testing.T) {
	ps, _, _, _, adminTS := newMultiTenantTestEnv(t, "")
	const password = "unassigned-admin-test-password"
	if _, err := ps.CreateUser(t.Context(), "unassigned", password, store.RoleTenantAdmin, nil); err != nil {
		t.Fatal(err)
	}
	client := newAdminTestClient(t, adminTS.URL)
	info := client.login("unassigned", password)
	check := func(info sessionInfo) {
		t.Helper()
		if !info.Authenticated || len(info.Tenants) != 0 || info.ActiveTenantID != "" || info.OwnerMode != "" || info.NodeControlURL != "" {
			t.Fatalf("unexpected unassigned session: %+v", info)
		}
	}
	check(info)
	resp, raw := client.do(http.MethodGet, "/admin/api/session", "", nil)
	var refreshed sessionInfo
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &refreshed) != nil {
		t.Fatalf("refresh unassigned session: %d %s", resp.StatusCode, raw)
	}
	check(refreshed)
}

func TestMultiTenantQuotaSuspensionAndDeletion(t *testing.T) {
	_, _, srv, nodeTS, adminTS := newMultiTenantTestEnv(t, "center.example.com")
	super := newAdminTestClient(t, adminTS.URL)
	super.login("admin", "super-admin-secret-pw-123")

	// Create tenant "limited" with maxNodes = 1.
	if r, raw := super.do(http.MethodPost, "/admin/api/tenants", "", map[string]any{
		"slug": "limited", "name": "Limited", "maxNodes": 1, "maxRelayMbps": 10.0,
	}); r.StatusCode != http.StatusCreated {
		t.Fatalf("create limited tenant: %d %s", r.StatusCode, raw)
	}
	resp, raw := super.do(http.MethodPost, "/admin/api/setup/managed", "limited", map[string]any{"confirm": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup limited: %d %s", resp.StatusCode, raw)
	}
	var initOut struct {
		NetworkID string `json:"networkId"`
	}
	_ = json.Unmarshal(raw, &initOut)

	// Create reusable key.
	resp, raw = super.do(http.MethodPost, "/admin/api/keys", "limited", map[string]any{
		"label": "reusable", "reusable": true, "ttlHours": 4,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create key: %d %s", resp.StatusCode, raw)
	}
	var keyOut struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(raw, &keyOut)

	postReg := func(mk, nk types.PublicKey, name, token string) (*http.Response, []byte) {
		body, _ := json.Marshal(types.RegisterRequest{
			MachineKey: mk, NodeKey: nk, Hostname: name, OwnerNetworkID: initOut.NetworkID, AuthKey: keyOut.Key,
		})
		req, _ := http.NewRequest(http.MethodPost, nodeTS.URL+"/api/v1/node/register", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		r, err := nodeTS.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}

	// Node 1 registers -> 200 OK.
	mk1, _ := types.GeneratePrivateKey()
	nk1, _ := types.GeneratePrivateKey()
	r1, b1 := postReg(mk1.Public(), nk1.Public(), "node-1", "")
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("node 1 register: %d %s", r1.StatusCode, b1)
	}
	var reg1 types.RegisterResponse
	_ = json.Unmarshal(b1, &reg1)

	// Re-registration of Node 1 (same MachineKey) succeeds despite MaxNodes=1.
	if r1b, b1b := postReg(mk1.Public(), nk1.Public(), "node-1", reg1.NodeToken); r1b.StatusCode != http.StatusOK {
		t.Fatalf("node 1 re-register failed under quota: %d %s", r1b.StatusCode, b1b)
	}

	// Node 2 exceeds MaxNodes=1 -> 403 tenant_quota_exceeded!
	mk2, _ := types.GeneratePrivateKey()
	nk2, _ := types.GeneratePrivateKey()
	if r2, b2 := postReg(mk2.Public(), nk2.Public(), "node-2", ""); r2.StatusCode != http.StatusForbidden || !strings.Contains(string(b2), "tenant_quota_exceeded") {
		t.Fatalf("node 2 expected 403 tenant_quota_exceeded, got %d: %s", r2.StatusCode, b2)
	}

	// Suspend tenant -> presence cleared, requests rejected with 403 tenant_suspended!
	if r, b := super.do(http.MethodPatch, "/admin/api/tenants/limited", "", map[string]any{"status": "suspended"}); r.StatusCode != http.StatusOK {
		t.Fatalf("suspend limited: %d %s", r.StatusCode, b)
	}
	if online := srv.Presence().OnlineCount("limited"); online != 0 {
		t.Fatalf("suspended tenant still has %d online presence entries", online)
	}
	hbBody, _ := json.Marshal(types.HeartbeatRequest{NodeKey: nk1.Public(), OwnerNetworkID: initOut.NetworkID})
	hbReq, _ := http.NewRequest(http.MethodPost, nodeTS.URL+"/api/v1/node/heartbeat", bytes.NewReader(hbBody))
	hbReq.Header.Set("Authorization", "Bearer "+reg1.NodeToken)
	hbResp, err := nodeTS.Client().Do(hbReq)
	if err != nil {
		t.Fatal(err)
	}
	hbRaw, _ := io.ReadAll(hbResp.Body)
	hbResp.Body.Close()
	if hbResp.StatusCode != http.StatusForbidden || !strings.Contains(string(hbRaw), "tenant_suspended") {
		t.Fatalf("suspended tenant heartbeat got %d: %s", hbResp.StatusCode, hbRaw)
	}

	// Cannot delete default tenant.
	if r, _ := super.do(http.MethodDelete, "/admin/api/tenants/default", "", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("delete default tenant got %d, want 403", r.StatusCode)
	}

	// Delete limited tenant -> runtime evicted, subdomain returns 404.
	if r, b := super.do(http.MethodDelete, "/admin/api/tenants/limited", "", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("delete limited tenant: %d %s", r.StatusCode, b)
	}
	if srv.cachedTenantRuntime("limited") != nil {
		t.Fatal("deleted tenant runtime was not evicted")
	}
	subReq, _ := http.NewRequest(http.MethodGet, nodeTS.URL+"/api/v1/node/owner-trust", nil)
	subReq.Host = "limited.center.example.com"
	subResp, err := nodeTS.Client().Do(subReq)
	if err != nil {
		t.Fatal(err)
	}
	subResp.Body.Close()
	if subResp.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted tenant subdomain got %d, want 404", subResp.StatusCode)
	}
}
