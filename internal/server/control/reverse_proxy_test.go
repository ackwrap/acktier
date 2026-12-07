package control_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/proxyhdr"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/internal/server/vault"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func newProxyTestServer(t *testing.T, proxySpec string) (*store.FileStore, *control.Server) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.NewFileStore(filepath.Join(dir, "center", "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SetAdminPassword(testWebAdminPassword); err != nil {
		t.Fatal(err)
	}
	tp, err := proxyhdr.ParseTrustedProxies(proxySpec)
	if err != nil {
		t.Fatal(err)
	}
	srv := control.NewServer(control.Config{
		PublicHost:        "vpn.example.com",
		RelayAddr:         "vpn.example.com:443",
		UseTLS:            true,
		RequireOwner:      true,
		ManagedSignerPath: filepath.Join(dir, "center", "managed.key"),
		TrustedProxies:    tp,
	}, st)
	return st, srv
}

func TestReverseProxyUntrustedPeerSpoofingIgnored(t *testing.T) {
	_, srv := newProxyTestServer(t, "loopback")
	adminH := srv.AdminHandler()

	// 1. Untrusted peer spoofing X-Forwarded-Proto: https over plain HTTP is blocked (403).
	r := httptest.NewRequest(http.MethodGet, "http://vpn.example.com/admin/", nil)
	r.RemoteAddr = "203.0.113.55:42100"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	w := httptest.NewRecorder()
	adminH.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("untrusted plain HTTP with spoofed X-Forwarded-Proto: got %d, want 403", w.Code)
	}

	// 2. Untrusted peer over direct TLS rotating X-Forwarded-For is still rate-limited on its real RemoteAddr.
	badBody, _ := json.Marshal(map[string]string{"password": "wrong-password"})
	for attempt := 1; attempt <= 6; attempt++ {
		req := httptest.NewRequest(http.MethodPost, "https://vpn.example.com/admin/api/login", bytes.NewReader(badBody))
		req.RemoteAddr = "203.0.113.55:42101"
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://vpn.example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('0'+attempt)))
		rec := httptest.NewRecorder()
		adminH.ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if attempt == 6 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attempt %d: got %d, want %d (body: %s)", attempt, rec.Code, want, rec.Body.String())
		}
	}
}

func TestReverseProxyTrustedHTTPSCookieCSRFAndPlaintextBlock(t *testing.T) {
	st, srv := newProxyTestServer(t, "loopback")
	adminH := srv.AdminHandler()

	// 1. Plain HTTP forwarded through trusted proxy (X-Forwarded-Proto: http) MUST fail 403.
	for _, host := range []string{"vpn.example.com", "127.0.0.1:15663"} {
		rPlain := httptest.NewRequest(http.MethodGet, "http://"+host+"/admin/", nil)
		rPlain.RemoteAddr = "127.0.0.1:51000"
		rPlain.Header.Set("X-Forwarded-Proto", "http")
		rPlain.Header.Set("X-Forwarded-For", "198.51.100.42")
		wPlain := httptest.NewRecorder()
		adminH.ServeHTTP(wPlain, rPlain)
		if wPlain.Code != http.StatusForbidden {
			t.Fatalf("proxied plain HTTP (host=%s) got %d, want 403", host, wPlain.Code)
		}
	}

	// 2. Trusted proxy forwarding HTTPS issues __Host-acktier-admin Secure cookie.
	loginBody, _ := json.Marshal(map[string]string{"password": testWebAdminPassword})
	rLogin := httptest.NewRequest(http.MethodPost, "http://vpn.example.com/admin/api/login", bytes.NewReader(loginBody))
	rLogin.RemoteAddr = "127.0.0.1:51001"
	rLogin.Header.Set("Content-Type", "application/json")
	rLogin.Header.Set("X-Forwarded-Proto", "https")
	rLogin.Header.Set("X-Forwarded-For", "198.51.100.42")
	rLogin.Header.Set("Origin", "https://vpn.example.com")
	wLogin := httptest.NewRecorder()
	adminH.ServeHTTP(wLogin, rLogin)
	if wLogin.Code != http.StatusOK {
		t.Fatalf("trusted proxy HTTPS login: got %d, body: %s", wLogin.Code, wLogin.Body.String())
	}

	var sessOut struct {
		Authenticated bool   `json:"authenticated"`
		CSRF          string `json:"csrf"`
	}
	if err := json.Unmarshal(wLogin.Body.Bytes(), &sessOut); err != nil {
		t.Fatal(err)
	}
	cookies := wLogin.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-acktier-admin" || !cookies[0].Secure ||
		!cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie behind HTTPS proxy: %+v", cookies)
	}
	authCookie := cookies[0]

	// Verify audit entry recorded the real client IP rather than 127.0.0.1.
	audits := st.Audit()
	foundClientAudit := false
	for _, entry := range audits {
		if entry.Action == "login" && entry.Result == "success" && entry.Actor == "web@198.51.100.42" {
			foundClientAudit = true
			break
		}
	}
	if !foundClientAudit {
		t.Fatalf("expected audit actor web@198.51.100.42, got %+v", audits)
	}

	// 3. Cross-origin POST (Origin: https://attacker.example) and HTTP downgrade Origin MUST fail 403.
	for _, badOrigin := range []string{"https://attacker.example", "http://vpn.example.com"} {
		rEvil := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:15663/admin/api/setup/managed", strings.NewReader(`{"confirm":true}`))
		rEvil.RemoteAddr = "127.0.0.1:51002"
		rEvil.Header.Set("Content-Type", "application/json")
		rEvil.Header.Set("X-Forwarded-Proto", "https")
		rEvil.Header.Set("X-Forwarded-Host", "vpn.example.com")
		rEvil.Header.Set("X-Forwarded-For", "198.51.100.42")
		rEvil.Header.Set("Origin", badOrigin)
		rEvil.Header.Set("X-CSRF-Token", sessOut.CSRF)
		rEvil.AddCookie(authCookie)
		wEvil := httptest.NewRecorder()
		adminH.ServeHTTP(wEvil, rEvil)
		if wEvil.Code != http.StatusForbidden {
			t.Fatalf("bad Origin %q: got %d, want 403", badOrigin, wEvil.Code)
		}
	}

	// 4. Legitimate state-changing POST with Origin: https://vpn.example.com + X-CSRF-Token succeeds.
	rSetup := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:15663/admin/api/setup/managed", strings.NewReader(`{"confirm":true}`))
	rSetup.RemoteAddr = "127.0.0.1:51003"
	rSetup.Header.Set("Content-Type", "application/json")
	rSetup.Header.Set("X-Forwarded-Proto", "https")
	rSetup.Header.Set("X-Forwarded-Host", "vpn.example.com")
	rSetup.Header.Set("X-Forwarded-For", "198.51.100.42")
	rSetup.Header.Set("Origin", "https://vpn.example.com")
	rSetup.Header.Set("X-CSRF-Token", sessOut.CSRF)
	rSetup.AddCookie(authCookie)
	wSetup := httptest.NewRecorder()
	adminH.ServeHTTP(wSetup, rSetup)
	if wSetup.Code != http.StatusOK {
		t.Fatalf("legitimate proxied POST /admin/api/setup/managed failed: %d %s", wSetup.Code, wSetup.Body.String())
	}
}

func TestReverseProxyRateLimiterIsolationAndRightmostUntrusted(t *testing.T) {
	_, srv := newProxyTestServer(t, "loopback")
	adminH := srv.AdminHandler()

	wrongBody, _ := json.Marshal(map[string]string{"password": "wrong-password"})
	goodBody, _ := json.Marshal(map[string]string{"password": testWebAdminPassword})

	// 5 failed logins from 198.51.100.10 exhaust its quota.
	for i := 1; i <= 5; i++ {
		r := httptest.NewRequest(http.MethodPost, "http://vpn.example.com/admin/api/login", bytes.NewReader(wrongBody))
		r.RemoteAddr = "127.0.0.1:52000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-For", "198.51.100.10")
		r.Header.Set("Origin", "https://vpn.example.com")
		w := httptest.NewRecorder()
		adminH.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d for 198.51.100.10: got %d, want 401", i, w.Code)
		}
	}

	// 6th attempt from 198.51.100.10 (even prepending spoofed X-Forwarded-For: 8.8.8.8) is 429!
	rSpoof := httptest.NewRequest(http.MethodPost, "http://vpn.example.com/admin/api/login", bytes.NewReader(goodBody))
	rSpoof.RemoteAddr = "127.0.0.1:52001"
	rSpoof.Header.Set("Content-Type", "application/json")
	rSpoof.Header.Set("X-Forwarded-Proto", "https")
	rSpoof.Header.Set("X-Forwarded-For", "8.8.8.8, 198.51.100.10")
	rSpoof.Header.Set("Origin", "https://vpn.example.com")
	wSpoof := httptest.NewRecorder()
	adminH.ServeHTTP(wSpoof, rSpoof)
	if wSpoof.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed XFF from rate-limited client: got %d, want 429", wSpoof.Code)
	}

	// Meanwhile, another client 198.51.100.20 behind the same proxy 127.0.0.1 succeeds with 200 OK!
	rOther := httptest.NewRequest(http.MethodPost, "http://vpn.example.com/admin/api/login", bytes.NewReader(goodBody))
	rOther.RemoteAddr = "127.0.0.1:52002"
	rOther.Header.Set("Content-Type", "application/json")
	rOther.Header.Set("X-Forwarded-Proto", "https")
	rOther.Header.Set("X-Forwarded-For", "198.51.100.20")
	rOther.Header.Set("Origin", "https://vpn.example.com")
	wOther := httptest.NewRecorder()
	adminH.ServeHTTP(wOther, rOther)
	if wOther.Code != http.StatusOK {
		t.Fatalf("isolated client 198.51.100.20 blocked by other client's rate limit: %d %s", wOther.Code, wOther.Body.String())
	}
}

func TestDirectLoopbackHTTPStillWorksWithTrustedProxiesEnabled(t *testing.T) {
	_, srv := newProxyTestServer(t, "loopback")
	adminH := srv.AdminHandler()

	// Direct SSH tunnel / local browser http://127.0.0.1:15663/admin/ without X-Forwarded-Proto.
	rIndex := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:15663/admin/", nil)
	rIndex.RemoteAddr = "127.0.0.1:53000"
	wIndex := httptest.NewRecorder()
	adminH.ServeHTTP(wIndex, rIndex)
	if wIndex.Code != http.StatusOK {
		t.Fatalf("direct loopback GET /admin/: got %d, want 200", wIndex.Code)
	}

	loginBody, _ := json.Marshal(map[string]string{"password": testWebAdminPassword})
	rLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:15663/admin/api/login", bytes.NewReader(loginBody))
	rLogin.RemoteAddr = "127.0.0.1:53001"
	rLogin.Header.Set("Content-Type", "application/json")
	rLogin.Header.Set("Origin", "http://127.0.0.1:15663")
	wLogin := httptest.NewRecorder()
	adminH.ServeHTTP(wLogin, rLogin)
	if wLogin.Code != http.StatusOK {
		t.Fatalf("direct loopback login: got %d, body: %s", wLogin.Code, wLogin.Body.String())
	}
	cookies := wLogin.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "acktier_admin" || cookies[0].Secure {
		t.Fatalf("expected non-Secure acktier_admin cookie for direct loopback HTTP, got %+v", cookies)
	}

	// External non-loopback Host without X-Forwarded-Proto: https is still blocked with 403.
	rExternalPlain := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:15663/admin/", nil)
	rExternalPlain.RemoteAddr = "127.0.0.1:53002"
	rExternalPlain.Header.Set("X-Forwarded-Host", "vpn.example.com")
	wExternalPlain := httptest.NewRecorder()
	adminH.ServeHTTP(wExternalPlain, rExternalPlain)
	if wExternalPlain.Code != http.StatusForbidden {
		t.Fatalf("external X-Forwarded-Host without HTTPS proto: got %d, want 403", wExternalPlain.Code)
	}
}

func TestCombinedHandlerSinglePortEndToEnd(t *testing.T) {
	_, srv := newProxyTestServer(t, "loopback")
	ts := httptest.NewServer(srv.CombinedHandler())
	defer ts.Close()

	httpClient := ts.Client()
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	// 1. Plain HTTP /healthz probe succeeds on the combined listener.
	respHealth, err := httpClient.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	respHealth.Body.Close()
	if respHealth.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz: got %d, want 200", respHealth.StatusCode)
	}

	// 2. Root "/" redirects to "/admin/" when accessed via trusted HTTPS proxy headers.
	reqRoot, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqRoot.Host = "vpn.example.com"
	reqRoot.Header.Set("X-Forwarded-Proto", "https")
	reqRoot.Header.Set("X-Forwarded-For", "198.51.100.77")
	respRoot, err := httpClient.Do(reqRoot)
	if err != nil {
		t.Fatal(err)
	}
	respRoot.Body.Close()
	if respRoot.StatusCode != http.StatusFound || respRoot.Header.Get("Location") != "/admin/" {
		t.Fatalf("GET /: status=%d location=%q", respRoot.StatusCode, respRoot.Header.Get("Location"))
	}

	// 3. Login via /admin/api/login, initialize managed owner, and create an enrollment key on CombinedHandler.
	loginPayload, _ := json.Marshal(map[string]string{"password": testWebAdminPassword})
	reqLogin, _ := http.NewRequest(http.MethodPost, ts.URL+"/admin/api/login", bytes.NewReader(loginPayload))
	reqLogin.Host = "vpn.example.com"
	reqLogin.Header.Set("Content-Type", "application/json")
	reqLogin.Header.Set("X-Forwarded-Proto", "https")
	reqLogin.Header.Set("X-Forwarded-For", "198.51.100.77")
	reqLogin.Header.Set("Origin", "https://vpn.example.com")
	respLogin, err := httpClient.Do(reqLogin)
	if err != nil {
		t.Fatal(err)
	}
	defer respLogin.Body.Close()
	if respLogin.StatusCode != http.StatusOK {
		t.Fatalf("CombinedHandler login failed: %d", respLogin.StatusCode)
	}
	var loginInfo struct {
		CSRF string `json:"csrf"`
	}
	if err := json.NewDecoder(respLogin.Body).Decode(&loginInfo); err != nil {
		t.Fatal(err)
	}
	var sessionCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == "__Host-acktier-admin" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || loginInfo.CSRF == "" {
		t.Fatalf("missing __Host-acktier-admin cookie or CSRF on CombinedHandler")
	}

	doAdminPost := func(path, body string, wantStatus int, out any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
		req.Host = "vpn.example.com"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "198.51.100.77")
		req.Header.Set("Origin", "https://vpn.example.com")
		req.Header.Set("X-CSRF-Token", loginInfo.CSRF)
		req.AddCookie(sessionCookie)
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("POST %s: got %d, want %d", path, resp.StatusCode, wantStatus)
		}
		if out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}

	var setupOut struct {
		NetworkID string `json:"networkId"`
	}
	doAdminPost("/admin/api/setup/managed", `{"confirm":true}`, http.StatusOK, &setupOut)

	var keyOut struct {
		Key string `json:"key"`
	}
	doAdminPost("/admin/api/keys", `{"label":"proxy-node","ttlHours":1}`, http.StatusCreated, &keyOut)

	// 4. Register a node via /api/v1/node/register on the SAME listener.
	var machineKey, nodeKey types.PublicKey
	machineKey[0] = 0x21
	nodeKey[0] = 0x55
	nodeKey[31] = 0x99
	regRaw, _ := json.Marshal(types.RegisterRequest{
		OwnerNetworkID: setupOut.NetworkID,
		AuthKey:        keyOut.Key,
		MachineKey:     machineKey,
		NodeKey:        nodeKey,
		Hostname:       "proxy-edge-1",
		OS:             "linux",
	})
	respReg, err := httpClient.Post(ts.URL+"/api/v1/node/register", "application/json", bytes.NewReader(regRaw))
	if err != nil {
		t.Fatal(err)
	}
	defer respReg.Body.Close()
	if respReg.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/node/register: got %d", respReg.StatusCode)
	}
	var regResp types.RegisterResponse
	if err := json.NewDecoder(respReg.Body).Decode(&regResp); err != nil {
		t.Fatal(err)
	}

	// 5. Stream NetMap via /api/v1/node/map/stream on the SAME listener and verify X-Accel-Buffering: no.
	streamCtx, cancelStream := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelStream()
	streamURL := ts.URL + "/api/v1/node/map/stream?nodeKey=" + url.QueryEscape(nodeKey.String()) +
		"&ownerNetworkId=" + url.QueryEscape(setupOut.NetworkID)
	reqStream, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, streamURL, nil)
	reqStream.Header.Set("Authorization", "Bearer "+regResp.NodeToken)
	respStream, err := httpClient.Do(reqStream)
	if err != nil {
		t.Fatal(err)
	}
	defer respStream.Body.Close()
	if respStream.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/node/map/stream: got %d", respStream.StatusCode)
	}
	if got := respStream.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want \"no\"", got)
	}
	var firstEvent types.MapStreamEvent
	if err := json.NewDecoder(respStream.Body).Decode(&firstEvent); err != nil {
		t.Fatalf("decode initial map stream event: %v", err)
	}
	if firstEvent.Type != "netmap" || firstEvent.NetMap == nil {
		t.Fatalf("unexpected initial map stream event: %+v", firstEvent)
	}
	cancelStream()

	// 6. Upgrade /relay via WebSocket on the SAME listener.
	tsAddr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := net.DialTimeout("tcp", tsAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="
	rawReq := "GET /relay HTTP/1.1\r\n" +
		"Host: vpn.example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"X-Forwarded-Proto: https\r\n" +
		"X-Forwarded-For: 198.51.100.88\r\n\r\n"
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		t.Fatal(err)
	}
	wsResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read /relay upgrade response: %v", err)
	}
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("/relay WebSocket upgrade status = %d, want 101", wsResp.StatusCode)
	}
	wantAccept := protocol.ComputeWebSocketAccept(wsKey)
	if got := wsResp.Header.Get("Sec-WebSocket-Accept"); got != wantAccept {
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q", got, wantAccept)
	}
}

func TestNodeProxyForwardedHostMultiTenantSubdomain(t *testing.T) {
	ctx := context.Background()
	stateDir := filepath.Join(t.TempDir(), "state")
	ps, err := store.OpenPlatformStore(ctx, store.PlatformConfig{
		Driver: "sqlite",
		DSN:    filepath.Join(stateDir, "platform.sqlite"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	keyVault, err := vault.LoadOrCreateFile(filepath.Join(stateDir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.CreateUser(ctx, "admin", testWebAdminPassword, store.RoleSuperAdmin, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.CreateTenant(ctx, store.CreateTenantRequest{Slug: "acme", Name: "Acme Corp"}); err != nil {
		t.Fatal(err)
	}

	tp, err := proxyhdr.ParseTrustedProxies("loopback")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := control.NewMultiTenantServer(control.Config{
		RequireOwner:   true,
		Vault:          keyVault,
		BaseDomain:     "mesh.example.com",
		PublicHost:     "mesh.example.com",
		RelayAddr:      "mesh.example.com:443",
		TrustedProxies: tp,
	}, ps)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	nodeH := srv.Handler()

	// Trusted proxy forwards X-Forwarded-Host for an unknown tenant subdomain -> 404.
	rUnknown := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	rUnknown.RemoteAddr = "127.0.0.1:54000"
	rUnknown.Header.Set("X-Forwarded-Host", "nonexistent.mesh.example.com")
	wUnknown := httptest.NewRecorder()
	nodeH.ServeHTTP(wUnknown, rUnknown)
	if wUnknown.Code != http.StatusNotFound {
		t.Fatalf("unknown tenant X-Forwarded-Host: got %d, want 404", wUnknown.Code)
	}

	// Trusted proxy forwards X-Forwarded-Host for "acme.mesh.example.com" -> 200 OK.
	rAcme := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	rAcme.RemoteAddr = "127.0.0.1:54001"
	rAcme.Header.Set("X-Forwarded-Host", "acme.mesh.example.com")
	wAcme := httptest.NewRecorder()
	nodeH.ServeHTTP(wAcme, rAcme)
	if wAcme.Code != http.StatusOK {
		t.Fatalf("known tenant X-Forwarded-Host: got %d, want 200", wAcme.Code)
	}

	// Untrusted peer spoofing X-Forwarded-Host: nonexistent.mesh.example.com is ignored (hits default tenant -> 200).
	rUntrusted := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	rUntrusted.RemoteAddr = "198.51.100.55:54002"
	rUntrusted.Header.Set("X-Forwarded-Host", "nonexistent.mesh.example.com")
	wUntrusted := httptest.NewRecorder()
	nodeH.ServeHTTP(wUntrusted, rUntrusted)
	if wUntrusted.Code != http.StatusOK {
		t.Fatalf("untrusted X-Forwarded-Host should be ignored: got %d, want 200", wUntrusted.Code)
	}
}

