package localapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
)

func TestExitUpstreamLocalAPI(t *testing.T) {
	srv, eng, _ := newTestP2PLocalAPI(t, t.TempDir(), "exit-up", newTestRendezvousHub())
	h := srv.Handler()
	const tok = "test-token-exit-up"

	// 1. Auth guard: missing token -> 401; browser Origin -> 403.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/local/v1/exit-upstream", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqNoAuth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d, want 401", rec.Code)
	}

	reqOrigin := httptest.NewRequest(http.MethodGet, "/local/v1/exit-upstream", nil)
	reqOrigin.Header.Set("Authorization", "Bearer "+tok)
	reqOrigin.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqOrigin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin request: got %d, want 403", rec.Code)
	}

	// 2. Initial GET -> disabled.
	resp := doP2PReq(h, tok, http.MethodGet, "/local/v1/exit-upstream", nil)
	if resp.Code != http.StatusOK {
		t.Fatalf("GET exit-upstream failed: %d %s", resp.Code, resp.Body.String())
	}
	var st exitupstream.Status
	if err := json.Unmarshal(resp.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode GET status: %v", err)
	}
	if st.Enabled {
		t.Fatalf("expected disabled initially, got %+v", st)
	}

	// 3. PUT configures 2 static proxies with credentials -> credentials redacted in response.
	putBody := map[string]any{
		"proxies":    []string{"socks5://u1:secret1@127.0.0.1:20001", "socks5://u2:secret2@127.0.0.1:20002"},
		"mode":       "random",
		"dnsServers": []string{"1.1.1.1:53"},
	}
	resp = doP2PReq(h, tok, http.MethodPut, "/local/v1/exit-upstream", putBody)
	if resp.Code != http.StatusOK {
		t.Fatalf("PUT exit-upstream failed: %d %s", resp.Code, resp.Body.String())
	}
	if bytes.Contains(resp.Body.Bytes(), []byte("secret1")) || bytes.Contains(resp.Body.Bytes(), []byte("secret2")) {
		t.Fatalf("credentials leaked in PUT response: %s", resp.Body.String())
	}
	var afterPut exitupstream.Status
	if err := json.Unmarshal(resp.Body.Bytes(), &afterPut); err != nil {
		t.Fatalf("decode PUT status: %v", err)
	}
	if !afterPut.Enabled || afterPut.PoolSize != 2 || len(afterPut.Proxies) != 2 || afterPut.ActiveProxy == "" {
		t.Fatalf("unexpected PUT status: %+v", afterPut)
	}

	// 4. POST rotate switches to the other proxy.
	resp = doP2PReq(h, tok, http.MethodPost, "/local/v1/exit-upstream/rotate", map[string]any{})
	if resp.Code != http.StatusOK {
		t.Fatalf("POST rotate failed: %d %s", resp.Code, resp.Body.String())
	}
	var afterRot exitupstream.Status
	if err := json.Unmarshal(resp.Body.Bytes(), &afterRot); err != nil {
		t.Fatalf("decode rotate status: %v", err)
	}
	if afterRot.ActiveProxy == afterPut.ActiveProxy {
		t.Fatalf("expected rotate to pick a different proxy: before=%q after=%q", afterPut.ActiveProxy, afterRot.ActiveProxy)
	}

	// 5. Watch fingerprint detects ExitUpstream changes.
	st1 := eng.Status()
	fp1 := snapshotFingerprint(st1, engine.MeshStatusReport{})
	st2 := st1
	euCopy := *st1.ExitUpstream
	euCopy.ActiveProxy = "socks5://127.0.0.1:29999"
	st2.ExitUpstream = &euCopy
	if fp2 := snapshotFingerprint(st2, engine.MeshStatusReport{}); fp2 == fp1 {
		t.Fatal("snapshotFingerprint did not change when ExitUpstream.ActiveProxy changed")
	}

	// 6. PUT empty object clears exit upstream cleanly.
	resp = doP2PReq(h, tok, http.MethodPut, "/local/v1/exit-upstream", map[string]any{})
	if resp.Code != http.StatusOK {
		t.Fatalf("PUT clear failed: %d %s", resp.Code, resp.Body.String())
	}
	var afterClear exitupstream.Status
	if err := json.Unmarshal(resp.Body.Bytes(), &afterClear); err != nil {
		t.Fatalf("decode clear status: %v", err)
	}
	if afterClear.Enabled || eng.ExitUpstreamStatus().Enabled {
		t.Fatalf("expected disabled after clear: %+v", afterClear)
	}
}
