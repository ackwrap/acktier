package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/cftunnel"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

type fakeCFTunnelController struct {
	mu               sync.Mutex
	status           cftunnel.Status
	lastSettings     cftunnel.Settings
	applyCalls       int
	applyErr         error
	quickURL         string
	onEndpointChange func(active bool, publicHost, relayAddr string, useTLS bool)
}

func (f *fakeCFTunnelController) Status() cftunnel.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeCFTunnelController) Apply(_ context.Context, cfg cftunnel.Settings) (cftunnel.Status, error) {
	f.mu.Lock()
	f.applyCalls++
	f.lastSettings = cfg
	err := f.applyErr
	quickURL := f.quickURL
	if quickURL == "" {
		quickURL = "https://quick-demo.trycloudflare.com"
	}
	cb := f.onEndpointChange

	if err != nil {
		f.status = cftunnel.Status{
			Mode:            cfg.Mode,
			Running:         false,
			TokenConfigured: cfg.Token != "",
			AutoDownload:    cfg.AutoDownload,
			Binary:          cfg.Binary,
			CLIControlled:   f.status.CLIControlled,
			LastError:       err.Error(),
			UpdatedAt:       cfg.UpdatedAt,
		}
		st := f.status
		f.mu.Unlock()
		if cb != nil {
			cb(false, "", "", false)
		}
		return st, err
	}

	switch cfg.Mode {
	case "off", "":
		f.status = cftunnel.Status{
			Mode:            "off",
			Running:         false,
			TokenConfigured: cfg.Token != "",
			AutoDownload:    cfg.AutoDownload,
			Binary:          cfg.Binary,
			CLIControlled:   f.status.CLIControlled,
			UpdatedAt:       cfg.UpdatedAt,
		}
		st := f.status
		f.mu.Unlock()
		if cb != nil {
			cb(false, "", "", false)
		}
		return st, nil

	case "quick":
		host := cftunnel.NormalizePublicHost(quickURL)
		f.status = cftunnel.Status{
			Mode:            "quick",
			Running:         true,
			PublicURL:       quickURL,
			PublicHost:      host,
			TokenConfigured: cfg.Token != "",
			AutoDownload:    cfg.AutoDownload,
			Binary:          cfg.Binary,
			CLIControlled:   f.status.CLIControlled,
			UpdatedAt:       cfg.UpdatedAt,
		}
		st := f.status
		f.mu.Unlock()
		if cb != nil && host != "" {
			cb(true, host, net.JoinHostPort(host, "443"), true)
		}
		return st, nil

	case "named":
		host := cftunnel.NormalizePublicHost(cfg.PublicHost)
		pubURL := ""
		if host != "" {
			pubURL = "https://" + host
		}
		f.status = cftunnel.Status{
			Mode:            "named",
			Running:         true,
			PublicURL:       pubURL,
			PublicHost:      host,
			TokenConfigured: cfg.Token != "",
			AutoDownload:    cfg.AutoDownload,
			Binary:          cfg.Binary,
			CLIControlled:   f.status.CLIControlled,
			UpdatedAt:       cfg.UpdatedAt,
		}
		st := f.status
		f.mu.Unlock()
		if cb != nil {
			if host != "" {
				cb(true, host, net.JoinHostPort(host, "443"), true)
			} else {
				cb(false, "", "", false)
			}
		}
		return st, nil
	default:
		f.mu.Unlock()
		return cftunnel.Status{}, errors.New("unexpected mode")
	}
}

func newCFTunnelTestServer(t *testing.T, dbPath string, requireOwner bool) (*control.Server, *store.FileStore, *adminSessionClient) {
	t.Helper()
	st, err := store.NewFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	if !st.HasAdminPassword() {
		if err := st.SetAdminPassword(testWebAdminPassword); err != nil {
			t.Fatal(err)
		}
	}
	srv := control.NewServer(control.Config{
		PublicHost:   "203.0.113.10",
		RelayAddr:    "203.0.113.10:8080",
		STUNAddr:     "203.0.113.10:3478",
		STUNAltAddr:  "203.0.113.10:3479",
		UseTLS:       false,
		RequireOwner: requireOwner,
	}, st)
	admin := &adminSessionClient{t: t, h: srv.AdminHandler()}
	admin.login(testWebAdminPassword, http.StatusOK)
	return srv, st, admin
}

func TestWebAdminCFTunnelDefaultNamedPersistenceAndTokenLifecycle(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "private", "center.sqlite")
	srv, st, admin := newCFTunnelTestServer(t, dbPath, true)
	fake := &fakeCFTunnelController{onEndpointChange: srv.SetCFTunnelEndpoint}
	srv.SetCFTunnelController(fake)

	// 1. Default state is available right after sign-in (even before owner setup).
	var got cftunnel.Status
	admin.doJSON(http.MethodGet, "/admin/api/cftunnel", nil, http.StatusOK, &got)
	if got.Mode != "off" || got.Running || got.TokenConfigured || !got.AutoDownload || got.CLIControlled {
		t.Fatalf("unexpected default status: %+v", got)
	}

	// 2. Named mode without token fails with 400 Bad Request.
	var errResp struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode":       "named",
		"publicHost": "ack.example.com",
	}, http.StatusBadRequest, &errResp)
	if !strings.Contains(errResp.Error.Message, "Cloudflare Tunnel token is required for named tunnel mode") {
		t.Fatalf("unexpected missing-token error message: %+v", errResp)
	}

	// 3. Save named mode with URL-formatted publicHost and secret token.
	const secretToken = "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJzZWNyZXQtdG9rZW4tYWJjIn0="
	autoDL := false
	putRec := admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode":         "named",
		"token":        secretToken,
		"publicHost":   "https://ACK.Example.com/",
		"autoDownload": autoDL,
		"binary":       "/usr/local/bin/cloudflared",
	}, http.StatusOK, &got)
	if strings.Contains(putRec.Body.String(), secretToken) {
		t.Fatal("PUT response leaked raw tunnel token")
	}
	if got.Mode != "named" || !got.Running || !got.TokenConfigured || got.AutoDownload ||
		got.PublicHost != "ack.example.com" || got.PublicURL != "https://ack.example.com" ||
		got.Binary != "/usr/local/bin/cloudflared" || got.UpdatedAt.IsZero() {
		t.Fatalf("unexpected named mode status: %+v", got)
	}

	// 4. GET never exposes raw token, and audit log never contains raw token.
	getRec := admin.doJSON(http.MethodGet, "/admin/api/cftunnel", nil, http.StatusOK, &got)
	if strings.Contains(getRec.Body.String(), secretToken) {
		t.Fatal("GET response leaked raw tunnel token")
	}
	if !got.TokenConfigured || got.PublicHost != "ack.example.com" || got.PublicURL != "https://ack.example.com" {
		t.Fatalf("unexpected GET status after named save: %+v", got)
	}
	for _, entry := range st.Audit() {
		if strings.Contains(entry.Detail, secretToken) || strings.Contains(entry.Target, secretToken) {
			t.Fatalf("audit entry leaked tunnel token: %+v", entry)
		}
	}

	// 5. Updating publicHost while omitting token preserves the existing token.
	admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode":       "named",
		"publicHost": "https://relay2.example.com/path",
		"binary":     "/usr/local/bin/cloudflared",
	}, http.StatusOK, &got)
	if !got.TokenConfigured || got.PublicHost != "relay2.example.com" || got.PublicURL != "https://relay2.example.com" {
		t.Fatalf("expected preserved token and updated host, got: %+v", got)
	}
	if fake.lastSettings.Token != secretToken {
		t.Fatalf("runtime controller did not receive preserved token")
	}

	// 6. Persist across SQLite close & reopen.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.NewFileStore(dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer reopened.Close()
	persisted := reopened.CFTunnel()
	if persisted.Mode != "named" || persisted.Token != secretToken || persisted.PublicHost != "relay2.example.com" ||
		persisted.AutoDownload != false || persisted.Binary != "/usr/local/bin/cloudflared" || persisted.UpdatedAt.IsZero() {
		t.Fatalf("reopened sqlite did not preserve CFTunnelConfig: %+v", persisted)
	}

	// 7. Re-attach server on reopened store and clear token with clearToken: true.
	srv2 := control.NewServer(control.Config{
		PublicHost:   "203.0.113.10",
		RelayAddr:    "203.0.113.10:8080",
		RequireOwner: true,
	}, reopened)
	fake2 := &fakeCFTunnelController{onEndpointChange: srv2.SetCFTunnelEndpoint}
	srv2.SetCFTunnelController(fake2)
	admin2 := &adminSessionClient{t: t, h: srv2.AdminHandler()}
	admin2.login(testWebAdminPassword, http.StatusOK)

	admin2.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode":       "off",
		"clearToken": true,
	}, http.StatusOK, &got)
	if got.Mode != "off" || got.Running || got.TokenConfigured {
		t.Fatalf("expected token cleared in off mode, got: %+v", got)
	}
	if reopened.CFTunnel().Token != "" {
		t.Fatal("expected stored token to be cleared")
	}

	// Attempting named mode now must fail with 400 since token was cleared.
	admin2.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode":       "named",
		"publicHost": "relay2.example.com",
	}, http.StatusBadRequest, nil)
}

func TestWebAdminCFTunnelQuickModeDynamicRelayNodeAndRestore(t *testing.T) {
	// Use RequireOwner=false so legacy NetMap carries Relays directly for registration inspection.
	srv, st, admin := newCFTunnelTestServer(t, "", false)
	fake := &fakeCFTunnelController{
		quickURL:         "https://acktier-live-99.trycloudflare.com",
		onEndpointChange: srv.SetCFTunnelEndpoint,
	}
	srv.SetCFTunnelController(fake)

	pak, err := st.CreatePreAuthKey("test-node", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	nodeHandler := srv.Handler()
	mk := types.PublicKey{1, 2, 3}
	nk := types.PublicKey{4, 5, 6}
	var nodeToken string

	registerAndGetRelay := func() types.RelayNode {
		t.Helper()
		reqBody, _ := json.Marshal(types.RegisterRequest{
			MachineKey: mk,
			NodeKey:    nk,
			AuthKey:    pak.Key,
			Hostname:   "peer-a",
		})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/node/register", bytes.NewReader(reqBody))
		if nodeToken != "" {
			req.Header.Set("Authorization", "Bearer "+nodeToken)
		}
		w := httptest.NewRecorder()
		nodeHandler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("register failed: %d %s", w.Code, w.Body.String())
		}
		var resp types.RegisterResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if nodeToken == "" {
			nodeToken = resp.NodeToken
		}
		if len(resp.NetMap.Relays) != 1 {
			t.Fatalf("expected 1 RelayNode, got %+v", resp.NetMap.Relays)
		}
		return resp.NetMap.Relays[0]
	}

	// Baseline: original static Relay & STUN endpoints.
	before := registerAndGetRelay()
	if before.Host != "203.0.113.10" || before.RelayAddr != "203.0.113.10:8080" ||
		before.STUNAddr != "203.0.113.10:3478" || before.STUNAltAddr != "203.0.113.10:3479" || before.UseTLS {
		t.Fatalf("unexpected baseline RelayNode: %+v", before)
	}

	// Switch to Quick Tunnel mode: RelayNode switches to <host>:443 + UseTLS=true and clears STUN.
	var status cftunnel.Status
	admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode":         "quick",
		"autoDownload": true,
	}, http.StatusOK, &status)
	if status.Mode != "quick" || !status.Running ||
		status.PublicHost != "acktier-live-99.trycloudflare.com" ||
		status.PublicURL != "https://acktier-live-99.trycloudflare.com" {
		t.Fatalf("unexpected quick mode status: %+v", status)
	}

	during := registerAndGetRelay()
	if during.Host != "acktier-live-99.trycloudflare.com" ||
		during.RelayAddr != "acktier-live-99.trycloudflare.com:443" ||
		!during.UseTLS || during.STUNAddr != "" || during.STUNAltAddr != "" {
		t.Fatalf("expected dynamic CF Tunnel RelayNode override, got: %+v", during)
	}

	// Switch back to Off: original Relay & STUN endpoints are restored cleanly.
	admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
		"mode": "off",
	}, http.StatusOK, &status)
	if status.Mode != "off" || status.Running || status.PublicURL != "" {
		t.Fatalf("unexpected off status: %+v", status)
	}

	after := registerAndGetRelay()
	if after.Host != before.Host || after.RelayAddr != before.RelayAddr ||
		after.STUNAddr != before.STUNAddr || after.STUNAltAddr != before.STUNAltAddr || after.UseTLS != before.UseTLS {
		t.Fatalf("expected original RelayNode restored, got %+v want %+v", after, before)
	}
}

func TestWebAdminCFTunnelCLIControlledAndRuntimeFailure(t *testing.T) {
	t.Run("CLIControlledReturns409", func(t *testing.T) {
		srv, _, admin := newCFTunnelTestServer(t, "", true)
		svc := cftunnel.NewService(cftunnel.ServiceConfig{
			TargetURL:     "http://127.0.0.1:8080",
			CLIControlled: true,
		})
		defer svc.Close()
		srv.SetCFTunnelController(svc)

		var st cftunnel.Status
		admin.doJSON(http.MethodGet, "/admin/api/cftunnel", nil, http.StatusOK, &st)
		if !st.CLIControlled {
			t.Fatalf("expected cliControlled=true, got %+v", st)
		}
		admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
			"mode": "quick",
		}, http.StatusConflict, nil)
	})

	t.Run("RuntimeApplyErrorReturns502AndRecordsLastError", func(t *testing.T) {
		srv, _, admin := newCFTunnelTestServer(t, "", true)
		const secret = "tok-must-be-redacted-12345"
		svc := cftunnel.NewService(cftunnel.ServiceConfig{
			TargetURL:        "http://127.0.0.1:8080",
			OnEndpointChange: srv.SetCFTunnelEndpoint,
			NewManager: func(cfg cftunnel.Config) (*cftunnel.Manager, error) {
				return nil, errors.New("boom with " + cfg.Token)
			},
		})
		defer svc.Close()
		srv.SetCFTunnelController(svc)

		rec := admin.doJSON(http.MethodPut, "/admin/api/cftunnel", map[string]any{
			"mode":       "named",
			"token":      secret,
			"publicHost": "err.example.com",
		}, http.StatusBadGateway, nil)
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatal("502 error response leaked tunnel token")
		}

		var st cftunnel.Status
		admin.doJSON(http.MethodGet, "/admin/api/cftunnel", nil, http.StatusOK, &st)
		if st.Running || !strings.Contains(st.LastError, "boom with [REDACTED]") {
			t.Fatalf("expected redacted lastError and running=false, got: %+v", st)
		}
	})
}
