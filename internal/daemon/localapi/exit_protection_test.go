package localapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestExitProtectionPatch(t *testing.T) {
	srv, eng, _ := newTestP2PLocalAPI(t, t.TempDir(), "exit", newTestRendezvousHub())
	h := srv.Handler()
	const path = "/local/v1/exit-node"
	body := map[string]any{"exitNode": "", "blockDirectBypass": true, "exitNoFallback": false}
	for _, tc := range []struct {
		name string
		body map[string]any
		code int
	}{
		{"missing guard", map[string]any{"exitNode": "", "blockDirectBypass": true}, http.StatusBadRequest},
		{"stale confirmation", map[string]any{"exitNode": "former-exit", "blockDirectBypass": true, "exitNoFallback": true}, http.StatusConflict},
		{"runtime only", body, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := doP2PReq(h, "test-token-exit", http.MethodPatch, path, tc.body)
			if resp.Code != tc.code {
				t.Fatalf("got %d: %s", resp.Code, resp.Body)
			}
			st := eng.Status()
			if st.ExitNode != "" || st.ExitNoFallback || st.BlockDirectBypass != (tc.code == http.StatusOK) {
				t.Fatalf("unexpected exit: %q, protection: (%v,%v)", st.ExitNode, st.BlockDirectBypass, st.ExitNoFallback)
			}
		})
	}
}

func TestSelfExitNodeConflictReturnsHTTP409(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	stMgr, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	selfKey := stMgr.Get().NodeKey.Public()
	var peerKey types.PublicKey
	peerKey[0] = 0x55

	nm := types.NetMap{
		Revision: 1,
		Self: types.PeerNode{
			ID:             1,
			Name:           "self-exit",
			NodeKey:        selfKey,
			IPv4:           netip.MustParseAddr("10.77.0.2"),
			Online:         true,
			ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		},
		Peers: []types.PeerNode{{
			ID:             2,
			Name:           "exit-gw",
			NodeKey:        peerKey,
			IPv4:           netip.MustParseAddr("10.77.0.5"),
			Online:         true,
			ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}

	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/node/register":
			_ = json.NewEncoder(w).Encode(types.RegisterResponse{
				NodeToken: "test-node-token",
				NetMap:    nm,
			})
		case "/api/v1/node/map/stream":
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
		case "/api/v1/node/heartbeat":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctrl.Close()

	eng, err := engine.New(engine.Options{
		State:             stMgr,
		TUN:               tun.NewMemoryDevice("acktier-test", tun.DefaultMTU),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	srv := NewServer(eng, "test-token-self-exit")
	h := srv.Handler()
	upResp := doP2PReq(h, "test-token-self-exit", http.MethodPost, "/local/v1/up", map[string]any{
		"serverUrl": ctrl.URL, "exitNode": "exit-gw", "exitNoFallback": true,
	})
	if upResp.Code != http.StatusConflict || !strings.Contains(upResp.Body.String(), engine.ErrSelfExitNodeConflict.Error()) {
		t.Fatalf("explicit Up exit: got %d: %s", upResp.Code, upResp.Body.String())
	}
	if got := eng.Status(); got.NetworkAuthorized || got.WantRunning || got.ExitNode != "" || got.ExitNoFallback {
		t.Fatalf("rejected Up started a session or applied exit settings: %+v", got)
	}
	if stMgr.TokenForServer(ctrl.URL) != "test-node-token" {
		t.Fatal("lost registration token after rejected exit")
	}
	// A legacy saved exit, unlike an explicit selection, is cleared on resume.
	if err := stMgr.Update(func(s *state.ConfigState) {
		s.ExitNode, s.ExitNoFallback = "exit-gw", true
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Up(context.Background(), engine.UpRequest{
		ServerURL:         ctrl.URL,
		AllowInsecureHTTP: true,
	}); err != nil {
		t.Fatalf("eng.Up failed: %v", err)
	}
	if got := eng.Status(); !got.SelfIsExitNode || got.ExitConflictCleared != "exit-gw" || got.ExitNode != "" || got.ExitNoFallback {
		t.Fatalf("implicit Up did not clear historical exit: %+v", got)
	}

	resp := doP2PReq(h, "test-token-self-exit", http.MethodPost, "/local/v1/exit-node", map[string]any{
		"exitNode":       "exit-gw",
		"exitNoFallback": true,
	})
	if resp.Code != http.StatusConflict {
		t.Fatalf("POST /local/v1/exit-node status = %d, want %d; body=%s", resp.Code, http.StatusConflict, resp.Body.String())
	}
	if !strings.Contains(resp.Body.String(), engine.ErrSelfExitNodeConflict.Error()) {
		t.Fatalf("expected conflict message %q in body, got %s", engine.ErrSelfExitNodeConflict.Error(), resp.Body.String())
	}

	st := eng.Status()
	if st.ExitNode != "" || st.ExitNoFallback {
		t.Fatalf("expected state untouched after 409 conflict, got ExitNode=%q ExitNoFallback=%v", st.ExitNode, st.ExitNoFallback)
	}

	clearResp := doP2PReq(h, "test-token-self-exit", http.MethodPost, "/local/v1/exit-node", map[string]any{
		"exitNode": "",
	})
	if clearResp.Code != http.StatusOK {
		t.Fatalf("clearing exit node while self exit node got %d: %s", clearResp.Code, clearResp.Body.String())
	}
}

func TestExitDirectBypassPostAndPatchPreservationAndClear(t *testing.T) {
	srv, eng, _ := newTestP2PLocalAPI(t, t.TempDir(), "bypass", newTestRendezvousHub())
	h := srv.Handler()
	const tok = "test-token-bypass"
	const path = "/local/v1/exit-node"

	// 1. Set all direct-bypass fields via POST.
	resp := doP2PReq(h, tok, http.MethodPost, path, map[string]any{
		"exitNode":          "",
		"exitBypass":        []string{"1.2.4.8", "223.5.5.0/24"},
		"exitBypassDomains": []string{"*.Bilibili.com", ".cn", "=ip.sb", "keyword:baidu"},
		"exitBypassDns":     []string{"223.5.5.5", "127.0.0.1:5353"},
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("initial POST got %d: %s", resp.Code, resp.Body.String())
	}
	st := eng.Status()
	if len(st.ExitBypass) != 2 || len(st.ExitBypassDomains) != 4 || len(st.ExitBypassDNS) != 2 {
		t.Fatalf("unexpected status after initial POST: %+v", st)
	}
	if st.ExitBypassDomains[0] != "bilibili.com" || st.ExitBypassDomains[1] != ".cn" || st.ExitBypassDomains[2] != "full:ip.sb" {
		t.Fatalf("normalized domains mismatch: %v", st.ExitBypassDomains)
	}

	// 2. Omitted fields on POST and PATCH preserve saved settings!
	resp = doP2PReq(h, tok, http.MethodPost, path, map[string]any{
		"allowLanAccess": false,
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("partial POST got %d: %s", resp.Code, resp.Body.String())
	}
	st = eng.Status()
	if st.AllowLANAccess || len(st.ExitBypass) != 2 || len(st.ExitBypassDomains) != 4 || len(st.ExitBypassDNS) != 2 {
		t.Fatalf("omitted fields were not preserved on POST: %+v", st)
	}

	resp = doP2PReq(h, tok, http.MethodPatch, path, map[string]any{
		"exitBypassDomains": []string{"taobao.com"},
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("partial PATCH got %d: %s", resp.Code, resp.Body.String())
	}
	st = eng.Status()
	if len(st.ExitBypassDomains) != 1 || st.ExitBypassDomains[0] != "taobao.com" || len(st.ExitBypass) != 2 || len(st.ExitBypassDNS) != 2 {
		t.Fatalf("partial PATCH did not preserve other fields: %+v", st)
	}

	// 3. Invalid domain (IP in exitBypassDomains) and invalid DNS (MagicDNS IP) return 400 without mutating saved state.
	badDom := doP2PReq(h, tok, http.MethodPost, path, map[string]any{
		"exitBypassDomains": []string{"223.5.5.5"},
	})
	if badDom.Code != http.StatusBadRequest || !strings.Contains(badDom.Body.String(), "exitBypass") {
		t.Fatalf("expected 400 mentioning exitBypass for IP in exitBypassDomains, got %d: %s", badDom.Code, badDom.Body.String())
	}
	badDNS := doP2PReq(h, tok, http.MethodPatch, path, map[string]any{
		"exitBypassDns": []string{"100.100.100.100"},
	})
	if badDNS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for MagicDNS IP in exitBypassDns, got %d: %s", badDNS.Code, badDNS.Body.String())
	}
	st = eng.Status()
	if len(st.ExitBypassDomains) != 1 || st.ExitBypassDomains[0] != "taobao.com" || len(st.ExitBypassDNS) != 2 {
		t.Fatalf("failed validation mutated saved state: %+v", st)
	}

	// 4. Explicit empty arrays [] on PATCH and POST clear the saved lists.
	resp = doP2PReq(h, tok, http.MethodPatch, path, map[string]any{
		"exitBypassDomains": []string{},
		"exitBypassDns":     []string{},
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("clear PATCH got %d: %s", resp.Code, resp.Body.String())
	}
	st = eng.Status()
	if len(st.ExitBypassDomains) != 0 || len(st.ExitBypassDNS) != 0 || len(st.ExitBypass) != 2 {
		t.Fatalf("explicit [] clear on PATCH mismatch: %+v", st)
	}

	resp = doP2PReq(h, tok, http.MethodPost, path, map[string]any{
		"exitBypass": []string{},
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("clear POST got %d: %s", resp.Code, resp.Body.String())
	}
	st = eng.Status()
	if len(st.ExitBypass) != 0 {
		t.Fatalf("explicit [] clear on POST mismatch: %+v", st)
	}
}

func TestPatchExitNodeAtomicRollbackOnInvalidBypassFields(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	stMgr, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	selfKey := stMgr.Get().NodeKey.Public()
	var peerKey types.PublicKey
	peerKey[0] = 0x77
	nm := types.NetMap{
		Revision: 1,
		Self: types.PeerNode{
			ID:      1,
			Name:    "laptop",
			NodeKey: selfKey,
			IPv4:    netip.MustParseAddr("10.77.0.2"),
			Online:  true,
		},
		Peers: []types.PeerNode{{
			ID:             2,
			Name:           "exit-gw",
			NodeKey:        peerKey,
			IPv4:           netip.MustParseAddr("10.77.0.5"),
			Online:         true,
			ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/node/register":
			_ = json.NewEncoder(w).Encode(types.RegisterResponse{
				NodeToken: "test-node-token",
				NetMap:    nm,
			})
		case "/api/v1/node/map/stream":
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
		case "/api/v1/node/heartbeat":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctrl.Close()

	eng, err := engine.New(engine.Options{
		State:             stMgr,
		TUN:               tun.NewMemoryDevice("acktier-atomic", tun.DefaultMTU),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	if _, err := eng.Up(context.Background(), engine.UpRequest{
		ServerURL:         ctrl.URL,
		ExitNode:          "exit-gw",
		AllowInsecureHTTP: true,
	}); err != nil {
		t.Fatalf("Up failed: %v", err)
	}

	const tok = "test-token-atomic"
	srv := NewServer(eng, tok)
	h := srv.Handler()
	wakeCh, unsub := srv.subscribeStateWake()
	defer unsub()

	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "invalid_domain_url",
			body: map[string]any{
				"exitNode":          "exit-gw",
				"blockDirectBypass": true,
				"exitNoFallback":    false,
				"exitBypassDomains": []string{"http://invalid/url"},
			},
		},
		{
			name: "invalid_magicdns_ip",
			body: map[string]any{
				"exitNode":          "exit-gw",
				"blockDirectBypass": true,
				"exitNoFallback":    false,
				"exitBypassDns":     []string{"100.100.100.100"},
			},
		},
		{
			name: "invalid_bypass_cidr",
			body: map[string]any{
				"exitNode":          "exit-gw",
				"blockDirectBypass": true,
				"exitNoFallback":    false,
				"exitBypass":        []string{"not-a-valid-ip"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doP2PReq(h, tok, http.MethodPatch, "/local/v1/exit-node", tc.body)
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("got HTTP %d, want 400; body=%s", resp.Code, resp.Body.String())
			}
			st := eng.Status()
			if st.ExitNode != "exit-gw" || st.BlockDirectBypass || st.ExitNoFallback {
				t.Fatalf("Status mutated after failed PATCH: exit=%q block=%v noFallback=%v",
					st.ExitNode, st.BlockDirectBypass, st.ExitNoFallback)
			}
			persisted := stMgr.Get()
			if persisted.ExitNode != "exit-gw" || persisted.BlockDirectBypass || persisted.ExitNoFallback {
				t.Fatalf("in-memory stateMgr mutated after failed PATCH: %+v", persisted)
			}
			reloaded, err := state.LoadOrCreate(statePath)
			if err != nil {
				t.Fatal(err)
			}
			disk := reloaded.Get()
			if disk.ExitNode != "exit-gw" || disk.BlockDirectBypass || disk.ExitNoFallback {
				t.Fatalf("disk state.json mutated after failed PATCH: %+v", disk)
			}
			select {
			case <-wakeCh:
				t.Fatal("NotifyWatchers fired despite failed atomic PATCH")
			default:
			}
		})
	}
}
