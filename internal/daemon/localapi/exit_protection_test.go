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
