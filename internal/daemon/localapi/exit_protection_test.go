package localapi

import (
	"net/http"
	"testing"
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
