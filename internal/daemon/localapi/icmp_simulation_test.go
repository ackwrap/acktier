package localapi

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestICMPSimulationLocalAPI(t *testing.T) {
	dir := t.TempDir()
	srv, eng, _ := newTestP2PLocalAPI(t, dir, "echo", newTestRendezvousHub())
	h := srv.Handler()
	const path = "/local/v1/icmp-simulation"
	cfg := types.ICMPSimulation{Enabled: true, MinMS: 11, MaxMS: 29}
	if eng.Status().ICMPSimulation.Enabled {
		t.Fatal("must default off")
	}
	if r := doP2PReq(h, "wrong", http.MethodPut, path, cfg); r.Code != http.StatusUnauthorized {
		t.Fatal(r.Code)
	}
	for _, bad := range []any{nil, map[string]any{"minMs": 1, "maxMs": 2}, types.ICMPSimulation{Enabled: true, MinMS: 0, MaxMS: 2}, types.ICMPSimulation{Enabled: true, MinMS: 10, MaxMS: 9}, types.ICMPSimulation{Enabled: true, MinMS: 1, MaxMS: 60001}} {
		if r := doP2PReq(h, "test-token-echo", http.MethodPut, path, bad); r.Code != 400 {
			t.Fatal(r.Code, r.Body)
		}
	}
	for _, on := range []bool{true, false} {
		cfg.Enabled = on
		if r := doP2PReq(h, "test-token-echo", http.MethodPut, path, cfg); r.Code != 200 {
			t.Fatal(r.Code, r.Body)
		}
		st, err := state.LoadOrCreate(filepath.Join(dir, "echo.json"))
		if err != nil || st.Get().ICMPSimulation != cfg || eng.Status().ICMPSimulation != cfg {
			t.Fatal("settings not persisted", err)
		}
	}
}
