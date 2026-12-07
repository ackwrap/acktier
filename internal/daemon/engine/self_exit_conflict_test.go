package engine

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

func applyTestNetMap(eng *Engine, nm types.NetMap) error {
	eng.sessionMu.Lock()
	defer eng.sessionMu.Unlock()
	return eng.applyNetMap(nm, false)
}

func TestSelfExitMapWriteFailureSuspendsAndRetries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	eng, st, _ := newExitNoFallbackTestEngineAt(t, path, "exit-gw", true, true)
	defer eng.Close()
	ctx := t.Context()
	eng.controlCtx = ctx
	nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
	ev := types.MapStreamEvent{Type: "netmap", NetMap: &nm}
	if !eng.acceptControlEvent(ctx, ev) {
		t.Fatal("initial map rejected")
	}
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	nm.Revision++
	nm.Self.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("::/0")}
	if eng.acceptControlEvent(ctx, ev) {
		t.Fatal("accepted a map whose conflicting exit could not be cleared")
	}
	got := eng.Status()
	if got.NetworkAuthorized || got.Revision != 0 || got.ExitConflictCleared != "" || got.ExitNode != "exit-gw" || !got.ExitNoFallback {
		t.Fatalf("failure did not suspend the old map and retain the saved exit: %+v", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if !eng.acceptControlEvent(ctx, ev) {
		t.Fatal("retry rejected")
	}
	got = eng.Status()
	if !got.NetworkAuthorized || got.Revision != nm.Revision || !got.SelfIsExitNode || got.ExitConflictCleared != "exit-gw" || got.ExitNoFallback {
		t.Fatalf("retry did not install the new map: %+v", got)
	}
}

func TestSelfExitWaitsForRouteRemoval(t *testing.T) {
	eng, st, dev := newExitNoFallbackTestEngineAt(t, filepath.Join(t.TempDir(), "state.json"), "exit-gw", true, true)
	defer eng.Close()
	ctx := t.Context()
	eng.controlCtx = ctx
	nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
	nm.Self.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	dev.syncErr = errors.New("route removal failed")
	if !eng.acceptControlEvent(ctx, types.MapStreamEvent{Type: "netmap", NetMap: &nm}) {
		t.Fatal("local route removal failure should keep map stream alive for local recovery")
	}
	got := eng.Status()
	if !got.SelfIsExitNode || got.ExitNode != "" || !got.ExitSystemRoutes || got.ExitConflictPending != "exit-gw" || got.ExitConflictCleared != "" || got.NetworkError == "" {
		t.Fatalf("expected pending route removal: %+v", got)
	}
	dev.syncErr = nil
	eng.verifyExitNetwork(ctx)
	got = eng.Status()
	if got.ExitSystemRoutes || got.ExitConflictPending != "" || got.ExitConflictCleared != "exit-gw" || got.NetworkError != "" {
		t.Fatalf("expected completed route removal: %+v", got)
	}
}

func TestSelfExitNodeAutoClearsConflictingExit(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	eng, stMgr, sysDev := newExitNoFallbackTestEngineAt(t, statePath, "exit-gw", true, true)
	defer eng.Close()

	before := eng.Status()
	if before.ExitNode != "exit-gw" || !before.ExitNoFallback {
		t.Fatalf("expected active exit-gw with ExitNoFallback=true, got %+v", before)
	}
	if before.SelfIsExitNode || before.ExitConflictCleared != "" {
		t.Fatalf("unexpected initial self-exit status: %+v", before)
	}
	initialPlan := lastRecordedPlan(t, sysDev)
	if !initialPlan.Exit || !initialPlan.ExitNoFallback {
		t.Fatalf("expected initial RoutePlan Exit+ExitNoFallback=true, got %+v", initialPlan)
	}

	nm := testExitNetMap(stMgr.Get().NodeKey.Public(), types.Overlay{})
	nm.Revision = 2
	nm.Self.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if err := applyTestNetMap(eng, nm); err != nil {
		t.Fatalf("applyNetMap with self default route failed: %v", err)
	}

	after := eng.Status()
	if after.ExitNode != "" {
		t.Fatalf("expected ExitNode auto-cleared to empty, got %q", after.ExitNode)
	}
	if after.ExitNoFallback {
		t.Fatalf("expected ExitNoFallback auto-cleared to false")
	}
	if !after.SelfIsExitNode {
		t.Fatalf("expected SelfIsExitNode=true, got false")
	}
	if after.ExitConflictCleared != "exit-gw" {
		t.Fatalf("expected ExitConflictCleared=%q, got %q", "exit-gw", after.ExitConflictCleared)
	}

	// Verify state.json on disk was also cleared.
	diskState, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatalf("reload state.json: %v", err)
	}
	diskCfg := diskState.Get()
	if diskCfg.ExitNode != "" || !diskCfg.ExitNodeKey.IsZero() || diskCfg.ExitNoFallback {
		t.Fatalf("expected persisted state.json exit fields cleared, got ExitNode=%q ExitNodeKey=%v ExitNoFallback=%v",
			diskCfg.ExitNode, diskCfg.ExitNodeKey, diskCfg.ExitNoFallback)
	}

	// Verify OS RoutePlan immediately disarmed Exit and ExitNoFallback.
	plan := lastRecordedPlan(t, sysDev)
	if plan.Exit || plan.ExitNoFallback {
		t.Fatalf("expected OS RoutePlan Exit=false && ExitNoFallback=false, got %+v", plan)
	}

	// Subsequent NetMap refresh while still approved preserves ExitConflictCleared notice.
	nm.Revision = 3
	if err := applyTestNetMap(eng, nm); err != nil {
		t.Fatalf("applyNetMap refresh failed: %v", err)
	}
	if got := eng.Status().ExitConflictCleared; got != "exit-gw" {
		t.Fatalf("expected ExitConflictCleared to persist across refresh, got %q", got)
	}

	// Explicitly clearing exit node ("") dismisses ExitConflictCleared.
	if err := eng.SetExitNode(""); err != nil {
		t.Fatalf("SetExitNode(\"\") while self exit node should succeed: %v", err)
	}
	if got := eng.Status(); !got.SelfIsExitNode || got.ExitConflictCleared != "" {
		t.Fatalf("expected ExitConflictCleared dismissed while SelfIsExitNode remains true, got %+v", got)
	}
}

func TestSelfExitNodeIPv6DefaultRouteAndDownClearsNotice(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	eng, stMgr, sysDev := newExitNoFallbackTestEngineAt(t, statePath, "exit-gw", true, true)
	defer eng.Close()

	nm := testExitNetMap(stMgr.Get().NodeKey.Public(), types.Overlay{})
	nm.Revision = 2
	nm.Self.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("::/0")}
	if err := applyTestNetMap(eng, nm); err != nil {
		t.Fatalf("applyNetMap with ::/0 failed: %v", err)
	}
	st := eng.Status()
	if !st.SelfIsExitNode || st.ExitNode != "" || st.ExitNoFallback || st.ExitConflictCleared != "exit-gw" {
		t.Fatalf("unexpected status after ::/0 approval: %+v", st)
	}
	plan := lastRecordedPlan(t, sysDev)
	if plan.Exit || plan.ExitNoFallback {
		t.Fatalf("expected RoutePlan disarmed after ::/0 approval, got %+v", plan)
	}

	if err := eng.Down(); err != nil {
		t.Fatalf("Down failed: %v", err)
	}
	downSt := eng.Status()
	if downSt.SelfIsExitNode || downSt.ExitConflictCleared != "" {
		t.Fatalf("expected Down to clear SelfIsExitNode and ExitConflictCleared, got %+v", downSt)
	}
}

func TestSelfExitNodeRejectsSetExitNodeWithoutMutatingState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	eng, stMgr, _ := newExitNoFallbackTestEngineAt(t, statePath, "", false, false)
	defer eng.Close()

	nm := testExitNetMap(stMgr.Get().NodeKey.Public(), types.Overlay{})
	nm.Revision = 2
	nm.Self.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if err := applyTestNetMap(eng, nm); err != nil {
		t.Fatalf("applyNetMap failed: %v", err)
	}
	if !eng.Status().SelfIsExitNode {
		t.Fatal("expected SelfIsExitNode=true")
	}

	if err := eng.SetExitNode("exit-gw"); !errors.Is(err, ErrSelfExitNodeConflict) {
		t.Fatalf("SetExitNode(exit-gw) error = %v, want %v", err, ErrSelfExitNodeConflict)
	}

	allowLAN := true
	blockBypass := true
	noFallback := true
	if err := eng.SetExitNodeConfig("exit-gw", &allowLAN, &blockBypass, &noFallback, []string{"1.1.1.1/32"}); !errors.Is(err, ErrSelfExitNodeConflict) {
		t.Fatalf("SetExitNodeConfig(exit-gw) error = %v, want %v", err, ErrSelfExitNodeConflict)
	}

	// Verify neither in-memory state nor disk state.json was mutated.
	cfg := stMgr.Get()
	if cfg.ExitNode != "" || !cfg.ExitNodeKey.IsZero() || cfg.BlockDirectBypass || cfg.ExitNoFallback || len(cfg.ExitBypass) != 0 {
		t.Fatalf("expected in-memory state untouched after conflict, got %+v", cfg)
	}
	diskState, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatalf("reload state.json: %v", err)
	}
	diskCfg := diskState.Get()
	if diskCfg.ExitNode != "" || !diskCfg.ExitNodeKey.IsZero() || diskCfg.BlockDirectBypass || diskCfg.ExitNoFallback || len(diskCfg.ExitBypass) != 0 {
		t.Fatalf("expected persisted state.json untouched after conflict, got %+v", diskCfg)
	}
}

func TestSelfExitNodeRevocationReenablesExitSelection(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	eng, stMgr, sysDev := newExitNoFallbackTestEngineAt(t, statePath, "exit-gw", true, true)
	defer eng.Close()

	// Step 1: Control Center approves 0.0.0.0/0 on this node -> auto-clears exit-gw.
	nm := testExitNetMap(stMgr.Get().NodeKey.Public(), types.Overlay{})
	nm.Revision = 2
	nm.Self.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if err := applyTestNetMap(eng, nm); err != nil {
		t.Fatalf("applyNetMap approve failed: %v", err)
	}
	st := eng.Status()
	if !st.SelfIsExitNode || st.ExitConflictCleared != "exit-gw" || st.ExitNode != "" {
		t.Fatalf("expected self exit node conflict cleared, got %+v", st)
	}
	if err := eng.SetExitNode("exit-gw"); !errors.Is(err, ErrSelfExitNodeConflict) {
		t.Fatalf("expected ErrSelfExitNodeConflict while approved, got %v", err)
	}

	// Step 2: Control Center revokes Self.ApprovedRoutes -> re-enables exit selection.
	nm.Revision = 3
	nm.Self.ApprovedRoutes = nil
	if err := applyTestNetMap(eng, nm); err != nil {
		t.Fatalf("applyNetMap revoke failed: %v", err)
	}
	revokedSt := eng.Status()
	if revokedSt.SelfIsExitNode {
		t.Fatalf("expected SelfIsExitNode=false after revocation")
	}
	if revokedSt.ExitConflictCleared != "" {
		t.Fatalf("expected ExitConflictCleared=\"\" after revocation, got %q", revokedSt.ExitConflictCleared)
	}

	// Step 3: Selecting exit-gw succeeds again.
	if err := eng.SetExitNode("exit-gw"); err != nil {
		t.Fatalf("SetExitNode(exit-gw) after revocation failed: %v", err)
	}
	finalSt := eng.Status()
	if finalSt.ExitNode != "exit-gw" || finalSt.SelfIsExitNode {
		t.Fatalf("expected ExitNode=exit-gw after re-selection, got %+v", finalSt)
	}
	plan := lastRecordedPlan(t, sysDev)
	if !plan.Exit {
		t.Fatalf("expected OS RoutePlan Exit=true after re-selection, got %+v", plan)
	}
}
