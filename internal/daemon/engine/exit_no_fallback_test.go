package engine

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func newExitNoFallbackTestEngine(t *testing.T, exitNode string) (*Engine, *state.Manager, *recordingSystemTUN) {
	t.Helper()
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ExitNode = exitNode
	}); err != nil {
		t.Fatal(err)
	}
	sysDev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU)}
	dnsStub := &failingSystemDNS{}
	eng, err := New(Options{
		State: st,
		TUN:   sysDev,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.systemDNS = dnsStub
	eng.mu.Lock()
	eng.running = true
	eng.mu.Unlock()

	var exitKey types.PublicKey
	exitKey[0] = 0x42
	selfKey := st.Get().NodeKey.Public()
	nm := types.NetMap{
		Revision: 1,
		Self: types.PeerNode{
			ID:      1,
			Name:    "client",
			NodeKey: selfKey,
			IPv4:    netip.MustParseAddr("10.77.0.2"),
			Online:  true,
		},
		Peers: []types.PeerNode{{
			ID:             2,
			Name:           "exit-gw",
			NodeKey:        exitKey,
			IPv4:           netip.MustParseAddr("10.77.0.5"),
			Online:         true,
			ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}
	eng.applyNetMap(nm, false)
	return eng, st, sysDev
}

func TestExitNoFallbackRequiresExitAndAutoClearsOnDirect(t *testing.T) {
	eng, st, sysDev := newExitNoFallbackTestEngine(t, "")
	defer eng.Close()

	yes := true
	if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{ExitNoFallback: &yes}); err == nil {
		t.Fatal("expected UpdateRuntimeConfig(ExitNoFallback=true) to fail when no exit node is selected")
	}
	if err := eng.SetExitNodeConfig("", nil, nil, &yes, nil); err == nil {
		t.Fatal("expected SetExitNodeConfig(direct, ExitNoFallback=true) to fail")
	}

	// Select exit node and arm ExitNoFallback.
	if err := eng.SetExitNodeConfig("exit-gw", nil, nil, &yes, nil); err != nil {
		t.Fatalf("SetExitNodeConfig(exit-gw, noFallback=true) failed: %v", err)
	}
	status := eng.Status()
	if !status.ExitNoFallback || status.ExitNode != "exit-gw" {
		t.Fatalf("expected ExitNoFallback=true on exit-gw, got %+v", status)
	}
	sysDev.mu.Lock()
	if len(sysDev.plans) == 0 {
		sysDev.mu.Unlock()
		t.Fatal("expected SyncNetwork plan to be recorded")
	}
	lastPlan := sysDev.plans[len(sysDev.plans)-1]
	sysDev.mu.Unlock()
	if !lastPlan.Exit || !lastPlan.ExitNoFallback || !lastPlan.BlockDirectBypass {
		t.Fatalf("expected Exit+ExitNoFallback+BlockDirectBypass plan, got %+v", lastPlan)
	}

	// Switching back to direct MUST clear ExitNoFallback automatically.
	if err := eng.SetExitNodeConfig("", nil, nil, nil, nil); err != nil {
		t.Fatalf("SetExitNodeConfig(direct) failed: %v", err)
	}
	status = eng.Status()
	if status.ExitNoFallback || status.ExitNode != "" {
		t.Fatalf("expected direct switch to clear ExitNoFallback, got exit=%q noFallback=%v", status.ExitNode, status.ExitNoFallback)
	}
	if st.Get().ExitNoFallback {
		t.Fatal("expected persisted state ExitNoFallback to be cleared on switch to direct")
	}
}

func TestExitNoFallbackPreservesKillSwitchOnCloseButClearsOnDown(t *testing.T) {
	// 1. Close() while running with ExitNoFallback armed must request PreserveKillSwitch=true.
	engClose, _, devClose := newExitNoFallbackTestEngine(t, "exit-gw")
	yes := true
	if err := engClose.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{ExitNoFallback: &yes}); err != nil {
		t.Fatalf("arm ExitNoFallback: %v", err)
	}
	engClose.Close()

	devClose.mu.Lock()
	if len(devClose.plans) == 0 {
		devClose.mu.Unlock()
		t.Fatal("expected Close() to invoke SyncNetwork")
	}
	closePlan := devClose.plans[len(devClose.plans)-1]
	devClose.mu.Unlock()
	if !closePlan.PreserveKillSwitch {
		t.Fatalf("expected Close() to pass PreserveKillSwitch=true when ExitNoFallback is armed, got %+v", closePlan)
	}

	// 2. Explicit Down() must disarm (PreserveKillSwitch=false).
	engDown, _, devDown := newExitNoFallbackTestEngine(t, "exit-gw")
	defer engDown.Close()
	if err := engDown.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{ExitNoFallback: &yes}); err != nil {
		t.Fatalf("arm ExitNoFallback: %v", err)
	}
	if err := engDown.Down(); err != nil {
		t.Fatalf("Down() failed: %v", err)
	}
	devDown.mu.Lock()
	if len(devDown.plans) == 0 {
		devDown.mu.Unlock()
		t.Fatal("expected Down() to invoke SyncNetwork")
	}
	downPlan := devDown.plans[len(devDown.plans)-1]
	devDown.mu.Unlock()
	if downPlan.PreserveKillSwitch || downPlan.ExitNoFallback || downPlan.Exit {
		t.Fatalf("expected explicit Down() to disarm kill-switch, got %+v", downPlan)
	}
}
