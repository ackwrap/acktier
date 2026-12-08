package engine

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func testExitNetMap(selfKey types.PublicKey, ov types.Overlay) types.NetMap {
	var exitKey types.PublicKey
	exitKey[0] = 0x42
	return types.NetMap{
		Revision: 1,
		Overlay:  ov,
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
}

func newExitNoFallbackTestEngineAt(t *testing.T, statePath string, exitNode string, blockDirectBypass, exitNoFallback bool) (*Engine, *state.Manager, *recordingSystemTUN) {
	t.Helper()
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ExitNode = exitNode
		c.BlockDirectBypass = blockDirectBypass
		c.ExitNoFallback = exitNoFallback
	}); err != nil {
		t.Fatal(err)
	}
	// Reload from disk so every test exercises real persisted state.json decoding.
	st, err = state.LoadOrCreate(statePath)
	if err != nil {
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

	eng.applyNetMap(testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{}), false)
	return eng, st, sysDev
}

func newExitNoFallbackTestEngine(t *testing.T, exitNode string) (*Engine, *state.Manager, *recordingSystemTUN) {
	t.Helper()
	return newExitNoFallbackTestEngineAt(t, filepath.Join(t.TempDir(), "state.json"), exitNode, false, false)
}

func lastRecordedPlan(t *testing.T, sysDev *recordingSystemTUN) tun.RoutePlan {
	t.Helper()
	sysDev.mu.Lock()
	defer sysDev.mu.Unlock()
	if len(sysDev.plans) == 0 {
		t.Fatal("expected SyncNetwork plan to be recorded")
	}
	return sysDev.plans[len(sysDev.plans)-1]
}

// conditionalFailSystemTUN wraps recordingSystemTUN to fail SyncNetwork only when a predicate matches.
type conditionalFailSystemTUN struct {
	*recordingSystemTUN
	failOn func(tun.RoutePlan) error
}

func (d *conditionalFailSystemTUN) SyncNetwork(plan tun.RoutePlan) error {
	if err := d.recordingSystemTUN.SyncNetwork(plan); err != nil {
		return err
	}
	if d.failOn != nil {
		return d.failOn(plan)
	}
	return nil
}

func TestExitProtectionRejectsStaleConfirmation(t *testing.T) {
	eng, st, _ := newExitNoFallbackTestEngine(t, "exit-gw")
	defer eng.Close()
	if err := eng.SetExitProtection("exit-gw", true, false); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetExitNode(""); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetExitProtection("exit-gw", true, true); !errors.Is(err, ErrExitChanged) {
		t.Fatalf("stale confirmation: %v", err)
	}
	cfg := st.Get()
	if cfg.ExitNode != "" || cfg.ExitNoFallback || !cfg.BlockDirectBypass {
		t.Fatal("stale confirmation changed saved exit or protection")
	}
}

func TestExitOptionsKeepPinnedPeerAfterNameReuse(t *testing.T) {
	eng, st, _ := newExitNoFallbackTestEngine(t, "exit-gw")
	defer eng.Close()
	nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
	original := nm.Peers[0]
	replacement := original
	replacement.ID++
	replacement.NodeKey[0]++
	replacement.IPv4 = original.IPv4.Next()
	nm.Peers[0].Name = "renamed-gw"
	nm.Peers = append(nm.Peers, replacement)
	if err := eng.applyNetMap(nm, false); err != nil {
		t.Fatal(err)
	}

	if err := eng.SetExitProtection("renamed-gw", true, false); err != nil {
		t.Fatal(err)
	}
	if got := st.Get().ExitNodeKey; got != original.NodeKey {
		t.Fatalf("protection update selected %s, want original %s", got, original.NodeKey)
	}

	nm.Peers = nm.Peers[1:]
	if err := eng.applyNetMap(nm, false); err != nil {
		t.Fatal(err)
	}
	if got := eng.Status().ExitNode; got != original.NodeKey.String() {
		t.Fatalf("unavailable exit labeled %q, want original key", got)
	}
	if err := eng.SetExitProtection(original.NodeKey.String(), false, false); err != nil {
		t.Fatal(err)
	}
	if err := eng.ApplyExitNodeOptions(ExitNodeOptions{KeepTarget: true, BypassDomains: []string{"example.org"}}); err != nil {
		t.Fatal(err)
	}
	if got := st.Get().ExitNodeKey; got != original.NodeKey || eng.exitNodePeer != nil {
		t.Fatalf("missing pinned peer was replaced: saved key %s, want %s with no active peer", got, original.NodeKey)
	}

	if err := eng.SetExitNode(replacement.Name); err != nil {
		t.Fatal(err)
	}
	if got := st.Get().ExitNodeKey; got != replacement.NodeKey {
		t.Fatalf("explicit selection kept %s, want replacement %s", got, replacement.NodeKey)
	}
	if err := eng.SetExitNode(""); err != nil {
		t.Fatal(err)
	}
	if !st.Get().ExitNodeKey.IsZero() {
		t.Fatal("clearing exit left a pinned key")
	}
}

func TestRestartKeepsPinnedExitAfterKeyChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	first, st, _ := newExitNoFallbackTestEngineAt(t, path, "exit-gw", false, false)
	nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
	want := nm.Peers[0].NodeKey
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	reloaded, err := state.LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{State: reloaded, TUN: tun.NewMemoryDevice("restart", tun.DefaultMTU)})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	nm.Peers[0].NodeKey[0]++
	if err := eng.applyNetMap(nm, false); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Get().ExitNodeKey; got != want || eng.exitNodePeer != nil {
		t.Fatalf("restart with a replacement key: saved %s, want %s with no active peer", got, want)
	}
}

func TestPinnedExitLabelFollowsPeerIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, target, peerName, otherName, wantLabel string
	}{
		{"renamed without default route", "exit-gw", "branch-node", "", "branch-node"},
		{"saved name reused", "exit-gw", "branch-node", "exit-gw", "branch-node"},
		{"overlay address changed", "10.77.0.5", "branch-node", "", "branch-node"},
		{"current name ambiguous", "exit-gw", "branch-node", "branch-node", ""},
		{"current name missing", "exit-gw", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, st, _ := newExitNoFallbackTestEngine(t, tc.target)
			defer eng.Close()
			nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
			pinned := &nm.Peers[0]
			key := pinned.NodeKey
			pinned.Name = tc.peerName
			pinned.IPv4 = pinned.IPv4.Next()
			if tc.target == "exit-gw" {
				pinned.ApprovedRoutes = nil
			}
			if tc.otherName != "" {
				other := *pinned
				other.ID++
				other.NodeKey[0]++
				other.IPv4 = other.IPv4.Next()
				other.Name = tc.otherName
				nm.Peers = append(nm.Peers, other)
			}
			if err := eng.applyNetMap(nm, false); err != nil {
				t.Fatal(err)
			}
			want := tc.wantLabel
			if want == "" {
				want = key.String()
			}
			if got := eng.Status(); got.ExitNode != want || got.ExitNodePublicKey != key.String() {
				t.Fatalf("status exit = %q (%s), want %q (%s)", got.ExitNode, got.ExitNodePublicKey, want, key)
			}
			if err := eng.SetExitProtection(want, true, false); err != nil {
				t.Fatalf("confirming status label %q: %v", want, err)
			}
		})
	}
}

func TestExplicitExitRejectsUnapprovedReplacement(t *testing.T) {
	eng, st, _ := newExitNoFallbackTestEngine(t, "exit-gw")
	defer eng.Close()
	nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
	key := nm.Peers[0].NodeKey
	nm.Peers[0].NodeKey[0]++
	nm.Peers[0].ApprovedRoutes = nil
	if err := eng.applyNetMap(nm, false); err != nil {
		t.Fatal(err)
	}
	err := eng.ApplyExitNodeOptions(ExitNodeOptions{Target: "exit-gw", BypassDomains: []string{"example.org"}})
	if err == nil || !strings.Contains(err.Error(), "no approved default route") {
		t.Fatalf("explicit selection of unapproved replacement: %v", err)
	}
	if cfg := st.Get(); cfg.ExitNodeKey != key || len(cfg.ExitBypassDomains) != 0 {
		t.Fatal("rejected selection changed pinned key or bypass settings")
	}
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

func TestExitNoFallbackThreeTierSwitchesAndLegacyCombinations(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	combos := []struct {
		name              string
		initBlock         bool
		initNoFallback    bool
		wantPlanBlock     bool
		wantPlanNoFallbak bool
	}{
		{name: "off_false_false", initBlock: false, initNoFallback: false, wantPlanBlock: false, wantPlanNoFallbak: false},
		{name: "runtime_true_false", initBlock: true, initNoFallback: false, wantPlanBlock: true, wantPlanNoFallbak: false},
		{name: "strict_true_true", initBlock: true, initNoFallback: true, wantPlanBlock: true, wantPlanNoFallbak: true},
		{name: "legacy_false_true", initBlock: false, initNoFallback: true, wantPlanBlock: true, wantPlanNoFallbak: true},
	}

	assertState := func(t *testing.T, statePath string, eng *Engine, sysDev *recordingSystemTUN, wantExit string, wantBlock, wantNoFallback bool) {
		t.Helper()
		status := eng.Status()
		if status.ExitNode != wantExit || status.BlockDirectBypass != wantBlock || status.ExitNoFallback != wantNoFallback {
			t.Fatalf("status mismatch: got exit=%q block=%v noFallback=%v; want exit=%q block=%v noFallback=%v",
				status.ExitNode, status.BlockDirectBypass, status.ExitNoFallback, wantExit, wantBlock, wantNoFallback)
		}
		reloaded, err := state.LoadOrCreate(statePath)
		if err != nil {
			t.Fatalf("reload state: %v", err)
		}
		cfg := reloaded.Get()
		if cfg.ExitNode != wantExit || cfg.BlockDirectBypass != wantBlock || cfg.ExitNoFallback != wantNoFallback {
			t.Fatalf("disk state mismatch: got exit=%q block=%v noFallback=%v; want exit=%q block=%v noFallback=%v",
				cfg.ExitNode, cfg.BlockDirectBypass, cfg.ExitNoFallback, wantExit, wantBlock, wantNoFallback)
		}
		plan := lastRecordedPlan(t, sysDev)
		wantExitActive := wantExit != ""
		wantPlanBlock := wantExitActive && (wantBlock || wantNoFallback)
		if plan.Exit != wantExitActive || plan.BlockDirectBypass != wantPlanBlock || plan.ExitNoFallback != wantNoFallback {
			t.Fatalf("route plan mismatch: got %+v; want exit=%v block=%v noFallback=%v",
				plan, wantExitActive, wantPlanBlock, wantNoFallback)
		}
	}

	for _, tc := range combos {
		t.Run(tc.name+"/SetExitNodeConfig", func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			eng, _, sysDev := newExitNoFallbackTestEngineAt(t, statePath, "exit-gw", tc.initBlock, tc.initNoFallback)
			defer eng.Close()

			initPlan := lastRecordedPlan(t, sysDev)
			if !initPlan.Exit || initPlan.BlockDirectBypass != tc.wantPlanBlock || initPlan.ExitNoFallback != tc.wantPlanNoFallbak {
				t.Fatalf("initial persisted %s plan mismatch: got %+v, want block=%v noFallback=%v",
					tc.name, initPlan, tc.wantPlanBlock, tc.wantPlanNoFallbak)
			}

			// Switch to runtime: (true, false)
			if err := eng.SetExitNodeConfig("exit-gw", nil, boolPtr(true), boolPtr(false), nil); err != nil {
				t.Fatalf("switch to runtime: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", true, false)

			// Switch to off: (false, false) — must NOT clear ExitNode.
			if err := eng.SetExitNodeConfig("exit-gw", nil, boolPtr(false), boolPtr(false), nil); err != nil {
				t.Fatalf("switch to off: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", false, false)

			// Switch to strict: (true, true)
			if err := eng.SetExitNodeConfig("exit-gw", nil, boolPtr(true), boolPtr(true), nil); err != nil {
				t.Fatalf("switch to strict: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", true, true)

			// Switch back to off: (false, false) — must NOT clear ExitNode.
			if err := eng.SetExitNodeConfig("exit-gw", nil, boolPtr(false), boolPtr(false), nil); err != nil {
				t.Fatalf("switch strict->off: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", false, false)
		})

		t.Run(tc.name+"/UpdateRuntimeConfig", func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			eng, _, sysDev := newExitNoFallbackTestEngineAt(t, statePath, "exit-gw", tc.initBlock, tc.initNoFallback)
			defer eng.Close()

			// Switch to off: (false, false) — must NOT clear ExitNode.
			if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
				BlockDirectBypass: boolPtr(false),
				ExitNoFallback:    boolPtr(false),
			}); err != nil {
				t.Fatalf("runtime switch to off: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", false, false)

			// Switch to strict: (true, true)
			if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
				BlockDirectBypass: boolPtr(true),
				ExitNoFallback:    boolPtr(true),
			}); err != nil {
				t.Fatalf("runtime switch to strict: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", true, true)

			// Switch to runtime: (true, false)
			if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
				BlockDirectBypass: boolPtr(true),
				ExitNoFallback:    boolPtr(false),
			}); err != nil {
				t.Fatalf("runtime switch to runtime: %v", err)
			}
			assertState(t, statePath, eng, sysDev, "exit-gw", true, false)
		})
	}

	// Runtime tier (true, false) MUST be allowed when no exit node is selected.
	t.Run("runtime_allowed_without_exit_node", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		eng, _, sysDev := newExitNoFallbackTestEngineAt(t, statePath, "", false, false)
		defer eng.Close()

		if err := eng.SetExitNodeConfig("", nil, boolPtr(true), boolPtr(false), nil); err != nil {
			t.Fatalf("SetExitNodeConfig(direct, true, false) failed: %v", err)
		}
		assertState(t, statePath, eng, sysDev, "", true, false)

		if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
			BlockDirectBypass: boolPtr(false),
			ExitNoFallback:    boolPtr(false),
		}); err != nil {
			t.Fatalf("UpdateRuntimeConfig(false, false) without exit failed: %v", err)
		}
		assertState(t, statePath, eng, sysDev, "", false, false)

		if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
			BlockDirectBypass: boolPtr(true),
			ExitNoFallback:    boolPtr(false),
		}); err != nil {
			t.Fatalf("UpdateRuntimeConfig(true, false) without exit failed: %v", err)
		}
		assertState(t, statePath, eng, sysDev, "", true, false)
	})
}

func TestSetExitNodeAndRuntimeRejectStrictWithoutExitNoPartialMutation(t *testing.T) {
	yes := true

	t.Run("SetExitNodeConfig", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		eng, _, _ := newExitNoFallbackTestEngineAt(t, statePath, "", false, false)
		defer eng.Close()

		if err := eng.SetExitNodeConfig("", nil, &yes, &yes, nil); err == nil {
			t.Fatal("expected SetExitNodeConfig(direct, true, true) to fail")
		}
		if status := eng.Status(); status.BlockDirectBypass || status.ExitNoFallback || status.ExitNode != "" {
			t.Fatalf("expected zero partial mutation in Status, got %+v", status)
		}
		reloaded, err := state.LoadOrCreate(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg := reloaded.Get(); cfg.BlockDirectBypass || cfg.ExitNoFallback || cfg.ExitNode != "" {
			t.Fatalf("expected zero partial mutation on disk, got exit=%q block=%v noFallback=%v",
				cfg.ExitNode, cfg.BlockDirectBypass, cfg.ExitNoFallback)
		}
	})

	t.Run("UpdateRuntimeConfig", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		eng, _, _ := newExitNoFallbackTestEngineAt(t, statePath, "", false, false)
		defer eng.Close()

		if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
			BlockDirectBypass: &yes,
			ExitNoFallback:    &yes,
		}); err == nil {
			t.Fatal("expected UpdateRuntimeConfig(true, true) without exit node to fail")
		}
		if status := eng.Status(); status.BlockDirectBypass || status.ExitNoFallback || status.ExitNode != "" {
			t.Fatalf("expected zero partial mutation in Status, got %+v", status)
		}
		reloaded, err := state.LoadOrCreate(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg := reloaded.Get(); cfg.BlockDirectBypass || cfg.ExitNoFallback || cfg.ExitNode != "" {
			t.Fatalf("expected zero partial mutation on disk, got exit=%q block=%v noFallback=%v",
				cfg.ExitNode, cfg.BlockDirectBypass, cfg.ExitNoFallback)
		}
	})
}

func TestExitNoFallbackThreeTierRollbackOnSystemFailure(t *testing.T) {
	yes := true

	setup := func(t *testing.T) (string, *Engine, *recordingSystemTUN) {
		t.Helper()
		statePath := filepath.Join(t.TempDir(), "state.json")
		st, err := state.LoadOrCreate(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Update(func(c *state.ConfigState) {
			c.WantRunning = true
			c.ExitNode = "exit-gw"
			c.BlockDirectBypass = false
			c.ExitNoFallback = false
		}); err != nil {
			t.Fatal(err)
		}
		baseDev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU)}
		condDev := &conditionalFailSystemTUN{
			recordingSystemTUN: baseDev,
			failOn: func(plan tun.RoutePlan) error {
				if plan.ExitNoFallback {
					return errors.New("os firewall rejected kill-switch")
				}
				return nil
			},
		}
		eng, err := New(Options{State: st, TUN: condDev})
		if err != nil {
			t.Fatal(err)
		}
		eng.systemDNS = &failingSystemDNS{}
		eng.mu.Lock()
		eng.running = true
		eng.mu.Unlock()
		if err := eng.applyNetMap(testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{}), false); err != nil {
			t.Fatalf("initial applyNetMap: %v", err)
		}
		return statePath, eng, baseDev
	}

	verifyRolledBack := func(t *testing.T, statePath string, eng *Engine, baseDev *recordingSystemTUN) {
		t.Helper()
		status := eng.Status()
		if status.ExitNode != "exit-gw" || status.BlockDirectBypass || status.ExitNoFallback {
			t.Fatalf("expected rollback to (false, false) on exit-gw in Status, got exit=%q block=%v noFallback=%v",
				status.ExitNode, status.BlockDirectBypass, status.ExitNoFallback)
		}
		reloaded, err := state.LoadOrCreate(statePath)
		if err != nil {
			t.Fatal(err)
		}
		cfg := reloaded.Get()
		if cfg.ExitNode != "exit-gw" || cfg.BlockDirectBypass || cfg.ExitNoFallback {
			t.Fatalf("expected rollback to (false, false) on disk, got exit=%q block=%v noFallback=%v",
				cfg.ExitNode, cfg.BlockDirectBypass, cfg.ExitNoFallback)
		}
		lastPlan := lastRecordedPlan(t, baseDev)
		if !lastPlan.Exit || lastPlan.BlockDirectBypass || lastPlan.ExitNoFallback {
			t.Fatalf("expected OS route plan to roll back to (false, false), got %+v", lastPlan)
		}
	}

	t.Run("SetExitNodeConfig", func(t *testing.T) {
		statePath, eng, baseDev := setup(t)
		defer eng.Close()

		if err := eng.SetExitNodeConfig("exit-gw", nil, &yes, &yes, nil); err == nil {
			t.Fatal("expected SetExitNodeConfig(false,false -> true,true) to fail when OS firewall rejects kill-switch")
		}
		verifyRolledBack(t, statePath, eng, baseDev)
	})

	t.Run("UpdateRuntimeConfig", func(t *testing.T) {
		statePath, eng, baseDev := setup(t)
		defer eng.Close()

		if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
			BlockDirectBypass: &yes,
			ExitNoFallback:    &yes,
		}); err == nil {
			t.Fatal("expected UpdateRuntimeConfig(false,false -> true,true) to fail when OS firewall rejects kill-switch")
		}
		verifyRolledBack(t, statePath, eng, baseDev)
	})
}

func TestExitNoFallbackClearPersistsAcrossDaemonRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	eng1, _, dev1 := newExitNoFallbackTestEngineAt(t, statePath, "exit-gw", true, true)
	if err := eng1.stateMgr.Update(func(c *state.ConfigState) {
		c.ServerURL = "https://center.example"
	}); err != nil {
		t.Fatal(err)
	}

	// Verify strict mode is armed initially.
	if p := lastRecordedPlan(t, dev1); !p.Exit || !p.BlockDirectBypass || !p.ExitNoFallback {
		t.Fatalf("expected strict plan before clear, got %+v", p)
	}

	// Clear exit node: must immediately disarm kill-switch and persist ExitNoFallback=false.
	if err := eng1.SetExitNodeConfig("", nil, nil, nil, nil); err != nil {
		t.Fatalf("SetExitNodeConfig(direct) failed: %v", err)
	}
	if p := lastRecordedPlan(t, dev1); p.Exit || p.ExitNoFallback || p.PreserveKillSwitch {
		t.Fatalf("expected immediate kill-switch disarm on clear, got %+v", p)
	}

	// Stop/close the first daemon instance; Close() must NOT preserve kill-switch.
	if err := eng1.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	if p := lastRecordedPlan(t, dev1); p.PreserveKillSwitch || p.ExitNoFallback || p.Exit {
		t.Fatalf("expected Close() after clear to not preserve kill-switch, got %+v", p)
	}

	// Simulate daemon restart: reload state.json from disk and build a brand-new Engine.
	reloaded, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatalf("reload state after restart: %v", err)
	}
	if cfg := reloaded.Get(); cfg.ExitNode != "" || cfg.ExitNoFallback {
		t.Fatalf("expected cleared exit and ExitNoFallback=false after reload, got exit=%q noFallback=%v",
			cfg.ExitNode, cfg.ExitNoFallback)
	}

	dev2 := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU)}
	eng2, err := New(Options{State: reloaded, TUN: dev2})
	if err != nil {
		t.Fatalf("New() after restart failed: %v", err)
	}
	eng2.systemDNS = &failingSystemDNS{}

	if status := eng2.Status(); status.ExitNode != "" || status.ExitNoFallback {
		t.Fatalf("expected ExitNoFallback=false on restarted engine before reconnect, got %+v", status)
	}
	if p := lastRecordedPlan(t, dev2); p.Exit || p.ExitNoFallback || p.PreserveKillSwitch {
		t.Fatalf("expected restarted engine New() not to re-arm kill-switch, got %+v", p)
	}

	// Simulate reconnect and NetMap delivery after restart.
	eng2.mu.Lock()
	eng2.running = true
	eng2.mu.Unlock()
	if err := eng2.applyNetMap(testExitNetMap(reloaded.Get().NodeKey.Public(), types.Overlay{}), false); err != nil {
		t.Fatalf("restarted applyNetMap failed: %v", err)
	}
	if status := eng2.Status(); status.ExitNode != "" || status.ExitNoFallback {
		t.Fatalf("expected ExitNoFallback=false after restart reconnect, got %+v", status)
	}
	if err := eng2.Close(); err != nil {
		t.Fatalf("restarted Close() failed: %v", err)
	}

	dev2.mu.Lock()
	defer dev2.mu.Unlock()
	for i, plan := range dev2.plans {
		if plan.Exit || plan.ExitNoFallback || plan.PreserveKillSwitch {
			t.Fatalf("restarted engine plan[%d] unexpectedly re-armed exit/kill-switch: %+v", i, plan)
		}
	}
}

func TestExitNoFallbackDisarmSucceedsUnderOverlayConflict(t *testing.T) {
	yes, no := true, false
	ov := types.Overlay{
		IPv4Pool: types.DefaultPrivateIPv4Pool,
		IPv6Pool: netip.MustParsePrefix("fd12:3456:789a:bcde::/64"),
	}
	conflictPrefix := netip.MustParsePrefix("fd12:3456:789a:bcde::/64")

	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ExitNode = "exit-gw"
		c.BlockDirectBypass = true
		c.ExitNoFallback = true
	}); err != nil {
		t.Fatal(err)
	}
	sysDev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU)}
	eng, err := New(Options{State: st, TUN: sysDev})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.systemDNS = &failingSystemDNS{}
	eng.ownerTrust = &owner.Trust{Overlay: ov}
	eng.setOverlay(ov)
	eng.mu.Lock()
	eng.running = true
	eng.mu.Unlock()

	eng.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		return &underlay.Snapshot{
			Routes:      []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			OtherRoutes: []underlay.Route{{Prefix: conflictPrefix, Interface: 3}},
		}, nil
	})
	if _, err := eng.underlay.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	nm := testExitNetMap(st.Get().NodeKey.Public(), ov)
	if err := eng.applyNetMap(nm, false); !errors.Is(err, errOverlayConflict) {
		t.Fatalf("expected initial overlay conflict error, got %v", err)
	}

	// 1. UpdateRuntimeConfig disarming ExitNoFallback must NOT be blocked by unrelated errOverlayConflict.
	if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
		BlockDirectBypass: &yes,
		ExitNoFallback:    &no,
	}); err != nil {
		t.Fatalf("UpdateRuntimeConfig disarm under overlay conflict failed: %v", err)
	}
	status := eng.Status()
	if status.ExitNoFallback || !status.BlockDirectBypass || status.ExitNode != "exit-gw" {
		t.Fatalf("expected ExitNoFallback=false, BlockDirectBypass=true on exit-gw, got %+v", status)
	}
	if !strings.Contains(status.NetworkError, errOverlayConflict.Error()) {
		t.Fatalf("expected overlay conflict still surfaced in NetworkError, got %q", status.NetworkError)
	}
	if p := lastRecordedPlan(t, sysDev); !p.Exit || !p.BlockDirectBypass || p.ExitNoFallback {
		t.Fatalf("expected disarmed runtime plan under overlay conflict, got %+v", p)
	}

	// 2. Re-arm state directly to strict and verify SetExitNodeConfig disarm also succeeds under overlay conflict.
	if err := st.Update(func(c *state.ConfigState) {
		c.BlockDirectBypass = true
		c.ExitNoFallback = true
	}); err != nil {
		t.Fatal(err)
	}
	if err := eng.SetExitNodeConfig("exit-gw", nil, &no, &no, nil); err != nil {
		t.Fatalf("SetExitNodeConfig disarm under overlay conflict failed: %v", err)
	}
	status = eng.Status()
	if status.ExitNoFallback || status.BlockDirectBypass || status.ExitNode != "exit-gw" {
		t.Fatalf("expected (false, false) on exit-gw after SetExitNodeConfig disarm, got %+v", status)
	}

	// 3. A real SyncNetwork failure alongside errOverlayConflict MUST still fail and roll back!
	if err := st.Update(func(c *state.ConfigState) {
		c.BlockDirectBypass = true
		c.ExitNoFallback = true
	}); err != nil {
		t.Fatal(err)
	}
	sysDev.mu.Lock()
	sysDev.syncErr = errors.New("firewall apply failed")
	sysDev.mu.Unlock()
	if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
		BlockDirectBypass: &no,
		ExitNoFallback:    &no,
	}); err == nil {
		t.Fatal("expected real SyncNetwork error alongside overlay conflict to fail")
	}
	if cfg := st.Get(); !cfg.BlockDirectBypass || !cfg.ExitNoFallback {
		t.Fatalf("expected rollback to (true, true) when real SyncNetwork error occurred, got block=%v noFallback=%v",
			cfg.BlockDirectBypass, cfg.ExitNoFallback)
	}
	sysDev.mu.Lock()
	sysDev.syncErr = nil
	sysDev.mu.Unlock()
}
