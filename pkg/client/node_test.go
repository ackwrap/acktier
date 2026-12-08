package client

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
)

func TestNewNodeRefusesMemoryFallbackWhenSavedExitNodeActive(t *testing.T) {
	origCreate := createOSDevice
	t.Cleanup(func() { createOSDevice = origCreate })
	createOSDevice = func(string, int) (tun.Device, error) {
		return nil, errors.New("os tun unavailable")
	}

	// With a saved exit node, TUNAuto must fail closed instead of silently
	// falling back to a memory TUN that cannot capture host traffic.
	statePath := filepath.Join(t.TempDir(), "exit-state.json")
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.ExitNode = "gw-exit"
	}); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultNodeConfig(statePath)
	cfg.TUNMode = TUNAuto
	cfg.UDPListenAddr = ""
	cfg.TCPListenAddr = ""
	cfg.HY2ListenAddr = ""
	cfg.AnyTLSListenAddr = ""
	cfg.EnableUPnP = false
	cfg.EnableLANDiscovery = false
	if _, err := NewNode(cfg); err == nil || !strings.Contains(err.Error(), "refusing fallback to memory TUN") {
		t.Fatalf("expected fail-closed TUN fallback refusal, got %v", err)
	}

	// Without a saved exit node, TUNAuto still falls back to memory TUN.
	noExitState := filepath.Join(t.TempDir(), "normal-state.json")
	cfg2 := DefaultNodeConfig(noExitState)
	cfg2.TUNMode = TUNAuto
	cfg2.UDPListenAddr = ""
	cfg2.TCPListenAddr = ""
	cfg2.HY2ListenAddr = ""
	cfg2.AnyTLSListenAddr = ""
	cfg2.EnableUPnP = false
	cfg2.EnableLANDiscovery = false
	node, err := NewNode(cfg2)
	if err != nil {
		t.Fatalf("expected TUNAuto fallback without saved exit node to succeed, got %v", err)
	}
	_ = node.Close()
}

func TestDaemonClientApplyExitNodeOptionsPreservesAndClears(t *testing.T) {
	cfg := DefaultNodeConfig(filepath.Join(t.TempDir(), "client-state.json"))
	cfg.TUNMode = TUNMemory
	cfg.UDPListenAddr = ""
	cfg.TCPListenAddr = ""
	cfg.HY2ListenAddr = ""
	cfg.AnyTLSListenAddr = ""
	cfg.EnableUPnP = false
	cfg.EnableLANDiscovery = false
	node, err := NewNode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()

	srv := httptest.NewServer(node.LocalAPIHandler())
	defer srv.Close()

	dc := NewDaemonClient(srv.URL, srv.Client())
	dc.SetToken(node.LocalAPIToken())

	if err := dc.ApplyExitNodeOptions(context.Background(), ExitNodeRequest{
		KeepExitNode:      true,
		ExitBypass:        []string{"223.5.5.5"},
		ExitBypassDomains: []string{"*.bilibili.com", ".cn"},
		ExitBypassDNS:     []string{"223.5.5.5", "119.29.29.29"},
	}); err != nil {
		t.Fatalf("ApplyExitNodeOptions set: %v", err)
	}

	st, err := dc.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.ExitBypass) != 1 || len(st.ExitBypassDomains) != 2 || len(st.ExitBypassDNS) != 2 {
		t.Fatalf("Status mismatch after set: %+v", st)
	}

	// Omitted (nil) slices preserve saved state; empty non-nil []string{} clears ONLY ExitBypassDomains.
	if err := dc.ApplyExitNodeOptions(context.Background(), ExitNodeRequest{
		KeepExitNode:      true,
		ExitBypassDomains: []string{},
	}); err != nil {
		t.Fatalf("ApplyExitNodeOptions partial clear: %v", err)
	}
	st, err = dc.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.ExitBypassDomains) != 0 || len(st.ExitBypass) != 1 || len(st.ExitBypassDNS) != 2 {
		t.Fatalf("Status mismatch after partial clear: %+v", st)
	}
}

type clientRecordingSystemTUN struct {
	*tun.MemoryDevice
	mu    sync.Mutex
	plans []tun.RoutePlan
}

func (d *clientRecordingSystemTUN) ConfigureAddresses(_, _ netip.Prefix) error { return nil }

func (d *clientRecordingSystemTUN) SyncRoutes(desired []netip.Prefix) error {
	return d.SyncNetwork(tun.RoutePlan{Prefixes: desired})
}

func (d *clientRecordingSystemTUN) SyncNetwork(plan tun.RoutePlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.plans = append(d.plans, plan)
	return nil
}

func TestNewNodeInitialExitOptionsPreservesArmedExitNoFallback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "restart-state.json")
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ServerURL = "https://center.example:8443"
		c.ExitNode = "exit-gw"
		c.BlockDirectBypass = true
		c.ExitNoFallback = true
	}); err != nil {
		t.Fatal(err)
	}

	sysDev := &clientRecordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-sys0", tun.DefaultMTU)}
	cfg := DefaultNodeConfig(statePath)
	cfg.TUNMode = TUNCustom
	cfg.CustomTUN = sysDev
	cfg.UDPListenAddr = ""
	cfg.TCPListenAddr = ""
	cfg.HY2ListenAddr = ""
	cfg.AnyTLSListenAddr = ""
	cfg.EnableUPnP = false
	cfg.EnableLANDiscovery = false
	cfg.InitialExitOptions = &ExitNodeOptions{
		KeepTarget:    true,
		BypassDomains: []string{"*.baidu.com"},
		BypassDNS:     []string{"223.5.5.5"},
	}

	node, err := NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	sysDev.mu.Lock()
	startupPlans := len(sysDev.plans)
	sysDev.mu.Unlock()
	if startupPlans != 0 {
		t.Fatalf("expected 0 SyncNetwork calls during NewNode with armed ExitNoFallback, got %d", startupPlans)
	}
	got := node.Status()
	if got.ExitNode != "exit-gw" || !got.BlockDirectBypass || !got.ExitNoFallback || !slices.Equal(got.ExitBypassDomains, []string{"baidu.com"}) {
		t.Fatalf("unexpected node status after NewNode: %+v", got)
	}
	_ = node.Close()
}
