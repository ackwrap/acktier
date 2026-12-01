package client

import (
	"errors"
	"path/filepath"
	"strings"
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
