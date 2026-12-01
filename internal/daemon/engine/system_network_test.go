package engine

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

type recordingSystemTUN struct {
	*tun.MemoryDevice

	mu         sync.Mutex
	plans      []tun.RoutePlan
	lastExit   bool
	v4, v6     netip.Prefix
	addrErr    error
	syncErr    error
	clearCalls int
}

func (d *recordingSystemTUN) ConfigureAddresses(v4, v6 netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addrErr != nil {
		return d.addrErr
	}
	d.v4, d.v6 = v4, v6
	return nil
}

func (d *recordingSystemTUN) SyncRoutes(desired []netip.Prefix) error {
	d.mu.Lock()
	d.clearCalls++
	d.mu.Unlock()
	return d.SyncNetwork(tun.RoutePlan{Prefixes: desired})
}

func (d *recordingSystemTUN) SyncNetwork(plan tun.RoutePlan) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.plans = append(d.plans, plan)
	d.lastExit = plan.Exit
	return d.syncErr
}

type failingSystemDNS struct {
	mu           sync.Mutex
	enableErr    error
	enabled      bool
	disableCalls int
	resolver     netip.Addr
}

func (d *failingSystemDNS) SetResolver(ip netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.resolver = ip
}

func (d *failingSystemDNS) Enable(string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.enableErr != nil {
		return d.enableErr
	}
	d.enabled = true
	return nil
}

func (d *failingSystemDNS) Disable() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enabled = false
	d.disableCalls++
	return nil
}

func (d *failingSystemDNS) Refresh() error { return nil }

func TestRestoreExitNodeKeepsFailClosedBlockWhenDNSInitFails(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.ExitNode = "gw-exit"
	}); err != nil {
		t.Fatal(err)
	}

	sysDev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU)}
	dnsStub := &failingSystemDNS{enableErr: errors.New("dns service unavailable")}
	eng, err := New(Options{
		State: st,
		TUN:   sysDev,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.systemDNS = dnsStub

	// Restore selected exit node while system DNS initialization fails.
	sysDev.mu.Lock()
	sysDev.clearCalls = 0
	sysDev.mu.Unlock()
	eng.sessionMu.Lock()
	err = eng.syncNetworkLocked(types.NetMap{}, nil)
	eng.sessionMu.Unlock()
	if err == nil {
		t.Fatal("expected DNS initialization error")
	}

	sysDev.mu.Lock()
	exitCapturedOnDev := sysDev.lastExit
	clearCalls := sysDev.clearCalls
	sysDev.mu.Unlock()

	if !exitCapturedOnDev {
		t.Fatal("default exit capture routes were torn down after DNS init failure, risking physical NIC leak")
	}
	if clearCalls != 0 {
		t.Fatalf("SyncRoutes rollback should not be called on restore DNS failure; got %d calls", clearCalls)
	}
	status := eng.Status()
	if !status.ExitSystemRoutes {
		t.Fatal("expected ExitSystemRoutes=true while fail-closed capture remains active")
	}
	if status.NetworkError == "" {
		t.Fatal("expected DNS failure to be surfaced in NetworkError")
	}

	// Once DNS recovers, the next sync clears NetworkError while keeping capture active.
	dnsStub.mu.Lock()
	dnsStub.enableErr = nil
	dnsStub.mu.Unlock()

	eng.sessionMu.Lock()
	err = eng.syncNetworkLocked(types.NetMap{}, nil)
	eng.sessionMu.Unlock()
	if err != nil {
		t.Fatalf("expected recovery sync to succeed, got %v", err)
	}
	if status = eng.Status(); !status.ExitSystemRoutes || status.NetworkError != "" {
		t.Fatalf("unexpected status after DNS recovery: routes=%v err=%q", status.ExitSystemRoutes, status.NetworkError)
	}

	// Explicit user disable clears the fail-closed capture routes.
	if err := eng.SetExitNode("none"); err != nil {
		t.Fatalf("SetExitNode(none): %v", err)
	}
	sysDev.mu.Lock()
	exitCapturedOnDev = sysDev.lastExit
	sysDev.mu.Unlock()
	if exitCapturedOnDev {
		t.Fatal("expected default capture routes to be cleared when user disables exit node")
	}
}

func TestRestoreExitNodeInstallsCaptureAndDNSDespiteAddressAndGuardErrors(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.ExitNode = "gw-exit"
		c.AllowLANAccess = true
	}); err != nil {
		t.Fatal(err)
	}

	sysDev := &recordingSystemTUN{
		MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU),
		addrErr:      errors.New("transient interface address failure"),
		syncErr:      errors.New("dns guard failed after installing routes"),
	}
	dnsStub := &failingSystemDNS{}
	eng, err := New(Options{State: st, TUN: sysDev})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.systemDNS = dnsStub

	eng.sessionMu.Lock()
	err = eng.syncNetworkLocked(types.NetMap{}, nil)
	eng.sessionMu.Unlock()
	if err == nil {
		t.Fatal("expected joined address + sync error")
	}

	sysDev.mu.Lock()
	captured := sysDev.lastExit
	sysDev.mu.Unlock()
	if !captured {
		t.Fatal("expected SyncNetwork(Exit=true) to still be called when ConfigureAddresses fails")
	}
	dnsStub.mu.Lock()
	dnsEnabled := dnsStub.enabled
	dnsStub.mu.Unlock()
	if !dnsEnabled {
		t.Fatal("expected systemDNS.Enable to still be called when SyncNetwork reports a DNS guard error")
	}
}

func TestPrepareForUpRetriesPhysicalDiscoveryAndAllowsDegradedFallback(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.ExitNode = "gw-exit"
	}); err != nil {
		t.Fatal(err)
	}

	sysDev := &recordingSystemTUN{
		MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU),
		syncErr: &tun.DNSGuardDegradedError{
			Cause:             errors.New("nft unavailable"),
			AllowsUnderlayDNS: true,
		},
	}
	dnsStub := &failingSystemDNS{}
	eng, err := New(Options{State: st, TUN: sysDev})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.systemDNS = dnsStub

	var discoverCalls atomic.Int32
	eng.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		if discoverCalls.Add(1) == 1 {
			return nil, errors.New("physical NIC still initializing")
		}
		return &underlay.Snapshot{
			Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			DNS:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}, nil
	})

	// Attempt 1: physical discovery fails while routes + degraded fallback succeed.
	// Must fail prepareSystemNetworkForUp for a domain center because physical DNS is missing.
	if err := eng.prepareSystemNetworkForUp(0, true, true); err == nil {
		t.Fatal("expected prepareSystemNetworkForUp to fail when physical discovery failed")
	}
	if discoverCalls.Load() != 1 {
		t.Fatalf("discoverCalls = %d, want 1", discoverCalls.Load())
	}

	// Attempt 2: even though exitCaptured=true and underlay.Active()=true, missing physical
	// snapshot MUST trigger Refresh retry; once recovered, degraded fallback with
	// AllowsUnderlayDNS=true allows domain registration to proceed safely.
	if err := eng.prepareSystemNetworkForUp(0, true, true); err != nil {
		t.Fatalf("expected second prepareSystemNetworkForUp to recover physical discovery and allow degraded fallback, got %v", err)
	}
	if discoverCalls.Load() < 2 {
		t.Fatalf("expected physical discovery retry on second attempt, calls=%d", discoverCalls.Load())
	}
	if eng.underlay.Snapshot() == nil || len(eng.underlay.Snapshot().DNS) == 0 {
		t.Fatal("expected physical DNS servers to be populated after discovery recovery")
	}

	// If fallback does NOT allow underlay DNS (e.g. Windows Firewall fallback),
	// domain registration must be blocked while IP-literal registration is allowed.
	sysDev.mu.Lock()
	sysDev.syncErr = &tun.DNSGuardDegradedError{
		Cause:             errors.New("wfp unavailable"),
		AllowsUnderlayDNS: false,
	}
	sysDev.mu.Unlock()
	if err := eng.prepareSystemNetworkForUp(0, true, true); err == nil {
		t.Fatal("expected domain registration to be rejected when fallback blocks underlay DNS")
	}
	if err := eng.prepareSystemNetworkForUp(0, true, false); err != nil {
		t.Fatalf("expected IP-literal registration to proceed under fallback DNS guard, got %v", err)
	}
}
