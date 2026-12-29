package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestIPv6OverlayRoutesWithdrawAndRecoverOnConflict(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	dev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU)}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.systemDNS = &failingSystemDNS{}
	overlay := types.Overlay{IPv4Pool: types.DefaultPrivateIPv4Pool, IPv6Pool: netip.MustParsePrefix("fd12:3456:789a:bcde::/64")}
	e.setOverlay(overlay)
	self := overlay.IPv6Pool.Addr().Next()
	peerRoute := netip.PrefixFrom(self.Next(), 128)
	nm := types.NetMap{Overlay: overlay, Self: types.PeerNode{ID: 1, IPv6: self}, Peers: []types.PeerNode{{ID: 2, IPv6: peerRoute.Addr()}}}
	for _, conflict := range []netip.Prefix{{}, peerRoute, netip.MustParsePrefix("fd00::/8"), {}} {
		e.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
			s := &underlay.Snapshot{Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("::/0"), Interface: 2}}}
			if conflict.IsValid() {
				s.OtherRoutes = []underlay.Route{{Prefix: conflict, Interface: 3}}
			}
			return s, nil
		})
		if _, err := e.underlay.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		err := e.syncNetworkLocked(nm, nil)
		last := dev.plans[len(dev.plans)-1]
		if conflict.IsValid() {
			if !errors.Is(err, errOverlayConflict) || dev.v6.IsValid() || len(last.Prefixes) != 0 {
				t.Fatalf("route %v: addr=%v routes=%v err=%v", conflict, dev.v6, last.Prefixes, err)
			}
		} else if err != nil || dev.v6 != netip.PrefixFrom(self, 128) || !slices.Contains(last.Prefixes, peerRoute) || slices.Contains(last.Prefixes, overlay.IPv6Pool) {
			t.Fatalf("uncontested: addr=%v routes=%v err=%v", dev.v6, last.Prefixes, err)
		}
	}
}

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
	if err := st.Update(func(c *state.ConfigState) {
		c.ServerURL = "https://203.0.113.9:15662"
	}); err != nil {
		t.Fatal(err)
	}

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
	centerBypass := sysDev.plans[len(sysDev.plans)-1].ExitBypass
	sysDev.mu.Unlock()

	if len(centerBypass) != 1 || centerBypass[0] != netip.MustParsePrefix("203.0.113.9/32") || len(st.Get().ExitBypass) != 0 {
		t.Fatalf("center must be a runtime-only direct route, got %v", centerBypass)
	}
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

type competingSystemTUN struct{ *recordingSystemTUN }

func (*competingSystemTUN) PreflightExit(bool) error { return errors.New("another TUN owns routing") }

func TestSavedExitConflictBeforeCapture(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.ExitNode, c.WantRunning, c.ServerURL = "gw", true, "http://127.0.0.1"
	}); err != nil {
		t.Fatal(err)
	}
	dev := &competingSystemTUN{&recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("test", tun.DefaultMTU)}}
	eng, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	resolver := &failingSystemDNS{}
	eng.systemDNS = resolver
	eng.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		return &underlay.Snapshot{}, nil
	})
	if err := eng.prepareSystemNetworkForUp(0, true, false); err == nil ||
		len(dev.plans) != 0 || resolver.enabled || eng.underlay.Active() || st.Get().ExitNode != "gw" {
		t.Fatalf("conflict should defer saved exit without touching host networking: %v", err)
	}
	if err := st.Update(func(c *state.ConfigState) { c.ExitNoFallback = true }); err != nil {
		t.Fatal(err)
	}
	if err := eng.prepareSystemNetworkForUp(0, true, false); err != nil || !dev.lastExit || !resolver.enabled {
		t.Fatalf("strict recovery must restore protection even on conflict: %v", err)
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
	if st := eng.Status(); st.NetworkError != "" || st.NetworkWarning == "" {
		t.Fatalf("expected NetworkWarning set and NetworkError empty, got err=%q warn=%q", st.NetworkError, st.NetworkWarning)
	}
}

func TestUpAndSetExitNodeSucceedWithDegradedFallbackGuardAndRollbackOnHardError(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var exitKey1, exitKey2 types.PublicKey
	exitKey1[0] = 0x11
	exitKey2[0] = 0x22

	selfKey := st.Get().NodeKey.Public()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/node/register":
			resp := types.RegisterResponse{
				NodeToken: "test-node-token",
				NetMap: types.NetMap{
					Revision: 1,
					Self: types.PeerNode{
						ID:      1,
						Name:    "node-self",
						NodeKey: selfKey,
						IPv4:    netip.MustParseAddr("100.64.0.2"),
						Online:  true,
					},
					Peers: []types.PeerNode{
						{
							ID:             2,
							Name:           "exit-gw-1",
							NodeKey:        exitKey1,
							IPv4:           netip.MustParseAddr("100.64.0.10"),
							Online:         true,
							ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
						},
						{
							ID:             3,
							Name:           "exit-gw-2",
							NodeKey:        exitKey2,
							IPv4:           netip.MustParseAddr("100.64.0.11"),
							Online:         true,
							ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sysDev := &recordingSystemTUN{
		MemoryDevice: tun.NewMemoryDevice("acktier-up-test", tun.DefaultMTU),
		syncErr: &tun.DNSGuardDegradedError{
			Cause:             errors.New("wfp unavailable"),
			AllowsUnderlayDNS: false,
		},
	}
	dnsStub := &failingSystemDNS{}
	eng, err := New(Options{
		State:             st,
		TUN:               sysDev,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.systemDNS = dnsStub
	eng.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		return &underlay.Snapshot{
			Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			DNS:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}, nil
	})

	// 1. Full Up() with a selected exit node under verified fallback DNS guard MUST succeed!
	if _, err := eng.Up(context.Background(), UpRequest{
		ServerURL: srv.URL,
		ExitNode:  "exit-gw-1",
	}); err != nil {
		t.Fatalf("Up() failed under degraded fallback DNS guard: %v", err)
	}
	status := eng.Status()
	if !status.ExitSystemRoutes || status.ExitNode != "exit-gw-1" {
		t.Fatalf("unexpected exit status after Up(): routes=%v exit=%q", status.ExitSystemRoutes, status.ExitNode)
	}
	if status.NetworkError != "" {
		t.Fatalf("expected NetworkError empty under verified fallback guard, got %q", status.NetworkError)
	}
	if !strings.Contains(status.NetworkWarning, "wfp unavailable") {
		t.Fatalf("expected degraded warning surfaced in NetworkWarning, got %q", status.NetworkWarning)
	}

	// 2. Manual SetExitNodeOptions() switch under fallback DNS guard MUST succeed and NOT roll back!
	allowLAN := true
	if err := eng.SetExitNodeOptions("exit-gw-2", &allowLAN); err != nil {
		t.Fatalf("SetExitNodeOptions failed under degraded fallback DNS guard: %v", err)
	}
	status = eng.Status()
	if status.ExitNode != "exit-gw-2" || !status.AllowLANAccess || status.NetworkError != "" || status.NetworkWarning == "" {
		t.Fatalf("unexpected status after SetExitNodeOptions: exit=%q lan=%v err=%q warn=%q",
			status.ExitNode, status.AllowLANAccess, status.NetworkError, status.NetworkWarning)
	}

	// 3. Hard DNS init error during SetExitNodeOptions() MUST fail and roll back to exit-gw-2!
	dnsStub.mu.Lock()
	dnsStub.enableErr = errors.New("system DNS daemon down")
	dnsStub.mu.Unlock()
	if err := eng.SetExitNodeOptions("exit-gw-1", nil); err == nil {
		t.Fatal("expected SetExitNodeOptions to fail on hard system DNS error")
	}
	if got := eng.Status().ExitNode; got != "exit-gw-2" {
		t.Fatalf("expected SetExitNodeOptions rollback to exit-gw-2, got %q", got)
	}
	enable := true
	if err := eng.UpdateRuntimeConfig(context.Background(), RuntimeConfigUpdate{
		BlockDirectBypass: &enable, ExitNoFallback: &enable,
	}); err == nil {
		t.Fatal("runtime update reported success after the system rejected the new policy")
	}
	reloaded, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, status := reloaded.Get(), eng.Status(); cfg.BlockDirectBypass || cfg.ExitNoFallback ||
		status.BlockDirectBypass || status.ExitNoFallback {
		t.Fatal("failed runtime guard update survived in status or on disk")
	}

	// 4. Primary guard recovery clears both NetworkError and NetworkWarning.
	dnsStub.mu.Lock()
	dnsStub.enableErr = nil
	dnsStub.mu.Unlock()
	sysDev.mu.Lock()
	sysDev.syncErr = nil
	sysDev.mu.Unlock()
	if err := eng.SetExitNodeOptions("exit-gw-1", nil); err != nil {
		t.Fatalf("SetExitNodeOptions after primary recovery failed: %v", err)
	}
	status = eng.Status()
	if status.ExitNode != "exit-gw-1" || status.NetworkError != "" || status.NetworkWarning != "" {
		t.Fatalf("expected clean status after primary guard recovery, got exit=%q err=%q warn=%q",
			status.ExitNode, status.NetworkError, status.NetworkWarning)
	}
}

func TestUpWithDomainCenterUnderLinuxDegradedFallbackAndPeriodicGuardVerify(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ExitNode = "exit-gw-domain"
	}); err != nil {
		t.Fatal(err)
	}
	var exitKey types.PublicKey
	exitKey[0] = 0x33
	selfKey := st.Get().NodeKey.Public()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/node/register" {
			resp := types.RegisterResponse{
				NodeToken: "domain-node-token",
				NetMap: types.NetMap{
					Revision: 1,
					Self: types.PeerNode{
						ID:      1,
						Name:    "node-linux",
						NodeKey: selfKey,
						IPv4:    netip.MustParseAddr("100.64.0.9"),
						Online:  true,
					},
					Peers: []types.PeerNode{{
						ID:             2,
						Name:           "exit-gw-domain",
						NodeKey:        exitKey,
						IPv4:           netip.MustParseAddr("100.64.0.20"),
						Online:         true,
						ApprovedRoutes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
					}},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// Route domain control.example.test to our local httptest server while still
	// exercising the real hostNeedsUnderlayDNS("control.example.test") == true path.
	domainClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = "http"
			cloned.URL.Host = strings.TrimPrefix(srv.URL, "http://")
			return http.DefaultTransport.RoundTrip(cloned)
		}),
	}

	sysDev := &recordingSystemTUN{
		MemoryDevice: tun.NewMemoryDevice("acktier-dom-test", tun.DefaultMTU),
		syncErr: &tun.DNSGuardDegradedError{
			Cause:             errors.Join(errors.New("nft probe failed"), errors.New("nft install failed")),
			AllowsUnderlayDNS: true,
		},
	}
	dnsStub := &failingSystemDNS{}
	eng, err := New(Options{
		State:             st,
		TUN:               sysDev,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.httpClient = domainClient
	eng.systemDNS = dnsStub
	eng.guardVerifyInterval = 30 * time.Millisecond
	eng.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		return &underlay.Snapshot{
			Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			DNS:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}, nil
	})

	// Full Up() using a domain center URL succeeds when degraded fallback allows underlay DNS.
	if _, err := eng.Up(context.Background(), UpRequest{
		ServerURL: "https://control.example.test",
	}); err != nil {
		t.Fatalf("Up() with domain center failed under AllowsUnderlayDNS fallback: %v", err)
	}
	status := eng.Status()
	if !status.ExitSystemRoutes || status.NetworkError != "" || !strings.Contains(status.NetworkWarning, "nft probe failed") {
		t.Fatalf("unexpected status after domain Up(): routes=%v err=%q warn=%q",
			status.ExitSystemRoutes, status.NetworkError, status.NetworkWarning)
	}

	// Verify periodic guard verification runs even without any NIC/route changes
	// (recovering if a host firewall reload wiped the guard).
	sysDev.mu.Lock()
	beforeSyncs := len(sysDev.plans)
	sysDev.syncErr = nil // Simulate primary guard becoming available on periodic re-check.
	sysDev.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sysDev.mu.Lock()
		nowSyncs := len(sysDev.plans)
		sysDev.mu.Unlock()
		if nowSyncs > beforeSyncs && eng.Status().NetworkWarning == "" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("periodic exit guard verification did not run without NIC changes (before=%d, warn=%q)",
		beforeSyncs, eng.Status().NetworkWarning)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
