package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLocalRouteConflictKeepsMapStreamAliveAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, err := state.LoadOrCreate("")
		if err != nil {
			t.Fatal(err)
		}
		selfKey := st.Get().NodeKey.Public()
		var peerKey types.PublicKey
		peerKey[0] = 0x2a

		dev := &recordingSystemTUN{
			MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU),
			addrErr:      errOverlayConflict,
		}

		var streamRequests atomic.Int32
		var keepalivesSent atomic.Int32
		var discoverCalls atomic.Int32

		rt := controlRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			streamRequests.Add(1)
			pr, pw := io.Pipe()
			go func() {
				defer pw.Close()
				enc := json.NewEncoder(pw)
				nm := types.NetMap{
					Revision: 7,
					Self: types.PeerNode{
						ID:      1,
						Name:    "self",
						NodeKey: selfKey,
						IPv4:    netip.MustParseAddr("100.64.0.2"),
						Online:  true,
					},
					Peers: []types.PeerNode{{
						ID:      2,
						Name:    "peer",
						NodeKey: peerKey,
						IPv4:    netip.MustParseAddr("100.64.0.3"),
						Online:  true,
					}},
				}
				if err := enc.Encode(types.MapStreamEvent{Type: "netmap", NetMap: &nm}); err != nil {
					return
				}
				ticker := time.NewTicker(20 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-req.Context().Done():
						return
					case <-ticker.C:
						if err := enc.Encode(types.MapStreamEvent{Type: "keepalive", Revision: 7}); err != nil {
							return
						}
						keepalivesSent.Add(1)
					}
				}
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       pr,
			}, nil
		})

		e, err := New(Options{
			State:      st,
			TUN:        dev,
			HTTPClient: &http.Client{Transport: rt},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		e.systemDNS = &failingSystemDNS{}
		e.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
			discoverCalls.Add(1)
			return &underlay.Snapshot{
				Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			}, nil
		})

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.controlCtx = ctx
		e.mu.Lock()
		e.running = true
		e.mu.Unlock()

		go e.watchExitDNSGuard(ctx)
		go e.mapStreamLoop(ctx, "http://center.invalid", "test-token")

		synctest.Wait()
		if got := streamRequests.Load(); got != 1 {
			t.Fatalf("initial stream requests = %d, want 1", got)
		}
		status := e.Status()
		if !strings.Contains(status.NetworkError, errOverlayConflict.Error()) {
			t.Fatalf("expected NetworkError to contain %q, got %q", errOverlayConflict.Error(), status.NetworkError)
		}
		if !e.isRunning() || status.Revision != 7 {
			t.Fatalf("expected authorized map rev 7 despite local conflict, got running=%v rev=%d", e.isRunning(), status.Revision)
		}

		// Hold conflict for >65 seconds: keepalives arrive every 20s on the SAME stream with zero reconnects.
		time.Sleep(65 * time.Second)
		synctest.Wait()

		if got := streamRequests.Load(); got != 1 {
			t.Fatalf("stream reconnected during 65s local conflict: got %d requests, want 1", got)
		}
		if got := keepalivesSent.Load(); got < 3 {
			t.Fatalf("expected >=3 keepalives over 65s on open stream, got %d", got)
		}
		if got := discoverCalls.Load(); got < 3 {
			t.Fatalf("expected periodic local recovery to refresh underlay while NetworkError is set, got %d refreshes", got)
		}
		if status = e.Status(); !strings.Contains(status.NetworkError, errOverlayConflict.Error()) {
			t.Fatalf("expected conflict error to remain surfaced while unresolved, got %q", status.NetworkError)
		}
		dev.mu.Lock()
		stillUnconfigured := !dev.v4.IsValid()
		dev.mu.Unlock()
		if !stillUnconfigured {
			t.Fatal("expected TUN address/routes to remain withheld while conflict is active")
		}

		// Clear the local device conflict; periodic local retry should recover WITHOUT reconnecting the map stream.
		dev.mu.Lock()
		dev.addrErr = nil
		dev.mu.Unlock()

		time.Sleep(20 * time.Second)
		synctest.Wait()

		if status = e.Status(); status.NetworkError != "" {
			t.Fatalf("expected NetworkError cleared after local recovery, got %q", status.NetworkError)
		}
		if got := streamRequests.Load(); got != 1 {
			t.Fatalf("local recovery reconnected map stream: got %d requests, want 1", got)
		}
		dev.mu.Lock()
		gotV4 := dev.v4
		var lastPrefixes []netip.Prefix
		if len(dev.plans) > 0 {
			lastPrefixes = slices.Clone(dev.plans[len(dev.plans)-1].Prefixes)
		}
		dev.mu.Unlock()
		wantV4 := netip.MustParsePrefix("100.64.0.2/32")
		wantPeer := netip.MustParsePrefix("100.64.0.3/32")
		if gotV4 != wantV4 {
			t.Fatalf("recovered TUN IPv4 = %v, want %v", gotV4, wantV4)
		}
		if !slices.Contains(lastPrefixes, wantPeer) {
			t.Fatalf("recovered routes %v missing peer route %v", lastPrefixes, wantPeer)
		}

		cancel()
		synctest.Wait()
	})
}

func TestRevocationTakesEffectImmediatelyDuringLocalConflict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		st, err := state.LoadOrCreate(filepath.Join(dir, "node.json"))
		if err != nil {
			t.Fatal(err)
		}
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		trust := owner.NewTrust(pub, 1)
		trustFile := filepath.Join(dir, "trust.json")
		raw, err := json.Marshal(trust)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(trustFile, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		dev := &recordingSystemTUN{
			MemoryDevice: tun.NewMemoryDevice("acktier-test", tun.DefaultMTU),
			addrErr:      errOverlayConflict,
		}

		events := make(chan types.MapStreamEvent, 4)
		var streamRequests atomic.Int32
		rt := controlRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			streamRequests.Add(1)
			pr, pw := io.Pipe()
			go func() {
				defer pw.Close()
				enc := json.NewEncoder(pw)
				for {
					select {
					case <-req.Context().Done():
						return
					case ev := <-events:
						if err := enc.Encode(ev); err != nil {
							return
						}
					}
				}
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       pr,
			}, nil
		})

		e, err := New(Options{
			State:          st,
			TUN:            dev,
			HTTPClient:     &http.Client{Transport: rt},
			OwnerTrustFile: trustFile,
			RequireOwner:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		e.systemDNS = &failingSystemDNS{}
		e.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
			return &underlay.Snapshot{
				Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			}, nil
		})

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.controlCtx = ctx
		e.mu.Lock()
		e.running = true
		e.mu.Unlock()

		go e.mapStreamLoop(ctx, "http://center.invalid", "test-token")

		now := time.Now()
		snap := owner.Snapshot{
			Version:      1,
			ExpiresAt:    now.Add(time.Hour),
			Overlay:      trust.Overlay,
			PacketFilter: []types.FilterRule{owner.DenyAll()},
			Members: []owner.Member{{
				ID:      42,
				NodeKey: st.Get().NodeKey.Public(),
				Name:    "self",
				IPv4:    netip.MustParseAddr("100.64.0.5"),
			}},
		}
		env, err := owner.Sign(snap, key, now)
		if err != nil {
			t.Fatal(err)
		}
		nm := types.NetMap{
			OwnerNetworkID:     trust.NetworkID(),
			Revision:           10,
			OwnerAuthorization: &env,
		}
		events <- types.MapStreamEvent{Type: "netmap", NetMap: &nm}
		synctest.Wait()

		if got := streamRequests.Load(); got != 1 {
			t.Fatalf("stream requests = %d, want 1", got)
		}
		if !e.isRunning() {
			t.Fatal("expected initial signed map to activate session despite local conflict")
		}
		if errMsg := e.Status().NetworkError; !strings.Contains(errMsg, errOverlayConflict.Error()) {
			t.Fatalf("expected active NetworkError with conflict, got %q", errMsg)
		}

		// Deliver a signed revocation/withdrawal on the open stream while NetworkError is active.
		revokedSnap := snap
		revokedSnap.Version = 2
		revokedSnap.Members = nil
		revokedEnv, err := owner.Sign(revokedSnap, key, now)
		if err != nil {
			t.Fatal(err)
		}
		revokedMap := types.NetMap{
			OwnerNetworkID:     trust.NetworkID(),
			Revision:           11,
			OwnerAuthorization: &revokedEnv,
		}
		events <- types.MapStreamEvent{Type: "netmap", NetMap: &revokedMap}
		synctest.Wait()

		if e.isRunning() {
			t.Fatal("expected signed revocation to suspend authorization immediately during local conflict")
		}
		if status := e.Status(); status.NetworkAuthorized || status.Revision != 0 {
			t.Fatalf("expected cleared authorization after revocation, got authorized=%v rev=%d", status.NetworkAuthorized, status.Revision)
		}
		if got := streamRequests.Load(); got != 1 {
			t.Fatalf("expected revocation delivered on same open stream, got %d requests", got)
		}

		cancel()
		synctest.Wait()
	})
}

func TestMapStreamBackoffJitterAndRetryAfter(t *testing.T) {
	t.Run("ExponentialBackoffCap60sAndJitter", func(t *testing.T) {
		seen := make(map[time.Duration]struct{})
		for range 100 {
			got := defaultMapRetryJitter(10 * time.Second)
			if got < 7500*time.Millisecond || got > 10*time.Second {
				t.Fatalf("defaultMapRetryJitter(10s) = %v, want in [7.5s, 10s]", got)
			}
			seen[got] = struct{}{}
		}
		if len(seen) < 2 {
			t.Fatalf("expected randomized jitter values, only saw %d unique value(s)", len(seen))
		}
		capSeen := make(map[time.Duration]struct{})
		for range 64 {
			got := defaultMapRetryJitter(mapStreamMaxBackoff)
			if got <= 0 || got > mapStreamMaxBackoff {
				t.Fatalf("defaultMapRetryJitter(60s) = %v, want in (0, 60s]", got)
			}
			capSeen[got] = struct{}{}
		}
		if len(capSeen) < 2 {
			t.Fatalf("expected randomized jitter at 60s cap, only saw %d unique value(s)", len(capSeen))
		}

		synctest.Test(t, func(t *testing.T) {
			st, err := state.LoadOrCreate("")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var attempts []time.Time
			rt := controlRoundTripFunc(func(*http.Request) (*http.Response, error) {
				attempts = append(attempts, time.Now())
				if len(attempts) == 12 {
					cancel()
				}
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			})

			e, err := New(Options{
				State:      st,
				TUN:        tun.NewMemoryDevice("test", 0),
				HTTPClient: &http.Client{Transport: rt},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			e.controlCtx = ctx
			e.mu.Lock()
			e.running = true
			e.mu.Unlock()

			e.mapStreamLoop(ctx, "http://center.invalid", "test-token")

			if len(attempts) != 12 {
				t.Fatalf("got %d attempts, want 12", len(attempts))
			}
			expectedBase := []time.Duration{
				300 * time.Millisecond,
				600 * time.Millisecond,
				1200 * time.Millisecond,
				2400 * time.Millisecond,
				4800 * time.Millisecond,
				9600 * time.Millisecond,
				19200 * time.Millisecond,
				38400 * time.Millisecond,
				60 * time.Second,
				60 * time.Second,
				60 * time.Second,
			}
			for i, base := range expectedBase {
				got := attempts[i+1].Sub(attempts[i])
				minWait := base - base/4
				if got < minWait || got > base {
					t.Errorf("retry %d waited %v, want within [%v, %v]", i+1, got, minWait, base)
				}
			}
		})
	})

	t.Run("RetryAfter429And503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			st, err := state.LoadOrCreate("")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var attempts []time.Time
			rt := controlRoundTripFunc(func(*http.Request) (*http.Response, error) {
				attempts = append(attempts, time.Now())
				h := make(http.Header)
				status := http.StatusTooManyRequests
				switch len(attempts) {
				case 1:
					h.Set("Retry-After", "45")
				case 2:
					status = http.StatusServiceUnavailable
					h.Set("Retry-After", time.Now().Add(10*time.Minute).UTC().Format(http.TimeFormat))
				case 3:
					h.Set("Retry-After", "600")
				case 4:
					cancel()
				}
				return &http.Response{
					StatusCode: status,
					Header:     h,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			})

			e, err := New(Options{
				State:      st,
				TUN:        tun.NewMemoryDevice("test", 0),
				HTTPClient: &http.Client{Transport: rt},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			e.controlCtx = ctx
			e.mu.Lock()
			e.running = true
			e.mu.Unlock()
			deadline := time.Now().Add(time.Hour)
			e.controlUntil.Store(&deadline)

			e.mapStreamLoop(ctx, "http://center.invalid", "test-token")

			if len(attempts) != 4 {
				t.Fatalf("got %d attempts, want 4", len(attempts))
			}
			if got := attempts[1].Sub(attempts[0]); got < 45*time.Second {
				t.Errorf("429 Retry-After=45 waited %v, want >= 45s", got)
			}
			if got := attempts[2].Sub(attempts[1]); got < 10*time.Minute-time.Second {
				t.Errorf("503 HTTP-date Retry-After(+10m) waited %v, want >= 9m59s", got)
			}
			if got := attempts[3].Sub(attempts[2]); got < 10*time.Minute {
				t.Errorf("429 Retry-After=600 waited %v, want >= 10m0s", got)
			}
			if !e.isRunning() {
				t.Error("429/503 responses must not invalidate control lease")
			}
		})
	})
}

func TestPolicyRouteConflictDoesNotCancelMapStream(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	dev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("policy-route-tun", tun.DefaultMTU)}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.systemDNS = &failingSystemDNS{}
	ctx := t.Context()
	e.controlCtx = ctx
	o := types.Overlay{IPv4Pool: types.DefaultPrivateIPv4Pool, IPv6Pool: netip.MustParsePrefix("fd12:3456::/64")}
	e.setOverlay(o)
	e.netMap = types.NetMap{Self: types.PeerNode{ID: 1, IPv6: o.IPv6Pool.Addr().Next()}, Overlay: o, Revision: 1}
	conflict := false
	var discoveryErr error
	gateway := netip.MustParseAddr("2001:db8::1")
	e.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		if discoveryErr != nil {
			return nil, discoveryErr
		}
		s := &underlay.Snapshot{Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("::/0"), Interface: 2, Gateway: gateway}}}
		if conflict {
			s.OtherRoutes = []underlay.Route{{Prefix: o.IPv6Pool, Interface: 3, Table: "177"}}
		}
		return s, nil
	})
	if _, err := e.underlay.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.syncNetworkLocked(e.netMap, nil); err != nil {
		t.Fatal(err)
	}
	cancels := 0
	e.mapStreamCancel = func() { cancels++ }
	for _, present := range []bool{true, false} {
		conflict = present
		e.refreshSystemNetwork(ctx, false, false)
		if got := strings.Contains(e.Status().NetworkError, errOverlayConflict.Error()); got != present {
			t.Fatalf("policy route present=%v, networkError=%q", present, e.Status().NetworkError)
		}
	}
	if cancels != 0 {
		t.Errorf("policy-only route change cancelled map stream %d times, want 0", cancels)
	}
	// The guard ticks before the next route notification while recovering.
	conflict = true
	e.refreshSystemNetwork(ctx, false, false)
	conflict = false
	discoveryErr = errors.New("route discovery unavailable")
	e.verifyExitNetwork(ctx)
	if got := e.Status().NetworkError; !strings.Contains(got, discoveryErr.Error()) || cancels != 0 {
		t.Fatalf("failed discovery: networkError=%q cancels=%d", got, cancels)
	}
	discoveryErr = nil
	gateway = netip.MustParseAddr("2001:db8::2")
	e.verifyExitNetwork(ctx)
	e.refreshSystemNetwork(ctx, false, false)
	if got := e.Status().NetworkError; got != "" || cancels != 1 {
		t.Fatalf("same-interface gateway switch: networkError=%q cancels=%d, want one reconnect", got, cancels)
	}
}

func TestSlowRouteDiscoveryDoesNotBlockControlLease(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	dev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("slow-discovery", tun.DefaultMTU)}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.systemDNS = &failingSystemDNS{}
	ctx := t.Context()
	e.controlCtx = ctx
	e.running = true
	e.netMap.Revision = 7
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)
	started, release := make(chan struct{}), make(chan struct{})
	e.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		close(started)
		<-release
		return &underlay.Snapshot{}, nil
	})
	refreshDone := make(chan struct{})
	go func() {
		e.refreshSystemNetwork(ctx, false, false)
		close(refreshDone)
	}()
	<-started
	controlDone := make(chan bool, 1)
	go func() {
		accepted := e.acceptControlEvent(ctx, types.MapStreamEvent{Type: "keepalive", Revision: 7})
		e.invalidateControlLease(ctx, false)
		controlDone <- accepted && e.controlUntil.Load() == nil
	}()
	select {
	case ok := <-controlDone:
		if !ok {
			t.Error("control lease was not renewed and then invalidated")
		}
	case <-time.After(time.Second):
		t.Error("route discovery blocked control lease processing")
	}
	close(release)
	<-refreshDone
}

func TestExitRouteMonitorUsesFreshDiscoveryOnce(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) { c.ExitNode = "gateway" }); err != nil {
		t.Fatal(err)
	}
	dev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("monitor-exit", tun.DefaultMTU)}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.systemDNS = &failingSystemDNS{}
	e.controlCtx = t.Context()
	calls := 0
	e.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		calls++
		return &underlay.Snapshot{Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}}}, nil
	})
	e.refreshSystemNetwork(e.controlCtx, false, false)
	if status := e.Status(); calls != 1 || !status.ExitSystemRoutes || status.NetworkError != "" {
		t.Fatalf("discoveries=%d, exit capture=%v, network error=%q", calls, status.ExitSystemRoutes, status.NetworkError)
	}
}
