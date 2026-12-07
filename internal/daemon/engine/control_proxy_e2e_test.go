package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestControlProxyHotFailoverAndColdBootRecovery(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("ctrl-proxy-e2e", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := control.NewServer(control.Config{}, st)
	// This test compresses 4 lifecycle stream connects (initial, hot failover,
	// cold boot, and direct recovery) for the same node into ~3 seconds.
	srv.SetMapStreamRateLimit(8, time.Second)
	handler := srv.Handler()
	var relaySockets, receivedViaRelay sync.Map
	var ccsAuth atomic.Value
	var shortMap atomic.Pointer[[]byte]
	var directMapEOFs atomic.Int32
	var rejectDirectHeartbeat, directReportsRelay, relayReportsDirect atomic.Bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == ccsAuth.Load() {
			_, viaRelay := relaySockets.Load(r.RemoteAddr)
			if viaRelay {
				receivedViaRelay.Store(r.URL.Path, true)
			}
			switch r.URL.Path {
			case "/api/v1/node/map/stream":
				if raw := shortMap.Load(); !viaRelay && raw != nil {
					directMapEOFs.Add(1)
					_, _ = w.Write(*raw) // Valid, authenticated snapshot followed by EOF.
					return
				}
			case "/api/v1/node/heartbeat":
				raw, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(raw))
				var hb types.HeartbeatRequest
				if err := json.Unmarshal(raw, &hb); err != nil {
					t.Error(err)
				}
				if !viaRelay && hb.ControlMapPath == "relay" && hb.ControlViaRelay == "cn2rak" {
					directReportsRelay.Store(true)
				}
				if viaRelay && hb.ControlMapPath == "direct" && hb.ControlViaRelay == "" {
					relayReportsDirect.Store(true)
				}
				if !viaRelay && rejectDirectHeartbeat.Load() {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()
	caFile := filepath.Join(t.TempDir(), "center.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	startNode := func(name, statePath string, canRelay bool, blockDirect *atomic.Bool) *Engine {
		t.Helper()
		mgr, err := state.LoadOrCreate(statePath)
		if err != nil {
			t.Fatal(err)
		}
		udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var dialer net.Dialer
		opts := Options{
			State:     mgr,
			TUN:       tun.NewMemoryDevice(name, tun.DefaultMTU),
			UDPConn:   udpConn,
			TLSCAFile: caFile,
		}
		if canRelay {
			opts.ControlDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err == nil {
					relaySockets.Store(conn.LocalAddr().String(), true)
				}
				return conn, err
			}
		}
		if blockDirect != nil {
			opts.ControlDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if blockDirect.Load() {
					return nil, errors.New("simulated GFW blackhole to control server")
				}
				return dialer.DialContext(ctx, network, addr)
			}
		}
		eng, err := New(opts)
		if err != nil {
			_ = udpConn.Close()
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		mode := types.RelayModeOff
		if canRelay {
			mode = types.RelayModeOn
		}
		if _, err := eng.Up(ctx, UpRequest{
			ServerURL: ts.URL,
			AuthKey:   pak.Key,
			Hostname:  name,
			RelayMode: mode,
			CanRelay:  canRelay,
		}); err != nil {
			_ = eng.Close()
			t.Fatalf("Up(%s): %v", name, err)
		}
		return eng
	}

	tmpDir := t.TempDir()
	relayState := filepath.Join(tmpDir, "cn2rak.json")
	ccsState := filepath.Join(tmpDir, "ccs.json")

	cn2rak := startNode("cn2rak", relayState, true, nil)
	defer cn2rak.Close()

	var blockCCS atomic.Bool
	ccs := startNode("ccs", ccsState, false, &blockCCS)
	defer ccs.Close()

	// Wait until ccs verifies a direct UDP path to cn2rak and caches cn2rak in ControlRelays.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st := ccs.Status()
		var directOK bool
		for _, p := range st.Peers {
			if p.Name == "cn2rak" && p.ActivePath == "direct-udp" {
				directOK = true
			}
		}
		if directOK && st.ControlMapPath == "direct" && len(ccs.stateMgr.Get().ControlRelays) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(ccs.stateMgr.Get().ControlRelays) == 0 {
		_ = ccs.Close()
		t.Fatal("expected ccs to cache cn2rak in ControlRelays")
	}

	// Phase 1: direct TCP, TLS, heartbeat and HTTP 200 all work. Only the
	// authenticated map response keeps ending immediately after its snapshot.
	token := ccs.stateMgr.TokenForServer(ts.URL)
	ccsAuth.Store("Bearer " + token)
	ccs.mu.RLock()
	cancelStream := ccs.mapStreamCancel
	raw, err := json.Marshal(types.MapStreamEvent{Type: "netmap", NetMap: &ccs.netMap})
	ccs.mu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	shortMap.Store(&raw)
	if cancelStream != nil {
		cancelStream()
	}

	// Trigger a topology update on the control server (register a 3rd dummy node) and verify
	// ccs reconnects its map stream THROUGH cn2rak and receives the new peer!
	third := startNode("peer-3", filepath.Join(tmpDir, "peer3.json"), false, nil)
	defer third.Close()

	hotDeadline := time.Now().Add(10 * time.Second)
	var sawPeer3ViaRelay bool
	for time.Now().Before(hotDeadline) {
		st := ccs.Status()
		if st.ControlViaRelay == "cn2rak" {
			for _, p := range st.Peers {
				if p.Name == "peer-3" {
					sawPeer3ViaRelay = true
					break
				}
			}
		}
		if sawPeer3ViaRelay {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawPeer3ViaRelay {
		st := ccs.Status()
		_ = ccs.Close()
		t.Fatalf("hot failover failed: ControlViaRelay=%q peers=%d", st.ControlViaRelay, len(st.Peers))
	}
	ccs.sendHeartbeatOnce(t.Context(), ts.URL, token)
	if directMapEOFs.Load() != 2 || !directReportsRelay.Load() {
		t.Fatalf("direct short streams=%d; direct heartbeat reported cn2rak=%v", directMapEOFs.Load(), directReportsRelay.Load())
	}

	// Phase 2: Cold-boot recovery — shut down ccs completely while direct dial stays blocked,
	// then boot a brand-new Engine instance from ccsState; it MUST register via cached cn2rak!
	shortMap.Store(nil)
	blockCCS.Store(true)
	if err := ccs.Close(); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	if err := ccs.stateMgr.Update(func(s *state.ConfigState) {
		r := &s.ControlRelays[0]
		r.Endpoints = append([]types.Endpoint{{Proto: types.ProtoUDP, Addr: stale.LocalAddr().String()}}, r.Endpoints...)
	}); err != nil {
		t.Fatal(err)
	}

	ccsRebooted := startNode("ccs", ccsState, false, &blockCCS)
	defer ccsRebooted.Close()

	rebootStatus := ccsRebooted.Status()
	if !rebootStatus.NetworkAuthorized || len(rebootStatus.Peers) < 2 {
		t.Fatalf("cold boot did not receive full NetMap: authorized=%v peers=%d", rebootStatus.NetworkAuthorized, len(rebootStatus.Peers))
	}

	// Phase 3: Post-cold-boot map stream stays alive via cn2rak while direct stays blocked.
	fourth := startNode("peer-4", filepath.Join(tmpDir, "peer4.json"), false, nil)
	defer fourth.Close()

	streamDeadline := time.Now().Add(10 * time.Second)
	var sawPeer4 bool
	for time.Now().Before(streamDeadline) {
		st := ccsRebooted.Status()
		if st.ControlViaRelay == "cn2rak" {
			for _, p := range st.Peers {
				if p.Name == "peer-4" {
					sawPeer4 = true
					break
				}
			}
		}
		if sawPeer4 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawPeer4 {
		st := ccsRebooted.Status()
		t.Fatalf("post-cold-boot map stream did not receive peer-4 via cn2rak: ControlViaRelay=%q peers=%d", st.ControlViaRelay, len(st.Peers))
	}
	ccsRebooted.sendHeartbeatOnce(t.Context(), ts.URL, ccsRebooted.stateMgr.TokenForServer(ts.URL))
	for _, path := range []string{"/api/v1/node/register", "/api/v1/node/heartbeat", "/api/v1/node/map/stream"} {
		if _, ok := receivedViaRelay.Load(path); !ok {
			t.Fatalf("center never received authenticated ccs request %s from a cn2rak socket", path)
		}
	}

	// Phase 4: Direct recovery — unblock direct control path, expire relay preference,
	// bounce map stream, and verify automatic recovery to direct control plane.
	blockCCS.Store(false)
	ccsRebooted.ctrlMu.Lock()
	ccsRebooted.controlConnectionStatus.health.stream.preferUntil = time.Time{}
	ccsRebooted.ctrlMu.Unlock()
	ccsRebooted.mu.RLock()
	cancelRebootStream := ccsRebooted.mapStreamCancel
	ccsRebooted.mu.RUnlock()
	if cancelRebootStream != nil {
		cancelRebootStream()
	}

	recoverDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(recoverDeadline) {
		if st := ccsRebooted.Status(); st.ControlMapPath == "direct" && st.ControlViaRelay == "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if path := ccsRebooted.currentControlMapPath(); path.kind() != "direct" {
		t.Fatalf("expected direct map stream after recovery, got %+v", path)
	}
	// Short requests can independently need cn2rak while NetMap stays direct.
	rejectDirectHeartbeat.Store(true)
	for i := 0; i < 3; i++ {
		ccsRebooted.sendHeartbeatOnce(t.Context(), ts.URL, ccsRebooted.stateMgr.TokenForServer(ts.URL))
	}
	if !relayReportsDirect.Load() || ccsRebooted.Status().ControlMapPath != "direct" {
		t.Fatal("heartbeat did not report the direct NetMap path from its cn2rak socket")
	}
}

func TestControlRelayCacheIsScopedAndClearedOnWithdrawal(t *testing.T) {
	mgr, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	relayKey := types.PublicKey{9}
	if err := mgr.Update(func(s *state.ConfigState) {
		s.ServerURL = "https://old.example.test"
		s.ControlRelays = []state.ControlRelayEntry{{NodeKey: relayKey, Name: "previous relay"}}
	}); err != nil {
		t.Fatal(err)
	}
	directErr := errors.New("direct unreachable")
	e, err := New(Options{State: mgr, TUN: tun.NewMemoryDevice("cache-test", 1280),
		ControlDial: func(context.Context, string, string) (net.Conn, error) { return nil, directErr },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://new.example.test/api/v1/node/register", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.httpClient.Do(req); !errors.Is(err, directErr) {
		t.Fatalf("foreign center dial = %v, want direct failure", err)
	}
	if e.hasControlBootstrap() {
		t.Fatal("attempt to contact new center activated old relay")
	}
	e.cacheControlRelays(types.NetMap{Self: types.PeerNode{ID: 1}})
	if len(mgr.Get().ControlRelays) != 0 {
		t.Fatal("withdrawn relay survived the new authorized map")
	}
}
