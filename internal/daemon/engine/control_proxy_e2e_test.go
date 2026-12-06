package engine

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"path/filepath"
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
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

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
			State:   mgr,
			TUN:     tun.NewMemoryDevice(name, tun.DefaultMTU),
			UDPConn: udpConn,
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
		if directOK && len(ccs.stateMgr.Get().ControlRelays) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(ccs.stateMgr.Get().ControlRelays) == 0 {
		_ = ccs.Close()
		t.Fatal("expected ccs to cache cn2rak in ControlRelays")
	}

	// Phase 1: Hot failover — block ccs direct access to Control Server and drop its map stream.
	blockCCS.Store(true)
	ccs.mu.RLock()
	cancelStream := ccs.mapStreamCancel
	ccs.mu.RUnlock()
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

	// Phase 2: Cold-boot recovery — shut down ccs completely while direct dial stays blocked,
	// then boot a brand-new Engine instance from ccsState; it MUST register via cached cn2rak!
	if err := ccs.Close(); err != nil {
		t.Fatal(err)
	}

	ccsRebooted := startNode("ccs", ccsState, false, &blockCCS)
	defer ccsRebooted.Close()

	rebootStatus := ccsRebooted.Status()
	if rebootStatus.ControlViaRelay != "cn2rak" {
		t.Fatalf("cold boot expected ControlViaRelay=cn2rak, got %q", rebootStatus.ControlViaRelay)
	}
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

	// Phase 4: Direct recovery — unblock direct control path, expire relay preference,
	// bounce map stream, and verify automatic recovery to direct control plane.
	blockCCS.Store(false)
	ccsRebooted.ctrlMu.Lock()
	ccsRebooted.preferControlRelayUntil = time.Time{}
	ccsRebooted.ctrlMu.Unlock()
	ccsRebooted.mu.RLock()
	cancelRebootStream := ccsRebooted.mapStreamCancel
	ccsRebooted.mu.RUnlock()
	if cancelRebootStream != nil {
		cancelRebootStream()
	}

	recoverDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(recoverDeadline) {
		if ccsRebooted.Status().ControlViaRelay == "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected direct recovery, still ControlViaRelay=%q", ccsRebooted.Status().ControlViaRelay)
}
