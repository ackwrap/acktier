package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestUpdateRuntimeConfigAppliesLiveAndSyncsMetadata(t *testing.T) {
	var synced []types.RegisterRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/node/register" {
			http.NotFound(w, r)
			return
		}
		var req types.RegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		synced = append(synced, req)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(s *state.ConfigState) {
		s.ServerURL = srv.URL
		s.Hostname = "old-name"
		s.NodeTokens[state.NormalizeServerOrigin(srv.URL)] = "tok-test"
	}); err != nil {
		t.Fatal(err)
	}

	eng, err := New(Options{
		State:           st,
		TUN:             tun.NewMemoryDevice("mem0", 1280),
		ControlLeaseTTL: 2 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	eng.sessionMu.Lock()
	eng.controlCtx = ctx
	eng.sessionMu.Unlock()
	eng.mu.Lock()
	eng.running = true
	eng.mu.Unlock()

	host := "新设备名"
	mode := types.RelayModeOn
	mbps := 42.5
	ttl := "6h"
	upnpOff := false
	lanOn := true
	routes := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}

	if err := eng.UpdateRuntimeConfig(t.Context(), RuntimeConfigUpdate{
		Hostname:           &host,
		AdvertisedRoutes:   &routes,
		RelayMode:          &mode,
		MaxRelayMbps:       &mbps,
		ControlLeaseTTL:    &ttl,
		EnableUPnP:         &upnpOff,
		EnableLANDiscovery: &lanOn,
	}); err != nil {
		t.Fatalf("UpdateRuntimeConfig failed: %v", err)
	}
	if eng.isPortMapEnabled() {
		t.Fatal("expected UPnP port map to be disabled live")
	}
	eng.sessionMu.Lock()
	lanRunning := eng.lanCancel != nil
	eng.sessionMu.Unlock()
	if !lanRunning {
		t.Fatal("expected LAN discovery goroutine to start live")
	}
	lanOff := false
	if err := eng.UpdateRuntimeConfig(t.Context(), RuntimeConfigUpdate{EnableLANDiscovery: &lanOff}); err != nil {
		t.Fatalf("disable LAN discovery live: %v", err)
	}
	eng.sessionMu.Lock()
	lanStopped := eng.lanCancel == nil
	eng.sessionMu.Unlock()
	if !lanStopped {
		t.Fatal("expected LAN discovery goroutine to stop live")
	}

	got := st.Get()
	if got.Hostname != host || got.RelayMode != types.RelayModeOn || !got.CanRelay || got.MaxRelayMbps != mbps {
		t.Fatalf("unexpected persisted runtime config: %+v", got)
	}
	if len(got.AdvertisedRoutes) != 1 || got.AdvertisedRoutes[0] != routes[0] {
		t.Fatalf("unexpected advertised routes: %v", got.AdvertisedRoutes)
	}
	eng.mu.Lock()
	gotTTL := eng.controlLeaseTTL
	stillRunning := eng.running
	eng.mu.Unlock()
	if gotTTL != 6*time.Hour || !stillRunning {
		t.Fatalf("expected ttl=6h and running=true, got ttl=%v running=%v", gotTTL, stillRunning)
	}
	if len(synced) != 1 || synced[0].Hostname != host || !synced[0].CanRelay || len(synced[0].AdvertisedRoutes) != 1 {
		t.Fatalf("expected center metadata sync, got %+v", synced)
	}

	badMode := types.RelayMode("bogus")
	if err := eng.UpdateRuntimeConfig(t.Context(), RuntimeConfigUpdate{RelayMode: &badMode}); err == nil {
		t.Fatal("expected invalid relay mode error")
	}
	badMbps := -1.0
	if err := eng.UpdateRuntimeConfig(t.Context(), RuntimeConfigUpdate{MaxRelayMbps: &badMbps}); err == nil {
		t.Fatal("expected negative maxRelayMbps error")
	}
	badTTL := "30s"
	if err := eng.UpdateRuntimeConfig(t.Context(), RuntimeConfigUpdate{ControlLeaseTTL: &badTTL}); err == nil {
		t.Fatal("expected short controlLeaseTTL error")
	}
}
