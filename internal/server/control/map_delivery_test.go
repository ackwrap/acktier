package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func newRegistrationFixture(t *testing.T) (*Server, types.RegisterRequest) {
	t.Helper()
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{}, st)
	t.Cleanup(func() { srv.Close(); st.Close() })
	key, err := st.CreatePreAuthKey("join", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return srv, types.RegisterRequest{
		MachineKey: types.PublicKey{1}, NodeKey: types.PublicKey{2}, AuthKey: key.Key,
		Hostname: "node", AdvertisedRoutes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
	}
}

func TestRegistrationBroadcastAndRouteWithdrawal(t *testing.T) {
	srv, reg := newRegistrationFixture(t)
	srv.broadcastCoalesce = 0
	var token string
	post := func(path string, body any, minimal bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/node/"+path, bytes.NewReader(raw))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if minimal {
			req.Header.Set("Prefer", "return=minimal")
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != want || (want == http.StatusNoContent && w.Body.Len() != 0) {
			t.Fatalf("%s: status=%d body=%s", path, w.Code, w.Body.String())
		}
		return w
	}
	// Even with the preference, first enrollment must deliver the token and map.
	first := post("register", reg, true, http.StatusOK)
	var response types.RegisterResponse
	if err := json.Unmarshal(first.Body.Bytes(), &response); err != nil || response.NodeToken == "" || response.NetMap.Self.ID == 0 {
		t.Fatalf("initial registration: token/map missing, err=%v", err)
	}
	token = response.NodeToken
	reg.AuthKey = ""
	routes := reg.AdvertisedRoutes
	reg.AdvertisedRoutes = nil // older clients omit this field
	base := srv.revision.Load()
	check := func(wantRevision uint64, wantRoutes []netip.Prefix) {
		t.Helper()
		sn, ok := srv.store.AuthenticateNode(reg.NodeKey, token)
		if !ok || srv.revision.Load() != wantRevision || !slices.Equal(sn.Node.AdvertisedRoutes, wantRoutes) {
			t.Fatalf("revision=%d want=%d; routes=%v want=%v", srv.revision.Load(), wantRevision, sn.Node.AdvertisedRoutes, wantRoutes)
		}
	}
	post("register", reg, false, http.StatusOK)
	post("register", reg, true, http.StatusNoContent)
	check(base, routes)
	reg.AdvertisedRoutes = []netip.Prefix{}
	post("register", reg, true, http.StatusNoContent)
	check(base+1, nil)
	reg.AdvertisedRoutes = routes
	post("register", reg, true, http.StatusNoContent)
	check(base+2, routes)
	hb := types.HeartbeatRequest{NodeKey: reg.NodeKey}
	post("heartbeat", hb, false, http.StatusOK)
	check(base+2, routes)
	hb.AdvertisedRoutes = []netip.Prefix{}
	post("heartbeat", hb, false, http.StatusOK)
	post("heartbeat", hb, false, http.StatusOK)
	check(base+3, nil)

	srv.presence.SetOffline(srv.tenantID, reg.NodeKey, time.Now())
	reg.AdvertisedRoutes = nil
	post("register", reg, false, http.StatusOK)
	check(base+4, nil)
}

func TestStoredNotificationsOnlyBroadcastTopology(t *testing.T) {
	srv, _ := newRegistrationFixture(t)
	srv.broadcastCoalesce = 0
	base := srv.revision.Load()
	for _, kind := range []string{"audit", "inventory", "draft", "key", "password", "delegation", "registration-refresh"} {
		srv.applyStoredTopologyChange(kind)
		if got := srv.revision.Load(); got != base {
			t.Fatalf("%s advanced revision to %d", kind, got)
		}
	}
	for _, kind := range []string{"node", "policy", "owner", "resync", "update"} {
		srv.applyStoredTopologyChange(kind)
		base++
		if got := srv.revision.Load(); got != base {
			t.Fatalf("%s: revision=%d want=%d", kind, got, base)
		}
	}
}

func TestRegistrationConnectivityDampeningAndReplicaNotifications(t *testing.T) {
	ps, err := store.OpenPlatformStore(t.Context(), store.PlatformConfig{Driver: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	srv := NewServer(Config{}, ps.DefaultTenant())
	defer srv.Close()
	replica, reg := newRegistrationFixture(t)
	for _, s := range []*Server{srv, replica} {
		s.SetNodeFlapLimit(time.Minute, 1)
		s.broadcastCoalesce = 0
		s.metricBroadcastCoalesce = time.Hour
	}
	pak, err := srv.store.CreatePreAuthKey("join", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reg.AuthKey = pak.Key
	var token, notification string
	defer ps.SubscribeTenantChanges(func(_, kind string) { notification = kind })()
	register := func() {
		t.Helper()
		raw, err := json.Marshal(reg)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/node/register", bytes.NewReader(raw))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("register: %d %s", w.Code, w.Body)
		}
		var resp types.RegisterResponse
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		token = resp.NodeToken
	}
	register()
	reg.AuthKey = ""
	base := srv.MapTrafficStats().PolicyBroadcasts
	for _, ep := range []string{"203.0.113.1:443", "203.0.113.2:443"} {
		reg.Endpoints = []types.Endpoint{{Proto: types.ProtoUDP, Addr: ep}}
		register()
		srv.applyStoredTopologyChange(notification) // local echo, already handled
		replica.applyStoredTopologyChange(notification)
	}
	for _, s := range []*Server{srv, replica} {
		if got := s.MapTrafficStats().PerNodeTriggers[reg.NodeKey]; got != (NodeBroadcastCounts{Fast: 1, Dampened: 1, Reasons: NodeTriggerReasons{Registration: 2}}) {
			t.Fatalf("registration triggers: %+v", got)
		}
	}
	if srv.MapTrafficStats().PolicyBroadcasts != base {
		t.Fatal("endpoint changes counted as policy")
	}
	reg.Hostname, reg.OS = "renamed", "linux"
	register()
	srv.presence.SetOnline(srv.tenantID, reg.NodeKey, time.Now(), "relay", "relay-a")
	register()
	if got := srv.MapTrafficStats().PerNodeTriggers[reg.NodeKey]; got != (NodeBroadcastCounts{Fast: 1, Dampened: 3, Reasons: NodeTriggerReasons{Registration: 4}}) {
		t.Fatalf("hostname/OS update or clearing stale relay path bypassed dampening: %+v", got)
	}
	before := srv.revision.Load()
	reg.AdvertisedRoutes = []netip.Prefix{}
	register()
	if srv.revision.Load() != before+1 || notification != "node" {
		t.Fatal("route withdrawal incorrectly dampened")
	}
	reg.NodeKey = types.PublicKey{3}
	register()
	if srv.revision.Load() != before+2 || notification != "node" {
		t.Fatal("key replacement incorrectly dampened")
	}
	srv.flapMu.Lock()
	_, timesRetained := srv.nodeFlapTimes[types.PublicKey{2}]
	_, revisionRetained := srv.nodeFlapLastRev[types.PublicKey{2}]
	srv.flapMu.Unlock()
	if timesRetained || revisionRetained {
		t.Fatal("retired registration key still has flap history")
	}
}

func TestDampenedNodeCannotAccelerateAnotherNodesFastWave(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, _ := newRegistrationFixture(t)
		a, b := types.PublicKey{1}, types.PublicKey{2}
		for range 3 {
			srv.triggerConnectivityBroadcast(a, time.Now(), true)
		}
		base := srv.revision.Load()
		srv.triggerConnectivityBroadcast(a, time.Now(), false)
		srv.triggerConnectivityBroadcast(b, time.Now(), false)
		srv.triggerConnectivityBroadcast(a, time.Now(), true)
		if got := srv.revision.Load(); got != base {
			t.Fatalf("slow node advanced revision %d -> %d before the healthy timer fired", base, got)
		}
		srv.triggerConnectivityBroadcast(b, time.Now(), true)
		if srv.revision.Load() != base {
			t.Fatal("a coalesced fast trigger fired its existing timer early")
		}
		time.Sleep(srv.broadcastCoalesce)
		synctest.Wait()
		if srv.revision.Load() != base+1 || srv.MapTrafficStats().PerNodeTriggers[a].Dampened != 2 {
			t.Fatal("expected only the healthy node's scheduled wave and two dampened triggers")
		}
	})
}

func TestKeepaliveWaitsForQueuedRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, reg := newRegistrationFixture(t)
		sn, _, err := srv.store.RegisterNode(reg, "", srv.ipam.Allocate, srv.ipam.Release)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/node/map/stream?nodeKey="+url.QueryEscape(reg.NodeKey.String()), nil)
		req.Header.Set("Authorization", "Bearer "+sn.NodeToken)
		w := httptest.NewRecorder()
		go srv.handleNodeMapStream(w, req)
		synctest.Wait()
		var first types.MapStreamEvent
		if err := json.Unmarshal(w.Body.Bytes(), &first); err != nil || first.NetMap == nil {
			t.Fatalf("initial event: %s", w.Body.String())
		}
		w.Body.Reset()
		next := srv.revision.Add(1) // broadcast is building its snapshot
		time.Sleep(21 * time.Second)
		synctest.Wait()
		if w.Body.Len() != 0 {
			t.Fatalf("sent keepalive before snapshot: %s", w.Body.String())
		}
		nm, _ := srv.buildNetMapFor(sn.Node.ID)
		srv.subscribers[srv.nodeSubscribers[sn.Node.ID]].ch <- nm
		synctest.Wait()
		time.Sleep(20 * time.Second)
		synctest.Wait()
		dec := json.NewDecoder(w.Body)
		var update, keepalive types.MapStreamEvent
		if dec.Decode(&update) != nil || update.NetMap == nil || update.NetMap.Revision != next ||
			dec.Decode(&keepalive) != nil || keepalive.Type != "keepalive" || keepalive.Revision != next {
			t.Fatalf("expected snapshot then keepalive for revision %d; got %+v, %+v", next, update, keepalive)
		}
	})
}
