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
