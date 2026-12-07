package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestSignedMetadataDoesNotBroadcast(t *testing.T) {
	srv, signer, trust, join := setupOwnerControlTest(t, "")
	defer srv.store.Close()
	defer srv.Close()
	srv.broadcastCoalesce = 0
	key := types.PublicKey{2}
	env, err := owner.Sign(owner.Snapshot{
		Version: 1, ExpiresAt: time.Now().Add(time.Hour), Overlay: trust.Overlay,
		Members:      []owner.Member{{ID: 1, Name: "node", NodeKey: key, IPv4: netip.MustParseAddr("10.77.253.10")}},
		PacketFilter: []types.FilterRule{owner.DenyAll()},
	}, signer, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.publishOwner(env); err != nil {
		t.Fatal(err)
	}
	var token string
	post := func(path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/node/"+path, bytes.NewReader(raw))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w
	}
	reg := types.RegisterRequest{MachineKey: types.PublicKey{1}, NodeKey: key, AuthKey: join, OwnerNetworkID: trust.NetworkID(), Hostname: "node"}
	var response types.RegisterResponse
	if err := json.Unmarshal(post("register", reg).Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	token = response.NodeToken
	rev := srv.revision.Load()
	reg.AuthKey = ""
	reg.OS = "some-os"
	reg.TransportPorts = types.TransportPorts{types.ProtoTCP: 444}
	reg.IPv6Support = types.IPv6Unavailable
	reg.AdvertisedRoutes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	post("register", reg)
	hb := types.HeartbeatRequest{NodeKey: key, OwnerNetworkID: reg.OwnerNetworkID, PreferredRelayID: "new-relay",
		TransportPorts: types.TransportPorts{types.ProtoTCP: 555}, AdvertisedRoutes: []netip.Prefix{}}
	post("heartbeat", hb)
	p, ok := srv.presence.Get(srv.tenantID, key)
	n, authed := srv.store.AuthenticateNode(key, token)
	if !ok || !authed || p.PreferredRelayID != "new-relay" || p.TransportPorts[types.ProtoTCP] != 555 ||
		n.Node.OS != reg.OS || len(n.Node.AdvertisedRoutes) != 0 || srv.revision.Load() != rev {
		t.Fatalf("metadata not retained or triggered revision %d -> %d", rev, srv.revision.Load())
	}
	hb.Endpoints = []types.Endpoint{{Proto: types.ProtoTCP, Addr: "192.0.2.1:555"}}
	post("heartbeat", hb)
	if srv.revision.Load() != rev+1 || srv.MapTrafficStats().PerNodeTriggers[key].Reasons.Endpoints != 1 {
		t.Fatal("visible endpoint change not counted and broadcast")
	}
}
