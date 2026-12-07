package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func setupOwnerControlTest(t *testing.T, database string) (*Server, ed25519.PrivateKey, owner.Trust, string) {
	t.Helper()
	st, err := store.NewFileStore(database)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	ov, err := owner.NewOverlay(types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet)
	if err != nil {
		t.Fatal(err)
	}
	trust.Overlay = ov
	if err := st.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{RequireOwner: true}, st)
	return srv, priv, trust, pak.Key
}

func TestPendingNodeDoesNotReceiveLiveTopologyUntilApprovedAndRunningNodeGetsRevocation(t *testing.T) {
	database := filepath.Join(t.TempDir(), "private", "center.sqlite")
	srv, ownerKey, trust, authKey := setupOwnerControlTest(t, database)
	srv.SetMapStreamRateLimit(1, time.Hour)
	defer srv.store.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	register := func(mk, nk types.PublicKey, name, token string, eps []types.Endpoint) types.RegisterResponse {
		t.Helper()
		reqBody := types.RegisterRequest{
			MachineKey:      mk,
			NodeKey:         nk,
			Hostname:        name,
			OwnerNetworkID:  trust.NetworkID(),
			Endpoints:       eps,
			CanRelay:        true,
			MeshSourceRoute: true,
		}
		if token == "" {
			reqBody.AuthKey = authKey
		}
		raw, _ := json.Marshal(reqBody)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/node/register", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("register %s status = %d", name, resp.StatusCode)
		}
		var out types.RegisterResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	publish := func(snap owner.Snapshot) {
		t.Helper()
		env, err := owner.Sign(snap, ownerKey, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.publishOwner(env); err != nil {
			t.Fatalf("publishOwner v%d: %v", snap.Version, err)
		}
	}

	mkA, _ := types.GeneratePrivateKey()
	nkA, _ := types.GeneratePrivateKey()
	mkP, _ := types.GeneratePrivateKey()
	nkP, _ := types.GeneratePrivateKey()

	// Publish v1 approving ONLY node A.
	snap := owner.Snapshot{
		Version:      1,
		ExpiresAt:    time.Now().Add(time.Hour),
		Overlay:      trust.Overlay,
		PacketFilter: []types.FilterRule{owner.DenyAll()},
		Members: []owner.Member{
			{ID: 101, Name: "approved-a", NodeKey: nkA.Public(), IPv4: netip.MustParseAddr("10.77.253.10")},
		},
	}
	publish(snap)

	// Node A registers with real endpoint hints.
	regA := register(mkA.Public(), nkA.Public(), "approved-a", "", []types.Endpoint{{Proto: types.ProtoUDP, Addr: "198.51.100.10:51820"}})
	if regA.NetMap.OwnerAuthorization == nil {
		t.Fatal("approved node A must receive OwnerAuthorization")
	}
	beforeRetry := srv.revision.Load()
	version, err := srv.publishOwner(*regA.NetMap.OwnerAuthorization, store.AuditEntry{Action: "authorization.publish"})
	if err != nil || version != snap.Version || srv.revision.Load() != beforeRetry {
		t.Fatalf("idempotent publication: version=%d revision=%d (was %d), err=%v", version, srv.revision.Load(), beforeRetry, err)
	}

	// Pending node P registers before owner approval: MUST NOT receive OwnerAuthorization or node A's peer hints!
	regP1 := register(mkP.Public(), nkP.Public(), "pending-p", "", nil)
	if regP1.NodeToken == "" || regP1.NetMap.Self.NodeKey != nkP.Public() {
		t.Fatalf("pending registration must return token and Self, got token=%q self=%s", regP1.NodeToken, regP1.NetMap.Self.NodeKey)
	}
	if regP1.NetMap.OwnerAuthorization != nil {
		t.Fatal("pending node MUST NOT receive OwnerAuthorization before approval")
	}
	if len(regP1.NetMap.Peers) != 0 {
		t.Fatalf("pending node MUST NOT receive live peer topology, got %d peers", len(regP1.NetMap.Peers))
	}

	// Approve P in v2 and retry registration with the same identity & saved token.
	snap.Version = 2
	snap.Members = append(snap.Members, owner.Member{
		ID: 102, Name: "approved-p", NodeKey: nkP.Public(), IPv4: netip.MustParseAddr("10.77.253.11"),
	})
	publish(snap)

	regP2 := register(mkP.Public(), nkP.Public(), "pending-p", regP1.NodeToken, nil)
	if regP2.NetMap.OwnerAuthorization == nil || len(regP2.NetMap.Peers) != 1 || regP2.NetMap.Peers[0].NodeKey != nkA.Public() {
		t.Fatalf("approved retry should receive signed snapshot and peer A: auth=%v peers=%+v", regP2.NetMap.OwnerAuthorization != nil, regP2.NetMap.Peers)
	}
	if p := regP2.NetMap.Peers[0]; !p.CanRelay || !p.MeshSourceRoute {
		t.Fatalf("approved retry omitted peer A's relay capabilities: %+v", p)
	}

	// Open P's map stream while approved, then revoke P in v3 -> P's running stream MUST receive signed v3 revocation without peer hints!
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	streamPath := "/api/v1/node/map/stream?nodeKey=" + url.QueryEscape(nkP.Public().String()) + "&ownerNetworkId=" + url.QueryEscape(trust.NetworkID())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+streamPath, nil)
	req.Header.Set("Authorization", "Bearer "+regP2.NodeToken)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approved P stream status = %d", resp.StatusCode)
	}
	dec := json.NewDecoder(resp.Body)
	var ev types.MapStreamEvent
	if err := dec.Decode(&ev); err != nil || ev.NetMap == nil || len(ev.NetMap.Peers) != 1 {
		t.Fatalf("initial stream for approved P invalid: err=%v ev=%+v", err, ev)
	}
	if !ev.NetMap.Peers[0].MeshSourceRoute {
		t.Fatal("approved stream omitted peer A's source-route support")
	}

	// Revoke P in v3.
	snap.Version = 3
	snap.Members = snap.Members[:1]
	publish(snap)

	var revEv types.MapStreamEvent
	if err := dec.Decode(&revEv); err != nil || revEv.NetMap == nil {
		t.Fatalf("running node P did not receive revocation event: err=%v", err)
	}
	if revEv.NetMap.OwnerAuthorization == nil {
		t.Fatal("running node P must receive signed OwnerAuthorization on revocation")
	}
	if len(revEv.NetMap.Peers) != 0 {
		t.Fatalf("revoked node P must not receive live peer hints, got %d", len(revEv.NetMap.Peers))
	}
	verified, err := owner.Verify(trust, *revEv.NetMap.OwnerAuthorization)
	if err != nil || verified.Snapshot.Version != 3 || verified.Contains(nkP.Public()) {
		t.Fatalf("unexpected revocation snapshot: err=%v ver=%d containsP=%v", err, verified.Snapshot.Version, verified.Contains(nkP.Public()))
	}

	// Withdraw another grant while the stream is disconnected, then reopen the
	// center database before the node has received that newer publication.
	cancel()
	resp.Body.Close()
	// The approved stream used the only normal token. Failed priority writes
	// must be retriable, but a delivered withdrawal cannot be replayed without
	// bound during the same rate-limit window.
	reconnectReq := httptest.NewRequest(http.MethodGet, streamPath, nil)
	reconnectReq.Header.Set("Authorization", "Bearer "+regP2.NodeToken)
	failed := &failingFlushRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: io.ErrClosedPipe}
	srv.handleNodeMapStream(failed, reconnectReq)
	priority := httptest.NewRecorder()
	srv.handleNodeMapStream(priority, reconnectReq)
	reader := json.NewDecoder(priority.Body)
	var withdrawal types.MapStreamEvent
	if err := reader.Decode(&withdrawal); err != nil || priority.Code != http.StatusOK ||
		withdrawal.NetMap == nil || withdrawal.NetMap.OwnerAuthorization == nil || len(withdrawal.NetMap.Peers) != 0 {
		t.Fatalf("priority withdrawal: status=%d event=%+v err=%v", priority.Code, withdrawal, err)
	}
	verified, err = owner.Verify(trust, *withdrawal.NetMap.OwnerAuthorization)
	if err != nil || verified.Snapshot.Version != 3 || verified.Contains(nkP.Public()) || reader.Decode(&withdrawal) != io.EOF {
		t.Fatalf("expected a single signed v3 withdrawal, got %v", err)
	}
	replay := httptest.NewRecorder()
	srv.handleNodeMapStream(replay, reconnectReq)
	if replay.Code != http.StatusTooManyRequests || replay.Header().Get("Retry-After") == "" {
		t.Fatalf("repeat withdrawal bypassed admission: %d", replay.Code)
	}
	ts.Close()
	snap.Version = 4
	snap.Members = snap.Members[:2]
	publish(snap)
	snap.Version = 5
	snap.Members = snap.Members[:1]
	publish(snap)
	if err := srv.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.NewFileStore(database)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	restarted := NewServer(Config{RequireOwner: true}, reopened)
	restarted.maxMapStreams = 1 // No pending subscription slots.
	ts = httptest.NewServer(restarted.Handler())
	defer ts.Close()
	req, err = http.NewRequest(http.MethodGet, ts.URL+streamPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+regP2.NodeToken)
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var reconnect types.MapStreamEvent
	if err := json.NewDecoder(resp.Body).Decode(&reconnect); err != nil ||
		reconnect.NetMap == nil || reconnect.NetMap.OwnerAuthorization == nil || len(reconnect.NetMap.Peers) != 0 {
		t.Fatalf("reconnect missing signed withdrawal: status=%d event=%+v err=%v", resp.StatusCode, reconnect, err)
	}
	verified, err = owner.Verify(trust, *reconnect.NetMap.OwnerAuthorization)
	if err != nil || verified.Snapshot.Version != 5 || verified.Contains(nkP.Public()) {
		t.Fatalf("reconnect did not receive the latest signed withdrawal: %v", err)
	}
}

func TestHeartbeatRateLimitCoalescingAndPendingStreamReservation(t *testing.T) {
	srv, ownerKey, trust, authKey := setupOwnerControlTest(t, "")
	srv.maxMapStreams = 4 // Pending limit = 1, leaving 3 slots reserved for approved nodes.
	srv.hbMinInterval = 200 * time.Millisecond
	srv.hbBurst = 3
	srv.hbPersistWindow = time.Minute
	srv.broadcastCoalesce = 40 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	mkA, _ := types.GeneratePrivateKey()
	nkA, _ := types.GeneratePrivateKey()
	mkP1, _ := types.GeneratePrivateKey()
	nkP1, _ := types.GeneratePrivateKey()
	mkP2, _ := types.GeneratePrivateKey()
	nkP2, _ := types.GeneratePrivateKey()

	env, err := owner.Sign(owner.Snapshot{
		Version:      1,
		ExpiresAt:    time.Now().Add(time.Hour),
		Overlay:      trust.Overlay,
		PacketFilter: []types.FilterRule{owner.DenyAll()},
		Members: []owner.Member{
			{ID: 101, Name: "approved-a", NodeKey: nkA.Public(), IPv4: netip.MustParseAddr("10.77.253.10")},
		},
	}, ownerKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.publishOwner(env); err != nil {
		t.Fatal(err)
	}

	reg := func(mk, nk types.PublicKey, name string) string {
		raw, _ := json.Marshal(types.RegisterRequest{
			MachineKey: mk, NodeKey: nk, Hostname: name, AuthKey: authKey, OwnerNetworkID: trust.NetworkID(),
		})
		resp, err := ts.Client().Post(ts.URL+"/api/v1/node/register", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out types.RegisterResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.NodeToken
	}

	tokA := reg(mkA.Public(), nkA.Public(), "approved-a")
	baseBroadcasts := srv.broadcastCount.Load()

	// Pending registrations & heartbeats MUST NOT trigger fleet-wide broadcasts!
	tokP1 := reg(mkP1.Public(), nkP1.Public(), "pending-1")
	tokP2 := reg(mkP2.Public(), nkP2.Public(), "pending-2")

	sendHB := func(nk types.PublicKey, token string, eps []types.Endpoint) int {
		raw, _ := json.Marshal(types.HeartbeatRequest{
			NodeKey: nk, OwnerNetworkID: trust.NetworkID(), Endpoints: eps,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/node/heartbeat", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	if code := sendHB(nkP1.Public(), tokP1, []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.1:1000"}}); code != http.StatusOK {
		t.Fatalf("pending heartbeat status = %d", code)
	}
	time.Sleep(80 * time.Millisecond)
	if got := srv.broadcastCount.Load(); got != baseBroadcasts {
		t.Fatalf("pending node metadata change triggered fleet broadcast: before=%d after=%d", baseBroadcasts, got)
	}

	// Approved node rapid unchanged heartbeats: rate-limited at burst=3, persisted only once!
	epA := []types.Endpoint{{Proto: types.ProtoUDP, Addr: "198.51.100.10:51820"}}
	persistsBefore := srv.hbPersistCount.Load()
	var okCount, limitedCount int
	for i := 0; i < 6; i++ {
		switch code := sendHB(nkA.Public(), tokA, epA); code {
		case http.StatusOK:
			okCount++
		case http.StatusTooManyRequests:
			limitedCount++
		default:
			t.Fatalf("unexpected heartbeat status %d", code)
		}
	}
	if okCount != 3 || limitedCount != 3 {
		t.Fatalf("expected 3 OK + 3 rate-limited (429), got ok=%d limited=%d", okCount, limitedCount)
	}
	if persists := srv.hbPersistCount.Load() - persistsBefore; persists != 1 {
		t.Fatalf("expected coalesced persistence (1 write for 3 identical heartbeats), got %d", persists)
	}

	// Pending stream cap reserves capacity for approved nodes:
	// P1 occupies the sole pending slot -> P2 gets 503 -> Approved A still gets 200!
	openStream := func(ctx context.Context, nk types.PublicKey, token string) *http.Response {
		u := ts.URL + "/api/v1/node/map/stream?nodeKey=" + url.QueryEscape(nk.String()) + "&ownerNetworkId=" + url.QueryEscape(trust.NetworkID())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	rP1 := openStream(ctx1, nkP1.Public(), tokP1)
	defer rP1.Body.Close()
	if rP1.StatusCode != http.StatusOK {
		t.Fatalf("pending 1 status = %d, want 200", rP1.StatusCode)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	rP2 := openStream(ctx2, nkP2.Public(), tokP2)
	rP2.Body.Close()
	if rP2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("pending 2 should hit pending stream cap (503), got %d", rP2.StatusCode)
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	rA := openStream(ctxA, nkA.Public(), tokA)
	defer rA.Body.Close()
	if rA.StatusCode != http.StatusOK {
		t.Fatalf("approved node A must still connect when pending cap is full, got %d", rA.StatusCode)
	}

	srv.disconnectNodeSessions(nkP1.Public())
	srv.subMu.RLock()
	pending := srv.pendingStreams
	srv.subMu.RUnlock()
	if pending != 0 {
		t.Fatalf("disconnect left %d pending slots occupied", pending)
	}
	rP2 = openStream(ctx2, nkP2.Public(), tokP2)
	defer rP2.Body.Close()
	if rP2.StatusCode != http.StatusOK {
		t.Fatalf("pending slot not reusable after disconnect: %d", rP2.StatusCode)
	}
}
