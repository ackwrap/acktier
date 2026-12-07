package control

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestMapStreamPerNodeReplacementAndGlobalCap(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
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
	srv.maxMapStreams = 2
	srv.maxPendingStreams = 2
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	registerPending := func(name string) (types.PublicKey, string) {
		t.Helper()
		mk, err := types.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		nk, err := types.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(types.RegisterRequest{
			MachineKey:     mk.Public(),
			NodeKey:        nk.Public(),
			Hostname:       name,
			AuthKey:        pak.Key,
			OwnerNetworkID: trust.NetworkID(),
		})
		resp, err := http.Post(ts.URL+"/api/v1/node/register", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("register %s status = %d", name, resp.StatusCode)
		}
		var rr types.RegisterResponse
		if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
			t.Fatal(err)
		}
		return nk.Public(), rr.NodeToken
	}

	openStream := func(ctx context.Context, key types.PublicKey, tok string) (*http.Response, error) {
		q := url.Values{}
		q.Set("nodeKey", key.String())
		q.Set("ownerNetworkId", trust.NetworkID())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/node/map/stream?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		return http.DefaultClient.Do(req)
	}

	readFirstEvent := func(resp *http.Response) {
		t.Helper()
		br := bufio.NewReader(resp.Body)
		if _, err := br.ReadBytes('\n'); err != nil {
			t.Fatalf("read initial stream event: %v", err)
		}
	}

	// Node 1 (pending approval!) opens stream A, then opens stream B with the same token.
	key1, tok1 := registerPending("pending-1")
	ctx1A, cancel1A := context.WithCancel(context.Background())
	defer cancel1A()
	resp1A, err := openStream(ctx1A, key1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1A.Body.Close()
	if resp1A.StatusCode != http.StatusOK {
		t.Fatalf("stream 1A status = %d", resp1A.StatusCode)
	}
	readFirstEvent(resp1A)

	ctx1B, cancel1B := context.WithCancel(context.Background())
	defer cancel1B()
	resp1B, err := openStream(ctx1B, key1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1B.Body.Close()
	if resp1B.StatusCode != http.StatusOK {
		t.Fatalf("stream 1B status = %d", resp1B.StatusCode)
	}
	readFirstEvent(resp1B)

	// Stream 1A must be closed by the server after replacement.
	eofCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			_, err := resp1A.Body.Read(buf)
			if err != nil {
				eofCh <- err
				return
			}
		}
	}()
	select {
	case <-eofCh:
	case <-time.After(2 * time.Second):
		t.Fatal("superseded stream 1A was not closed by server")
	}

	srv.subMu.RLock()
	activeSubs := len(srv.subscribers)
	srv.subMu.RUnlock()
	if activeSubs != 1 {
		t.Fatalf("active streams after replacement = %d, want 1", activeSubs)
	}

	// Node 2 fills the 2nd global slot.
	key2, tok2 := registerPending("pending-2")
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	resp2, err := openStream(ctx2, key2, tok2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("stream 2 status = %d", resp2.StatusCode)
	}
	readFirstEvent(resp2)

	// Node 3 exceeds global stream limit (2) and must get 503.
	key3, tok3 := registerPending("pending-3")
	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	resp3, err := openStream(ctx3, key3, tok3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("stream 3 status = %d, want 503 Service Unavailable", resp3.StatusCode)
	}

	// Node 1 reconnecting while global cap is full MUST still succeed by replacing its own stream.
	ctx1C, cancel1C := context.WithCancel(context.Background())
	defer cancel1C()
	resp1C, err := openStream(ctx1C, key1, tok1)
	if err != nil {
		t.Fatal(err)
	}
	defer resp1C.Body.Close()
	if resp1C.StatusCode != http.StatusOK {
		t.Fatalf("stream 1C self-replacement at global cap status = %d, want 200", resp1C.StatusCode)
	}
	readFirstEvent(resp1C)
}

func TestNetMapSizeBoundedFor256NodesWith255Links(t *testing.T) {
	st, err := store.NewFileStore("")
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
	pak, err := st.CreatePreAuthKey("mesh256", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	const nodeCount = 256
	srv := NewServer(Config{RequireOwner: true}, st)

	keys := make([]types.PublicKey, nodeCount)
	tokens := make([]string, nodeCount)
	members := make([]owner.Member, nodeCount)
	for i := 0; i < nodeCount; i++ {
		mk, _ := types.GeneratePrivateKey()
		nk, _ := types.GeneratePrivateKey()
		keys[i] = nk.Public()
		sn, _, err := st.RegisterNode(types.RegisterRequest{
			MachineKey:     mk.Public(),
			NodeKey:        nk.Public(),
			Hostname:       fmt.Sprintf("node-%03d", i),
			AuthKey:        pak.Key,
			OwnerNetworkID: trust.NetworkID(),
		}, "", srv.ipam.Allocate, srv.ipam.Release)
		if err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
		tokens[i] = sn.NodeToken
		v4 := netip.AddrFrom4([4]byte{10, 77, byte(78 + i/200), byte(2 + i%200)})
		v6Bytes := trust.Overlay.IPv6Pool.Addr().As16()
		v6Bytes[13] = 1
		v6Bytes[14] = byte((i + 1) >> 8)
		v6Bytes[15] = byte(i + 1)
		members[i] = owner.Member{
			ID:      types.NodeID(i + 1),
			Name:    fmt.Sprintf("node-%03d", i),
			NodeKey: nk.Public(),
			IPv4:    v4,
			IPv6:    netip.AddrFrom16(v6Bytes),
		}
	}

	pol := owner.Policy{
		Overlay: trust.Overlay,
		Members: members,
		ACL:     types.ACLPolicy{},
	}
	snap, err := pol.Snapshot(1, time.Now().UTC().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	env, err := owner.Sign(snap, priv, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PublishOwner(env, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	// Populate 255 dynamic links per node (would be ~10 MB untrimmed).
	for i := 0; i < nodeCount; i++ {
		links := make([]types.PeerLink, 0, nodeCount-1)
		for j := 0; j < nodeCount; j++ {
			if i == j {
				continue
			}
			links = append(links, types.PeerLink{
				Target:    keys[j],
				RTTMillis: float64(1 + (j % 50)),
				LossRate:  0.01,
				Proto:     types.ProtoUDP,
			})
		}
		if err := st.UpdateAuthenticatedNode(keys[i], tokens[i], func(n *types.PeerNode) bool {
			n.Links = links
			n.Online = true
			return true
		}); err != nil {
			t.Fatalf("update links %d: %v", i, err)
		}
	}

	nm, ok := srv.buildNetMapFor(1)
	if !ok {
		t.Fatal("expected buildNetMapFor(1) to succeed")
	}
	if len(nm.Peers) != nodeCount-1 {
		t.Fatalf("expected all %d peers preserved, got %d", nodeCount-1, len(nm.Peers))
	}

	regBytes, err := json.Marshal(types.RegisterResponse{NodeToken: tokens[0], NetMap: nm})
	if err != nil {
		t.Fatal(err)
	}
	if len(regBytes) >= types.MaxControlMessageBytes {
		t.Fatalf("RegisterResponse size %d >= MaxControlMessageBytes %d", len(regBytes), types.MaxControlMessageBytes)
	}

	evBytes, err := json.Marshal(types.MapStreamEvent{Type: "netmap", NetMap: &nm, SentAt: time.Now().UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	if len(evBytes)+1 >= types.MaxControlMessageBytes {
		t.Fatalf("MapStreamEvent line size %d >= MaxControlMessageBytes %d", len(evBytes)+1, types.MaxControlMessageBytes)
	}
}

type blockingStreamWriter struct {
	header          http.Header
	writeStarted    chan struct{}
	unblock         chan struct{}
	deadlineHit     chan time.Time
	mu              sync.Mutex
	code            int
	writeStartedSet bool
}

func newBlockingStreamWriter() *blockingStreamWriter {
	return &blockingStreamWriter{
		header:       make(http.Header),
		writeStarted: make(chan struct{}),
		unblock:      make(chan struct{}),
		deadlineHit:  make(chan time.Time, 8),
	}
}

func (b *blockingStreamWriter) Header() http.Header { return b.header }
func (b *blockingStreamWriter) WriteHeader(code int) {
	b.mu.Lock()
	b.code = code
	b.mu.Unlock()
}
func (b *blockingStreamWriter) Flush() {}
func (b *blockingStreamWriter) SetReadDeadline(time.Time) error { return nil }
func (b *blockingStreamWriter) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && t.Before(time.Now()) {
		select {
		case b.deadlineHit <- t:
		default:
		}
		select {
		case <-b.unblock:
		default:
			close(b.unblock)
		}
	}
	return nil
}
func (b *blockingStreamWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	if !b.writeStartedSet {
		b.writeStartedSet = true
		close(b.writeStarted)
	}
	b.mu.Unlock()
	<-b.unblock
	return 0, context.DeadlineExceeded
}

func TestMapStreamReplacementUnblocksBlockedWriterAndBoundsDrainingHandlers(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := types.GeneratePrivateKey()
	nk, _ := types.GeneratePrivateKey()
	srv := NewServer(Config{}, st)
	sn, _, err := st.RegisterNode(types.RegisterRequest{
		MachineKey: mk.Public(),
		NodeKey:    nk.Public(),
		Hostname:   "slow-writer",
		AuthKey:    pak.Key,
	}, "", srv.ipam.Allocate, srv.ipam.Release)
	if err != nil {
		t.Fatal(err)
	}
	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/node/map/stream?nodeKey="+url.QueryEscape(nk.Public().String()), nil)
		req.Header.Set("Authorization", "Bearer "+sn.NodeToken)
		return req
	}

	// Start stream 1 with a writer that blocks in Write until SetWriteDeadline(past) fires.
	w1 := newBlockingStreamWriter()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		srv.handleNodeMapStream(w1, makeReq())
	}()
	<-w1.writeStarted

	// Start stream 2 for the same node; replacing stream 1 must immediately fire SetWriteDeadline(past).
	w2 := newBlockingStreamWriter()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		srv.handleNodeMapStream(w2, makeReq())
	}()

	select {
	case <-w1.deadlineHit:
	case <-time.After(2 * time.Second):
		t.Fatal("replacing blocked stream 1 did not interrupt its writer via SetWriteDeadline")
	}
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("replaced stream 1 handler did not exit promptly after writer interruption")
	}

	<-w2.writeStarted
	// Simulate 2 live handlers already held for this node (1 active + 1 draining) and verify a 3rd is rejected with 503.
	srv.subMu.Lock()
	srv.nodeLiveStreams[sn.Node.ID] = maxLiveStreamsPerNode
	srv.subMu.Unlock()

	for attempt := 1; attempt <= 4; attempt++ {
		rec3 := httptest.NewRecorder()
		srv.handleNodeMapStream(rec3, makeReq())
		if rec3.Code != http.StatusServiceUnavailable {
			t.Fatalf("capacity refusal #%d: got %d, want 503 without consuming tokens", attempt, rec3.Code)
		}
	}

	srv.subMu.Lock()
	srv.nodeLiveStreams[sn.Node.ID] = 1
	srv.subMu.Unlock()
	_ = w2.SetWriteDeadline(time.Unix(1, 0))
	<-done2
	req := makeReq()
	ctx, cancel := context.WithCancel(req.Context())
	cancel() // Accept, write the initial map, then leave the handler.
	recovered := httptest.NewRecorder()
	srv.handleNodeMapStream(recovered, req.WithContext(ctx))
	if recovered.Code != http.StatusOK || recovered.Body.Len() == 0 {
		t.Fatalf("slot recovered: status %d, want a map using the remaining token", recovered.Code)
	}
}

func TestTrimPeersPreservesCrossRegionBridgeConnectivity(t *testing.T) {
	// Two dense 1ms clusters (20 nodes each) bridged by ONE slow 180ms link A0 <-> B0.
	const clusterSize = 20
	const total = clusterSize * 2
	peers := make([]types.PeerNode, total)
	for i := 0; i < total; i++ {
		k, _ := types.GeneratePrivateKey()
		peers[i] = types.PeerNode{
			ID:       types.NodeID(i + 1),
			Name:     fmt.Sprintf("p-%d", i),
			NodeKey:  k.Public(),
			Online:   true,
			CanRelay: true,
		}
	}
	for c := 0; c < 2; c++ {
		base := c * clusterSize
		for i := base; i < base+clusterSize; i++ {
			for j := base; j < base+clusterSize; j++ {
				if i == j {
					continue
				}
				peers[i].Links = append(peers[i].Links, types.PeerLink{
					Target:    peers[j].NodeKey,
					RTTMillis: 1.0,
					Proto:     types.ProtoUDP,
				})
			}
		}
	}
	// Sole cross-region bridge between A0 (index 0) and B0 (index clusterSize).
	peers[0].Links = append(peers[0].Links, types.PeerLink{
		Target:    peers[clusterSize].NodeKey,
		RTTMillis: 180.0,
		Proto:     types.ProtoUDP,
	})
	peers[clusterSize].Links = append(peers[clusterSize].Links, types.PeerLink{
		Target:    peers[0].NodeKey,
		RTTMillis: 180.0,
		Proto:     types.ProtoUDP,
	})

	fullRaw, err := json.Marshal(peers)
	if err != nil {
		t.Fatal(err)
	}
	// Force aggressive trimming to ~30% of full size so naive lowest-cost pruning would drop the 180ms bridge.
	budget := len(fullRaw) / 3
	trimmed := trimPeersToBudget(peers, budget)
	trimmedRaw, err := json.Marshal(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmedRaw) > budget {
		t.Fatalf("trimmed size %d exceeds budget %d", len(trimmedRaw), budget)
	}

	// Verify A5 (index 5) can still route via Mesh across the bridge to B5 (index clusterSize+5).
	self := trimmed[5]
	others := make([]types.PeerNode, 0, total-1)
	for i, p := range trimmed {
		if i != 5 {
			others = append(others, p)
		}
	}
	router := mesh.NewRouter(self.NodeKey)
	router.Recompute(self.Links, others)
	route, ok := router.Lookup(trimmed[clusterSize+5].NodeKey)
	if !ok {
		t.Fatalf("cross-region mesh route severed after NetMap trimming (A5 -> B5 unreachable)")
	}
	if len(route.Hops) < 2 {
		t.Fatalf("unexpected short hop chain across bridge: %v", route.Hops)
	}
}

func TestTrimPeersRespectsOnlineCanRelayAndHopLimit(t *testing.T) {
	// Region A (15 non-relay online leaves + 1 CanRelay relayA) and Region B
	// (15 non-relay online leaves + 1 CanRelay relayB). Add two FAST traps that
	// cannot carry transit traffic: an Offline bridge (2ms) and a !CanRelay bridge (3ms).
	// The ONLY valid transit bridge is relayA <-> relayB (180ms).
	const leavesPerRegion = 15
	total := (leavesPerRegion+1)*2 + 2
	peers := make([]types.PeerNode, total)
	for i := 0; i < total; i++ {
		k, _ := types.GeneratePrivateKey()
		peers[i] = types.PeerNode{
			ID:      types.NodeID(i + 1),
			Name:    fmt.Sprintf("n-%d", i),
			NodeKey: k.Public(),
			Online:  true,
		}
	}
	relayA := 0
	relayB := leavesPerRegion + 1
	offlineBridge := (leavesPerRegion + 1) * 2
	nonRelayBridge := offlineBridge + 1

	peers[relayA].CanRelay = true
	peers[relayB].CanRelay = true
	peers[offlineBridge].Online = false
	peers[offlineBridge].CanRelay = true
	peers[nonRelayBridge].Online = true
	peers[nonRelayBridge].CanRelay = false

	addBiLink := func(u, v int, rtt float64) {
		peers[u].Links = append(peers[u].Links, types.PeerLink{Target: peers[v].NodeKey, RTTMillis: rtt, Proto: types.ProtoUDP})
		peers[v].Links = append(peers[v].Links, types.PeerLink{Target: peers[u].NodeKey, RTTMillis: rtt, Proto: types.ProtoUDP})
	}

	// Dense 1ms mesh inside each region.
	for _, base := range []int{relayA, relayB} {
		for i := base; i <= base+leavesPerRegion; i++ {
			for j := i + 1; j <= base+leavesPerRegion; j++ {
				addBiLink(i, j, 1.0)
			}
		}
	}
	// Trap 1: 2ms offline bridge connecting A_leaf1 and B_leaf1.
	addBiLink(relayA+1, offlineBridge, 2.0)
	addBiLink(offlineBridge, relayB+1, 2.0)
	// Trap 2: 3ms !CanRelay bridge connecting A_leaf2 and B_leaf2.
	addBiLink(relayA+2, nonRelayBridge, 3.0)
	addBiLink(nonRelayBridge, relayB+2, 3.0)
	// Only valid stepping-stone bridge: 180ms relayA <-> relayB.
	addBiLink(relayA, relayB, 180.0)

	fullRaw, err := json.Marshal(peers)
	if err != nil {
		t.Fatal(err)
	}
	budget := len(fullRaw) / 3
	trimmed := trimPeersToBudget(peers, budget)
	trimmedRaw, err := json.Marshal(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmedRaw) > budget {
		t.Fatalf("trimmed size %d exceeds budget %d", len(trimmedRaw), budget)
	}

	// Verify a non-relay leaf in Region A can still reach a non-relay leaf in Region B
	// within mesh.MaxMeshHops using relayA and relayB.
	selfIdx := relayA + 5
	dstIdx := relayB + 5
	self := trimmed[selfIdx]
	others := make([]types.PeerNode, 0, total-1)
	for i, p := range trimmed {
		if i != selfIdx {
			others = append(others, p)
		}
	}
	router := mesh.NewRouter(self.NodeKey)
	router.Recompute(self.Links, others)
	route, ok := router.Lookup(trimmed[dstIdx].NodeKey)
	if !ok {
		t.Fatal("valid CanRelay cross-region route was severed by NetMap trimming")
	}
	if len(route.Hops) > mesh.MaxMeshHops {
		t.Fatalf("route exceeded MaxMeshHops (%d): %v", mesh.MaxMeshHops, route.Hops)
	}
}

func TestTrimPeersPreservesFourHopShortcutOverLongLowCostMST(t *testing.T) {
	// Six CanRelay nodes R0-R1-R2-R3-R4-R5 form a 1ms chain (5 relay hops = 7 hops leaf-to-leaf,
	// exceeding mesh.MaxMeshHops=4). A single slow 160ms shortcut R0 <-> R5 provides the ONLY
	// <=4-hop path between leaves on R0 and leaves on R5. Add dense 1ms local clusters around
	// each relay to force aggressive budget trimming.
	const relays = 6
	const leavesPerRelay = 8
	total := relays * (1 + leavesPerRelay)
	peers := make([]types.PeerNode, total)
	for i := 0; i < total; i++ {
		k, _ := types.GeneratePrivateKey()
		peers[i] = types.PeerNode{
			ID:      types.NodeID(i + 1),
			Name:    fmt.Sprintf("m-%d", i),
			NodeKey: k.Public(),
			Online:  true,
		}
	}
	relayIdx := func(r int) int { return r * (1 + leavesPerRelay) }
	for r := 0; r < relays; r++ {
		peers[relayIdx(r)].CanRelay = true
	}

	addBiLink := func(u, v int, rtt float64) {
		peers[u].Links = append(peers[u].Links, types.PeerLink{Target: peers[v].NodeKey, RTTMillis: rtt, Proto: types.ProtoUDP})
		peers[v].Links = append(peers[v].Links, types.PeerLink{Target: peers[u].NodeKey, RTTMillis: rtt, Proto: types.ProtoUDP})
	}

	// Dense 1ms local cliques around each relay (bloats JSON size so trimming must prune heavily).
	for r := 0; r < relays; r++ {
		base := relayIdx(r)
		for i := base; i <= base+leavesPerRelay; i++ {
			for j := i + 1; j <= base+leavesPerRelay; j++ {
				addBiLink(i, j, 1.0)
			}
		}
	}
	// Low-cost 1ms relay chain R0-R1-R2-R3-R4-R5 (MST will pick this 5-hop chain!).
	for r := 0; r < relays-1; r++ {
		addBiLink(relayIdx(r), relayIdx(r+1), 1.0)
	}
	// Sole <=4-hop shortcut: slow 160ms R0 <-> R5.
	addBiLink(relayIdx(0), relayIdx(relays-1), 160.0)

	leafA := relayIdx(0) + 1
	leafB := relayIdx(relays-1) + 1

	canRoute := func(snapshot []types.PeerNode) (mesh.Route, bool) {
		self := snapshot[leafA]
		others := make([]types.PeerNode, 0, len(snapshot)-1)
		for i, p := range snapshot {
			if i != leafA {
				others = append(others, p)
			}
		}
		router := mesh.NewRouter(self.NodeKey)
		router.Recompute(self.Links, others)
		return router.Lookup(snapshot[leafB].NodeKey)
	}

	beforeRoute, beforeOK := canRoute(peers)
	if !beforeOK || len(beforeRoute.Hops) > mesh.MaxMeshHops {
		t.Fatalf("precondition failed: leafA -> leafB should be reachable within %d hops before trim (ok=%v hops=%v)", mesh.MaxMeshHops, beforeOK, beforeRoute.Hops)
	}

	fullRaw, err := json.Marshal(peers)
	if err != nil {
		t.Fatal(err)
	}
	budget := len(fullRaw) / 2
	trimmed := trimPeersToBudget(peers, budget)
	trimmedRaw, err := json.Marshal(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmedRaw) > budget {
		t.Fatalf("trimmed size %d exceeds budget %d", len(trimmedRaw), budget)
	}

	afterRoute, afterOK := canRoute(trimmed)
	if !afterOK {
		t.Fatal("<=4-hop shortcut R0<->R5 was dropped by NetMap trimming, making leafA->leafB unreachable")
	}
	if len(afterRoute.Hops) > mesh.MaxMeshHops {
		t.Fatalf("after trim route exceeded MaxMeshHops (%d): %v", mesh.MaxMeshHops, afterRoute.Hops)
	}
}

func TestTrimPeersPreservesTwoAdjacentShortcutsForFourHopEndToEnd(t *testing.T) {
	// Topology: 5 online relays R0-R1-R2-R3-R4 in a 1ms chain, plus TWO adjacent
	// high-cost shortcuts R0<->R2 (150ms) and R2<->R4 (150ms).
	// Each shortcut individually has a 2-hop MST replacement (R0-R1-R2 and R2-R3-R4),
	// so single-edge checks pass for both. Yet dropping both pushes LeafA->LeafB
	// from 4 hops (LeafA->R0->R2->R4->LeafB) to 6 hops (> MaxMeshHops=4)!
	const relays = 5
	const cliqueLeaves = 14 // Dense local cliques at R0 and R4 to force budget trimming.
	var peers []types.PeerNode
	addPeer := func(id int, name string, canRelay bool) int {
		var k types.PublicKey
		k[0] = byte(id + 1)
		k[1] = byte((id >> 8) + 7)
		peers = append(peers, types.PeerNode{
			ID:       types.NodeID(id + 1),
			Name:     name,
			NodeKey:  k,
			IPv4:     netip.AddrFrom4([4]byte{100, 64, byte(id / 200), byte(id%200 + 1)}),
			Online:   true,
			CanRelay: canRelay,
		})
		return len(peers) - 1
	}
	addBiLink := func(a, b int, rtt float64) {
		peers[a].Links = append(peers[a].Links, types.PeerLink{Target: peers[b].NodeKey, RTTMillis: rtt})
		peers[b].Links = append(peers[b].Links, types.PeerLink{Target: peers[a].NodeKey, RTTMillis: rtt})
	}

	relayIdx := make([]int, relays)
	for r := 0; r < relays; r++ {
		relayIdx[r] = addPeer(len(peers), fmt.Sprintf("r%d", r), true)
	}
	for r := 0; r < relays-1; r++ {
		addBiLink(relayIdx[r], relayIdx[r+1], 1.0)
	}
	// Two adjacent shortcuts, each individually replaceable in 2 relay hops.
	addBiLink(relayIdx[0], relayIdx[2], 150.0)
	addBiLink(relayIdx[2], relayIdx[4], 150.0)

	leafA := addPeer(len(peers), "leaf-a", false)
	leafB := addPeer(len(peers), "leaf-b", false)
	addBiLink(leafA, relayIdx[0], 2.0)
	addBiLink(leafB, relayIdx[4], 2.0)

	// Add dense redundant local cliques attached to R0 and R4 to exceed budget.
	for _, anchor := range []int{relayIdx[0], relayIdx[4]} {
		group := make([]int, 0, cliqueLeaves)
		for i := 0; i < cliqueLeaves; i++ {
			idx := addPeer(len(peers), fmt.Sprintf("c-%d-%d", anchor, i), false)
			group = append(group, idx)
			addBiLink(idx, anchor, 1.5)
		}
		for i := 0; i < len(group); i++ {
			for j := i + 1; j < len(group); j++ {
				addBiLink(group[i], group[j], 1.2)
			}
		}
	}

	lookupRoute := func(snapshot []types.PeerNode, srcIdx, dstIdx int) (mesh.Route, bool) {
		self := snapshot[srcIdx]
		others := make([]types.PeerNode, 0, len(snapshot)-1)
		for i, p := range snapshot {
			if i != srcIdx {
				others = append(others, p)
			}
		}
		router := mesh.NewRouter(self.NodeKey)
		router.Recompute(self.Links, others)
		return router.Lookup(snapshot[dstIdx].NodeKey)
	}

	beforeAB, okAB := lookupRoute(peers, leafA, leafB)
	if !okAB || len(beforeAB.Hops) > mesh.MaxMeshHops {
		t.Fatalf("precondition failed: leafA->leafB should be <=4 hops before trim (ok=%v hops=%v)", okAB, beforeAB.Hops)
	}

	fullRaw, err := json.Marshal(peers)
	if err != nil {
		t.Fatal(err)
	}
	budget := len(fullRaw) / 2
	trimmed := trimPeersToBudget(peers, budget)
	trimmedRaw, err := json.Marshal(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmedRaw) > budget {
		t.Fatalf("trimmed size %d exceeds budget %d", len(trimmedRaw), budget)
	}

	afterAB, okAfterAB := lookupRoute(trimmed, leafA, leafB)
	if !okAfterAB || len(afterAB.Hops) > mesh.MaxMeshHops {
		t.Fatalf("two adjacent shortcuts dropped: leafA->leafB unreachable within %d hops after trim (ok=%v hops=%v)", mesh.MaxMeshHops, okAfterAB, afterAB.Hops)
	}
	afterBA, okAfterBA := lookupRoute(trimmed, leafB, leafA)
	if !okAfterBA || len(afterBA.Hops) > mesh.MaxMeshHops {
		t.Fatalf("two adjacent shortcuts dropped: leafB->leafA unreachable within %d hops after trim (ok=%v hops=%v)", mesh.MaxMeshHops, okAfterBA, afterBA.Hops)
	}
}

func TestMapStreamGlobalDrainingBudgetEnforcesHardCap(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{}, st)
	srv.maxMapStreams = 2
	srv.maxDrainingStreams = 1

	mk, _ := types.GeneratePrivateKey()
	nk, _ := types.GeneratePrivateKey()
	sn, _, err := st.RegisterNode(types.RegisterRequest{
		MachineKey: mk.Public(),
		NodeKey:    nk.Public(),
		Hostname:   "drain-cap-node",
		AuthKey:    pak.Key,
	}, "", srv.ipam.Allocate, srv.ipam.Release)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate 1 active subscriber + 1 already-draining stream (draining == maxDrainingStreams).
	srv.subMu.Lock()
	srv.subscribers[1] = &subscriber{nodeID: sn.Node.ID, nodeKey: nk.Public(), ch: make(chan types.NetMap, 1), done: make(chan struct{})}
	srv.nodeSubscribers[sn.Node.ID] = 1
	srv.nodeLiveStreams[sn.Node.ID] = 1
	srv.liveStreams = 2 // 1 active + 1 draining from another node
	srv.subMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/node/map/stream?nodeKey="+url.QueryEscape(nk.Public().String()), nil)
	req.Header.Set("Authorization", "Bearer "+sn.NodeToken)
	rec := httptest.NewRecorder()
	srv.handleNodeMapStream(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when global draining budget exhausted, got %d", rec.Code)
	}
}

func TestMapStreamOfflineGraceSuppressesTransientDisconnects(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{}, st)
	srv.offlineGracePeriod = 150 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	mk, _ := types.GeneratePrivateKey()
	nk, _ := types.GeneratePrivateKey()
	sn, _, err := st.RegisterNode(types.RegisterRequest{
		MachineKey: mk.Public(),
		NodeKey:    nk.Public(),
		Hostname:   "ccs-flaky-control",
		AuthKey:    pak.Key,
	}, "", srv.ipam.Allocate, srv.ipam.Release)
	if err != nil {
		t.Fatal(err)
	}
	openStream := func() (context.CancelFunc, *http.Response) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/node/map/stream?nodeKey="+url.QueryEscape(nk.Public().String()), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+sn.NodeToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(resp.Body)
		if _, err := br.ReadBytes('\n'); err != nil {
			t.Fatalf("read initial stream event: %v", err)
		}
		return cancel, resp
	}
	isOnline := func() bool {
		if _, ok := st.AuthenticateNode(nk.Public(), sn.NodeToken); !ok {
			return false
		}
		p, ok := srv.Presence().Get(store.DefaultTenantID, nk.Public())
		return ok && p.Online
	}

	cancel1, resp1 := openStream()
	if !isOnline() {
		t.Fatal("expected node online after opening map stream")
	}
	broadcastsBefore := srv.broadcastCount.Load()

	// Brief disconnect followed by reconnect inside grace window: must NOT go offline or broadcast.
	cancel1()
	_ = resp1.Body.Close()
	time.Sleep(40 * time.Millisecond)
	if !isOnline() {
		t.Fatal("node went offline immediately instead of waiting for offline grace period")
	}
	if srv.broadcastCount.Load() != broadcastsBefore {
		t.Fatalf("unexpected offline topology broadcast during grace window")
	}

	cancel2, resp2 := openStream()
	time.Sleep(180 * time.Millisecond)
	if !isOnline() {
		t.Fatal("reconnected node was marked offline by a stale grace timer")
	}

	// Permanent disconnect with no reconnect: must transition offline after grace expires.
	cancel2()
	_ = resp2.Body.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !isOnline() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("node did not transition offline after grace period expired")
}
