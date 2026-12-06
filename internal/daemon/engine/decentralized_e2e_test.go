package engine

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

// mockRendezvousHub fans out beacons in-memory among peers sharing the same rendezvousKey.
type mockRendezvousHub struct {
	mu      sync.RWMutex
	clients map[string][]*mockRendezvousClient
}

func newMockRendezvousHub() *mockRendezvousHub {
	return &mockRendezvousHub{
		clients: make(map[string][]*mockRendezvousClient),
	}
}

func (h *mockRendezvousHub) Factory() func(rendezvousKey []byte, relays []string) (rendezvous.Provider, error) {
	return func(rendezvousKey []byte, relays []string) (rendezvous.Provider, error) {
		c := &mockRendezvousClient{
			hub:   h,
			topic: hex.EncodeToString(rendezvousKey),
		}
		return c, nil
	}
}

func (h *mockRendezvousHub) register(c *mockRendezvousClient) {
	h.mu.Lock()
	h.clients[c.topic] = append(h.clients[c.topic], c)
	h.mu.Unlock()
}

func (h *mockRendezvousHub) unregister(c *mockRendezvousClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.clients[c.topic]
	for i, item := range list {
		if item == c {
			h.clients[c.topic] = append(list[:i], list[i+1:]...)
			break
		}
	}
}

func (h *mockRendezvousHub) publish(topic string, b rendezvous.Beacon) {
	h.mu.RLock()
	targets := append([]*mockRendezvousClient(nil), h.clients[topic]...)
	h.mu.RUnlock()
	for _, c := range targets {
		c.deliver(b)
	}
}

type mockRendezvousClient struct {
	hub      *mockRendezvousHub
	topic    string
	mu       sync.RWMutex
	started  bool
	closed   bool
	handlers []func(rendezvous.Beacon)
}

func (c *mockRendezvousClient) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return rendezvous.ErrProviderClosed
	}
	c.started = true
	c.mu.Unlock()
	c.hub.register(c)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return nil
}

func (c *mockRendezvousClient) Publish(ctx context.Context, b rendezvous.Beacon) error {
	c.mu.RLock()
	closed := c.closed
	c.mu.RUnlock()
	if closed {
		return rendezvous.ErrProviderClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.hub.publish(c.topic, b)
	return nil
}

func (c *mockRendezvousClient) Subscribe(handler func(rendezvous.Beacon)) {
	if handler == nil {
		return
	}
	c.mu.Lock()
	c.handlers = append(c.handlers, handler)
	c.mu.Unlock()
}

func (c *mockRendezvousClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.hub.unregister(c)
	return nil
}

func (c *mockRendezvousClient) deliver(b rendezvous.Beacon) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return
	}
	handlers := slices.Clone(c.handlers)
	c.mu.RUnlock()
	for _, h := range handlers {
		go h(b)
	}
}

func newDecentralizedTestEngine(t *testing.T, statePath, tunName string, hub *mockRendezvousHub) (*Engine, types.PublicKey) {
	t.Helper()
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatalf("LoadOrCreate(%s): %v", statePath, err)
	}
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	eng, err := New(Options{
		State:              st,
		TUN:                tun.NewMemoryDevice(tunName, 1420),
		UDPConn:            udpConn,
		RendezvousProvider: hub.Factory(),
	})
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("engine.New: %v", err)
	}
	return eng, st.Get().NodeKey.Public()
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}

func TestDecentralizedThreeNodeZeroCenterMesh(t *testing.T) {
	hub := newMockRendezvousHub()
	tmp := t.TempDir()

	statePathA := filepath.Join(tmp, "node-a.json")
	engA, _ := newDecentralizedTestEngine(t, statePathA, "dmeshA", hub)
	defer engA.Close()

	engB, _ := newDecentralizedTestEngine(t, filepath.Join(tmp, "node-b.json"), "dmeshB", hub)
	defer engB.Close()

	engC, keyC := newDecentralizedTestEngine(t, filepath.Join(tmp, "node-c.json"), "dmeshC", hub)
	defer engC.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Node A initializes a zero-Center decentralized mesh as admin.
	dsA, err := engA.InitDecentralized(ctx, DecentralizedInitRequest{
		Hostname: "node-a",
		AutoIPv6: true,
	})
	if err != nil {
		t.Fatalf("Node A InitDecentralized: %v", err)
	}
	if !dsA.Enabled || !dsA.IsAdmin || dsA.PolicyVersion != 1 || dsA.NetworkID == "" {
		t.Fatalf("unexpected Node A DecentralizedStatus: %+v", dsA)
	}
	if stA := engA.Status(); stA.NetworkMode != "decentralized" || stA.State != "Running" || stA.Decentralized == nil {
		t.Fatalf("unexpected Node A Status: %+v", stA)
	}

	// 2. Node A mints an auto-approve invite; Node B joins with ZERO Center running.
	inviteB, _, err := engA.CreateDecentralizedInvite(10*time.Minute, true)
	if err != nil {
		t.Fatalf("CreateDecentralizedInvite(auto): %v", err)
	}
	if _, err := engB.JoinDecentralized(ctx, DecentralizedJoinRequest{
		Invite:   inviteB,
		Hostname: "node-b",
	}); err != nil {
		t.Fatalf("Node B JoinDecentralized: %v", err)
	}

	// Wait for Node B to receive SignedPolicy v2 over PacketPolicySnapshot and become Running.
	waitUntil(t, 8*time.Second, "Node B policy v2 + Running", func() bool {
		stB := engB.Status()
		return stB.State == "Running" &&
			stB.NetworkMode == "decentralized" &&
			stB.Decentralized != nil &&
			stB.Decentralized.PolicyVersion == 2 &&
			!stB.Decentralized.PendingApproval &&
			len(stB.Peers) == 1
	})
	waitUntil(t, 5*time.Second, "Node A sees Node B in v2", func() bool {
		stA := engA.Status()
		return stA.Decentralized != nil && stA.Decentralized.PolicyVersion == 2 && len(stA.Peers) == 1
	})

	// Real encrypted direct UDP ping from Node A to Node B.
	pingCtxB, cancelPingB := context.WithTimeout(ctx, 5*time.Second)
	resB, err := engA.PingPeer(pingCtxB, "node-b")
	cancelPingB()
	if err != nil {
		t.Fatalf("NodeA.PingPeer(node-b): %v", err)
	}
	if resB.Via != "direct-udp" {
		t.Fatalf("expected Node A -> Node B via direct-udp, got %+v", resB)
	}

	// 3. Node A mints a manual-approval invite; Node C joins and waits in PendingJoins.
	inviteC, _, err := engA.CreateDecentralizedInvite(10*time.Minute, false)
	if err != nil {
		t.Fatalf("CreateDecentralizedInvite(manual): %v", err)
	}
	if _, err := engC.JoinDecentralized(ctx, DecentralizedJoinRequest{
		Invite:   inviteC,
		Hostname: "node-c",
	}); err != nil {
		t.Fatalf("Node C JoinDecentralized: %v", err)
	}

	waitUntil(t, 5*time.Second, "Node C appears in Node A PendingJoins", func() bool {
		for _, pj := range engA.DecentralizedStatus().PendingJoins {
			if pj.NodeKey == keyC && pj.Hostname == "node-c" {
				return true
			}
		}
		return false
	})
	if !engC.DecentralizedStatus().PendingApproval {
		t.Fatalf("expected Node C PendingApproval=true before approval, got %+v", engC.DecentralizedStatus())
	}

	// 4. Node A approves Node C -> produces SignedPolicy v3 -> Node C joins AND Node B receives v3 via Gossip!
	if err := engA.ApproveDecentralizedJoin(keyC); err != nil {
		t.Fatalf("ApproveDecentralizedJoin(node-c): %v", err)
	}

	waitUntil(t, 8*time.Second, "Node C receives SignedPolicy v3 and becomes Running", func() bool {
		stC := engC.Status()
		return stC.State == "Running" &&
			stC.Decentralized != nil &&
			stC.Decentralized.PolicyVersion == 3 &&
			!stC.Decentralized.PendingApproval
	})
	waitUntil(t, 8*time.Second, "Node B receives SignedPolicy v3 via Gossip", func() bool {
		stB := engB.Status()
		return stB.Decentralized != nil &&
			stB.Decentralized.PolicyVersion == 3 &&
			len(stB.Peers) == 2
	})

	// Real encrypted direct UDP ping from Node A to Node C with ZERO Center running.
	pingCtxC, cancelPingC := context.WithTimeout(ctx, 5*time.Second)
	resC, err := engA.PingPeer(pingCtxC, "node-c")
	cancelPingC()
	if err != nil {
		t.Fatalf("NodeA.PingPeer(node-c): %v", err)
	}
	if resC.Via != "direct-udp" {
		t.Fatalf("expected Node A -> Node C via direct-udp, got %+v", resC)
	}

	// 5. Verify encrypted recovery export/import round-trip.
	blob, err := engA.ExportDecentralizedRecovery("test-recovery-passphrase")
	if err != nil {
		t.Fatalf("ExportDecentralizedRecovery: %v", err)
	}
	if _, _, err := gossip.ImportRecovery(blob, "test-recovery-passphrase"); err != nil {
		t.Fatalf("gossip.ImportRecovery: %v", err)
	}

	// 6. Verify admin revoke propagates v4 and removes Node C.
	if err := engA.RevokeDecentralizedMember(keyC); err != nil {
		t.Fatalf("RevokeDecentralizedMember(node-c): %v", err)
	}
	waitUntil(t, 8*time.Second, "Node B receives v4 revocation via Gossip", func() bool {
		stB := engB.Status()
		return stB.Decentralized != nil && stB.Decentralized.PolicyVersion == 4 && len(stB.Peers) == 1
	})

	// 7. Verify ResumeDecentralizedIfConfigured restores persisted state after restart.
	if err := engA.Close(); err != nil {
		t.Fatalf("engA.Close: %v", err)
	}
	engARestarted, _ := newDecentralizedTestEngine(t, statePathA, "dmeshA2", hub)
	defer engARestarted.Close()
	if err := engARestarted.ResumeDecentralizedIfConfigured(ctx); err != nil {
		t.Fatalf("ResumeDecentralizedIfConfigured: %v", err)
	}
	if got := engARestarted.DecentralizedStatus(); !got.Enabled || !got.IsAdmin || got.PolicyVersion != 4 {
		t.Fatalf("unexpected resumed DecentralizedStatus: %+v", got)
	}
}

func TestDecentralizedDualIPv4SymmetricNATReportedInStatus(t *testing.T) {
	hub := newMockRendezvousHub()
	tmp := t.TempDir()

	engA, _ := newDecentralizedTestEngine(t, filepath.Join(tmp, "sym-a.json"), "symA", hub)
	defer engA.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := engA.InitDecentralized(ctx, DecentralizedInitRequest{
		Hostname: "sym-a",
	}); err != nil {
		t.Fatalf("InitDecentralized: %v", err)
	}

	// Simulate local Symmetric NAT over pure IPv4 (different mapped ports across two public peers, no public IPv6).
	engA.natDetector.RecordPeerObservation(
		netip.MustParseAddrPort("1.1.1.1:41641"),
		netip.MustParseAddrPort("93.184.216.10:40001"),
		nil, 41641,
	)
	engA.natDetector.RecordPeerObservation(
		netip.MustParseAddrPort("8.8.8.8:41641"),
		netip.MustParseAddrPort("93.184.216.10:40002"),
		nil, 41641,
	)
	if kind, _, _, _ := engA.natDetector.Snapshot(); kind != nat.KindSymmetric {
		t.Fatalf("expected local nat.KindSymmetric, got %v", kind)
	}

	// Enroll a remote pure-IPv4 Symmetric NAT peer via rendezvous without establishing a direct path or mesh relay.
	_, inv, err := engA.CreateDecentralizedInvite(10*time.Minute, true)
	if err != nil {
		t.Fatalf("CreateDecentralizedInvite: %v", err)
	}
	peerPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	peerPub := peerPriv.Public()

	peerProvider, err := hub.Factory()(inv.RendezvousKey, nil)
	if err != nil {
		t.Fatalf("hub.Factory: %v", err)
	}
	if err := peerProvider.Start(ctx); err != nil {
		t.Fatalf("peerProvider.Start: %v", err)
	}
	defer peerProvider.Close()

	// Peer joins with pure-IPv4 endpoint and Symmetric NAT.
	code, err := crypto.NewManager(peerPriv).SealJoinCode(engA.cryptoMgr.LocalPublicKey(), engA.DecentralizedStatus().NetworkID, "sym-b", inv.JoinCode)
	if err != nil {
		t.Fatal(err)
	}
	if err := peerProvider.Publish(ctx, rendezvous.Beacon{
		Version:   1,
		Kind:      rendezvous.BeaconJoinRequest,
		NetworkID: engA.DecentralizedStatus().NetworkID,
		Source:    peerPub.String(),
		Target:    inv.AdminNodeKey,
		JoinCode:  code,
		Hostname:  "sym-b",
		NATKind:   nat.KindSymmetric.String(),
		Endpoints: []rendezvous.EndpointHint{
			{Proto: "udp", Addr: "93.184.216.20:41641"},
		},
		Timestamp: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("Publish BeaconJoinRequest: %v", err)
	}

	waitUntil(t, 5*time.Second, "PeerStatus reports dual_ipv4_symmetric_nat", func() bool {
		st := engA.Status()
		if len(st.Peers) != 1 {
			return false
		}
		return st.Peers[0].DirectBlockReason == string(DirectBlockDualIPv4SymmetricNAT)
	})

	// Now both nodes gain public IPv6 endpoints -> DirectBlockReason must clear to "".
	engA.natDetector.RecordPeerObservation(
		netip.MustParseAddrPort("[2606:4700:4700::1111]:41641"),
		netip.MustParseAddrPort("[2606:4700:4700::10]:40001"),
		nil, 41641,
	)
	if !HasPublicIPv6Endpoint(engA.collectLocalEndpoints()) {
		t.Fatalf("expected local endpoints to include public IPv6, got %+v", engA.collectLocalEndpoints())
	}

	if err := peerProvider.Publish(ctx, rendezvous.Beacon{
		Version:       1,
		Kind:          rendezvous.BeaconAnnounce,
		NetworkID:     engA.DecentralizedStatus().NetworkID,
		Source:        peerPub.String(),
		PolicyVersion: 2,
		NATKind:       nat.KindSymmetric.String(),
		Endpoints: []rendezvous.EndpointHint{
			{Proto: "udp", Addr: "[2606:4700:4700::20]:41641", IPv6: true},
			{Proto: "udp", Addr: "93.184.216.20:41641"},
		},
		Timestamp: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("Publish BeaconAnnounce with IPv6: %v", err)
	}

	waitUntil(t, 5*time.Second, "PeerStatus clears DirectBlockReason when public IPv6 is present", func() bool {
		st := engA.Status()
		if len(st.Peers) != 1 {
			return false
		}
		return st.Peers[0].DirectBlockReason == ""
	})
}

func TestDecentralizedRecoveryExportAndImportAdminTakeover(t *testing.T) {
	hub := newMockRendezvousHub()
	tmp := t.TempDir()

	engA, _ := newDecentralizedTestEngine(t, filepath.Join(tmp, "rec-a.json"), "recA", hub)
	defer engA.Close()

	engB, _ := newDecentralizedTestEngine(t, filepath.Join(tmp, "rec-b.json"), "recB", hub)
	defer engB.Close()

	engFresh, _ := newDecentralizedTestEngine(t, filepath.Join(tmp, "rec-fresh.json"), "recFresh", hub)
	defer engFresh.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Node A initializes network (policy v1) and invites Node B (policy v2).
	dsA, err := engA.InitDecentralized(ctx, DecentralizedInitRequest{
		Hostname: "admin-orig",
		AutoIPv6: true,
	})
	if err != nil {
		t.Fatalf("InitDecentralized: %v", err)
	}
	invB, _, err := engA.CreateDecentralizedInvite(10*time.Minute, true)
	if err != nil {
		t.Fatalf("CreateDecentralizedInvite: %v", err)
	}
	if _, err := engB.JoinDecentralized(ctx, DecentralizedJoinRequest{
		Invite:   invB,
		Hostname: "member-b",
	}); err != nil {
		t.Fatalf("JoinDecentralized(B): %v", err)
	}
	waitUntil(t, 8*time.Second, "Node B joins at policy v2", func() bool {
		ds := engB.DecentralizedStatus()
		return ds.Enabled && !ds.IsAdmin && ds.PolicyVersion == 2 && !ds.PendingApproval
	})

	// 2. Export recovery bundle from Node A and take Node A offline.
	blob, err := engA.ExportDecentralizedRecovery("s3cr3t-recovery-pass")
	if err != nil {
		t.Fatalf("ExportDecentralizedRecovery: %v", err)
	}
	if err := engA.Close(); err != nil {
		t.Fatalf("engA.Close: %v", err)
	}

	// 3. Import recovery on a brand-new node with no prior state: supersedes v1 (>= v2) and mints invites.
	dsFresh, err := engFresh.ImportDecentralizedRecovery(ctx, DecentralizedRecoveryImportRequest{
		Recovery:   blob,
		Passphrase: "s3cr3t-recovery-pass",
		Hostname:   "admin-fresh",
		AutoIPv6:   true,
	})
	if err != nil {
		t.Fatalf("engFresh.ImportDecentralizedRecovery: %v", err)
	}
	if !dsFresh.Enabled || !dsFresh.IsAdmin || dsFresh.NetworkID != dsA.NetworkID || dsFresh.PolicyVersion < 2 {
		t.Fatalf("unexpected fresh recovered admin status: %+v", dsFresh)
	}
	if uri, _, err := engFresh.CreateDecentralizedInvite(5*time.Minute, true); err != nil || uri == "" {
		t.Fatalf("recovered fresh admin failed to mint invite: uri=%q err=%v", uri, err)
	}

	// 4. Import recovery on existing member Node B (already at v2): preserves members and issues v3 (or MinVersion=5).
	dsB, err := engB.ImportDecentralizedRecovery(ctx, DecentralizedRecoveryImportRequest{
		Recovery:   blob,
		Passphrase: "s3cr3t-recovery-pass",
		Hostname:   "member-b",
		MinVersion: 5,
	})
	if err != nil {
		t.Fatalf("engB.ImportDecentralizedRecovery: %v", err)
	}
	if !dsB.Enabled || !dsB.IsAdmin || dsB.NetworkID != dsA.NetworkID || dsB.PolicyVersion != 5 {
		t.Fatalf("unexpected promoted member admin status: %+v", dsB)
	}
	if stB := engB.Status(); stB.State != "Running" || len(stB.Peers) != 1 {
		t.Fatalf("expected promoted admin Node B to preserve existing peer list, got state=%s peers=%d", stB.State, len(stB.Peers))
	}

	// Wrong passphrase must fail cleanly.
	if _, err := engFresh.ImportDecentralizedRecovery(ctx, DecentralizedRecoveryImportRequest{
		Recovery:   blob,
		Passphrase: "wrong-passphrase",
	}); err == nil {
		t.Fatal("expected error for wrong recovery passphrase")
	}
}
