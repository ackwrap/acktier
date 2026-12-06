package relay

import (
	"bytes"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func bindTenantRelayClient(t *testing.T, srv *Server, key types.PublicKey, token string) net.Conn {
	t.Helper()
	conn, ok, msg := tryBindTenantRelayClient(t, srv, key, token)
	if !ok {
		t.Fatalf("bind failed for token %q: msg=%q", token, msg)
	}
	return conn
}

func tryBindTenantRelayClient(t *testing.T, srv *Server, key types.PublicKey, token string) (net.Conn, bool, string) {
	t.Helper()
	client, server := net.Pipe()
	go srv.ServeConn(server)
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if err := protocol.WriteFrame(client, protocol.EncodeRelayBind(key, token)); err != nil {
		_ = client.Close()
		t.Fatalf("write bind: %v", err)
	}
	ack, err := protocol.ReadFrame(client)
	if err != nil {
		_ = client.Close()
		t.Fatalf("read bind ack: %v", err)
	}
	ok, msg, err := protocol.DecodeRelayBindAck(ack)
	if err != nil {
		_ = client.Close()
		t.Fatalf("decode bind ack: %v", err)
	}
	if !ok {
		_ = client.Close()
		return nil, false, msg
	}
	_ = client.SetDeadline(time.Time{})
	t.Cleanup(func() { _ = client.Close() })
	return client, true, msg
}

func syncRelayReader(t *testing.T, conn net.Conn, key types.PublicKey) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if err := protocol.WriteFrame(conn, protocol.EncodeProbePacket(protocol.PacketPing, key, 42, time.Now().UnixNano(), "")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	reply, err := protocol.ReadFrame(conn)
	if err != nil {
		t.Fatalf("read pong: %v", err)
	}
	if kind, _, _, err := protocol.ParseHeader(reply); err != nil || kind != protocol.PacketPong {
		t.Fatalf("expected pong, got kind=%v err=%v", kind, err)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, check func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func newPrefixTenantRelayServer() *Server {
	srv := NewServer(nil, false)
	srv.SetTenantAuth(func(_ types.PublicKey, token string) (string, bool) {
		switch {
		case strings.HasPrefix(token, "tenant-a:"):
			return "tenant-a", true
		case strings.HasPrefix(token, "tenant-b:"):
			return "tenant-b", true
		default:
			return "", false
		}
	})
	return srv
}

func TestRelayTenantForwardingIsolationAndStats(t *testing.T) {
	srv := newPrefixTenantRelayServer()

	keyA1 := types.PublicKey{1}
	keyA2 := types.PublicKey{2}
	keyB1 := types.PublicKey{3}

	connA1 := bindTenantRelayClient(t, srv, keyA1, "tenant-a:n1")
	connA2 := bindTenantRelayClient(t, srv, keyA2, "tenant-a:n2")
	connB1 := bindTenantRelayClient(t, srv, keyB1, "tenant-b:n1")

	// 1. Same-tenant forwarding succeeds (tenant-a: A1 -> A2).
	wantPayload := []byte("hello-same-tenant")
	fwdSame := protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyA1, keyA2, wantPayload)
	if err := protocol.WriteFrame(connA1, fwdSame); err != nil {
		t.Fatalf("write same-tenant forward: %v", err)
	}
	_ = connA2.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotFrame, err := protocol.ReadFrame(connA2)
	if err != nil {
		t.Fatalf("read same-tenant forward: %v", err)
	}
	_, src, dst, inner, err := protocol.DecodeRelayForward(gotFrame)
	if err != nil || src != keyA1 || dst != keyA2 || !bytes.Equal(inner, wantPayload) {
		t.Fatalf("unexpected same-tenant frame: src=%v dst=%v inner=%q err=%v", src, dst, inner, err)
	}

	// 2. Cross-tenant forwarding (tenant-a A1 -> tenant-b B1) MUST be strictly dropped.
	fwdCross := protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyA1, keyB1, []byte("forbidden-cross-tenant"))
	if err := protocol.WriteFrame(connA1, fwdCross); err != nil {
		t.Fatalf("write cross-tenant forward: %v", err)
	}
	// Synchronize with A1's reader loop so the cross-tenant frame is definitely processed.
	syncRelayReader(t, connA1, keyA1)

	// Verify B1 received nothing.
	_ = connB1.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if leaked, err := protocol.ReadFrame(connB1); err == nil {
		t.Fatalf("SECURITY VIOLATION: cross-tenant frame leaked to tenant-b: %x", leaked)
	}
	_ = connB1.SetReadDeadline(time.Time{})

	// Verify CrossTenantDrops and per-tenant stats.
	if got := srv.CrossTenantDrops.Load(); got != 1 {
		t.Fatalf("CrossTenantDrops=%d, want 1", got)
	}
	statsA := srv.TenantStats("tenant-a")
	statsB := srv.TenantStats("tenant-b")
	if statsA.ActiveSessions != 2 || statsA.ForwardedFrames != 1 || statsA.ForwardedBytes != uint64(len(fwdSame)) || statsA.CrossTenantDrops != 1 {
		t.Fatalf("unexpected tenant-a stats: %+v", statsA)
	}
	if statsB.ActiveSessions != 1 || statsB.ForwardedFrames != 0 || statsB.ForwardedBytes != 0 || statsB.CrossTenantDrops != 0 {
		t.Fatalf("unexpected tenant-b stats: %+v", statsB)
	}
}

func TestRelaySharedPublicKeyAcrossTenantsAndDisconnectTenantNode(t *testing.T) {
	srv := newPrefixTenantRelayServer()

	sharedKey := types.PublicKey{9, 9, 9}
	peerA := types.PublicKey{10}
	peerB := types.PublicKey{20}

	// Both tenants bind the EXACT same PublicKey with different tenant tokens.
	connSharedA := bindTenantRelayClient(t, srv, sharedKey, "tenant-a:shared")
	connSharedB := bindTenantRelayClient(t, srv, sharedKey, "tenant-b:shared")
	connPeerA := bindTenantRelayClient(t, srv, peerA, "tenant-a:peer")
	connPeerB := bindTenantRelayClient(t, srv, peerB, "tenant-b:peer")

	if got := srv.TenantStats("tenant-a").ActiveSessions; got != 2 {
		t.Fatalf("tenant-a ActiveSessions=%d, want 2", got)
	}
	if got := srv.TenantStats("tenant-b").ActiveSessions; got != 2 {
		t.Fatalf("tenant-b ActiveSessions=%d, want 2", got)
	}

	// Forward from peerA -> sharedKey: must arrive ONLY on connSharedA.
	msgA := []byte("for-shared-in-tenant-a")
	if err := protocol.WriteFrame(connPeerA, protocol.EncodeRelayForward(protocol.DefaultHopTTL, peerA, sharedKey, msgA)); err != nil {
		t.Fatalf("write peerA -> sharedKey: %v", err)
	}
	_ = connSharedA.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotA, err := protocol.ReadFrame(connSharedA)
	if err != nil {
		t.Fatalf("connSharedA read failed: %v", err)
	}
	if _, _, _, inner, err := protocol.DecodeRelayForward(gotA); err != nil || !bytes.Equal(inner, msgA) {
		t.Fatalf("connSharedA got %q err=%v, want %q", inner, err, msgA)
	}
	_ = connSharedB.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if leaked, err := protocol.ReadFrame(connSharedB); err == nil {
		t.Fatalf("SECURITY VIOLATION: tenant-a frame delivered to tenant-b sharedKey: %x", leaked)
	}
	_ = connSharedB.SetReadDeadline(time.Time{})

	// Forward from peerB -> sharedKey: must arrive ONLY on connSharedB.
	msgB := []byte("for-shared-in-tenant-b")
	if err := protocol.WriteFrame(connPeerB, protocol.EncodeRelayForward(protocol.DefaultHopTTL, peerB, sharedKey, msgB)); err != nil {
		t.Fatalf("write peerB -> sharedKey: %v", err)
	}
	_ = connSharedB.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotB, err := protocol.ReadFrame(connSharedB)
	if err != nil {
		t.Fatalf("connSharedB read failed: %v", err)
	}
	if _, _, _, inner, err := protocol.DecodeRelayForward(gotB); err != nil || !bytes.Equal(inner, msgB) {
		t.Fatalf("connSharedB got %q err=%v, want %q", inner, err, msgB)
	}

	// DisconnectTenantNode("tenant-a", sharedKey) must ONLY disconnect tenant-a's session.
	srv.DisconnectTenantNode("tenant-a", sharedKey)

	_ = connSharedA.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := protocol.ReadFrame(connSharedA); err == nil {
		t.Fatal("expected tenant-a sharedKey session to be closed")
	}
	if got := srv.TenantStats("tenant-a").ActiveSessions; got != 1 {
		t.Fatalf("tenant-a ActiveSessions=%d after disconnect, want 1", got)
	}
	if got := srv.TenantStats("tenant-b").ActiveSessions; got != 2 {
		t.Fatalf("tenant-b ActiveSessions=%d after tenant-a disconnect, want 2", got)
	}

	// tenant-b's sharedKey session must still be completely alive and functional.
	syncRelayReader(t, connSharedB, sharedKey)
	msgB2 := []byte("still-alive-in-tenant-b")
	if err := protocol.WriteFrame(connPeerB, protocol.EncodeRelayForward(protocol.DefaultHopTTL, peerB, sharedKey, msgB2)); err != nil {
		t.Fatalf("write peerB -> sharedKey after tenant-a disconnect: %v", err)
	}
	_ = connSharedB.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotB2, err := protocol.ReadFrame(connSharedB)
	if err != nil {
		t.Fatalf("connSharedB read after tenant-a disconnect failed: %v", err)
	}
	if _, _, _, inner, err := protocol.DecodeRelayForward(gotB2); err != nil || !bytes.Equal(inner, msgB2) {
		t.Fatalf("connSharedB got %q err=%v, want %q", inner, err, msgB2)
	}
}

func TestRelayDisconnectTenantIsolatesOtherTenants(t *testing.T) {
	srv := newPrefixTenantRelayServer()

	connA1 := bindTenantRelayClient(t, srv, types.PublicKey{1}, "tenant-a:1")
	connA2 := bindTenantRelayClient(t, srv, types.PublicKey{2}, "tenant-a:2")
	keyB1 := types.PublicKey{3}
	connB1 := bindTenantRelayClient(t, srv, keyB1, "tenant-b:1")

	srv.DisconnectTenant("tenant-a")

	for i, c := range []net.Conn{connA1, connA2} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := protocol.ReadFrame(c); err == nil {
			t.Fatalf("expected tenant-a session %d to close", i+1)
		}
	}

	waitForCondition(t, time.Second, func() bool {
		return srv.TenantStats("tenant-a").ActiveSessions == 0
	}, "tenant-a active sessions to reach 0")

	if got := srv.TenantStats("tenant-b").ActiveSessions; got != 1 {
		t.Fatalf("tenant-b ActiveSessions=%d, want 1", got)
	}
	syncRelayReader(t, connB1, keyB1)
}

func TestRelayTenantMaxSessionsQuota(t *testing.T) {
	srv := newPrefixTenantRelayServer()
	srv.SetTenantQuota("tenant-a", TenantQuota{MaxSessions: 1})

	keyA1 := types.PublicKey{1}
	keyA2 := types.PublicKey{2}
	keyB1 := types.PublicKey{3}
	keyB2 := types.PublicKey{4}

	// First session in tenant-a succeeds.
	_ = bindTenantRelayClient(t, srv, keyA1, "tenant-a:1")

	// Second distinct session in tenant-a is rejected cleanly.
	if _, ok, msg := tryBindTenantRelayClient(t, srv, keyA2, "tenant-a:2"); ok {
		t.Fatal("expected 2nd distinct session in tenant-a to be rejected by MaxSessions=1")
	} else if msg != "tenant_session_quota_exceeded" {
		t.Fatalf("unexpected rejection reason %q, want tenant_session_quota_exceeded", msg)
	}
	if got := srv.TenantStats("tenant-a").QuotaRejectedBinds; got != 1 {
		t.Fatalf("QuotaRejectedBinds=%d, want 1", got)
	}

	// Reconnecting the SAME nodeKey in tenant-a replaces in place and succeeds.
	connA1Reconnect := bindTenantRelayClient(t, srv, keyA1, "tenant-a:1")
	syncRelayReader(t, connA1Reconnect, keyA1)
	if got := srv.TenantStats("tenant-a").ActiveSessions; got != 1 {
		t.Fatalf("tenant-a ActiveSessions=%d after reconnect, want 1", got)
	}

	// tenant-b connects unimpeded with multiple sessions.
	connB1 := bindTenantRelayClient(t, srv, keyB1, "tenant-b:1")
	connB2 := bindTenantRelayClient(t, srv, keyB2, "tenant-b:2")
	syncRelayReader(t, connB1, keyB1)
	syncRelayReader(t, connB2, keyB2)
	if got := srv.TenantStats("tenant-b").ActiveSessions; got != 2 {
		t.Fatalf("tenant-b ActiveSessions=%d, want 2", got)
	}
}

func TestRelayTenantRefreshAuthorizations(t *testing.T) {
	srv := newPrefixTenantRelayServer()

	var revokeTenantA atomic.Bool
	srv.SetTenantAuthExpiry(func(tenantID string, _ types.PublicKey, now time.Time) (time.Time, bool) {
		if tenantID == "tenant-a" && revokeTenantA.Load() {
			return time.Time{}, false
		}
		return now.Add(time.Hour), true
	})

	keyA := types.PublicKey{11}
	keyB := types.PublicKey{12}
	connA := bindTenantRelayClient(t, srv, keyA, "tenant-a:11")
	connB := bindTenantRelayClient(t, srv, keyB, "tenant-b:12")

	revokeTenantA.Store(true)
	srv.RefreshTenantAuthorizations("tenant-a")

	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := protocol.ReadFrame(connA); err == nil {
		t.Fatal("expected tenant-a session to close after RefreshTenantAuthorizations")
	}
	waitForCondition(t, time.Second, func() bool {
		return srv.TenantStats("tenant-a").ActiveSessions == 0
	}, "tenant-a revoked session cleanup")

	if got := srv.TenantStats("tenant-b").ActiveSessions; got != 1 {
		t.Fatalf("tenant-b ActiveSessions=%d, want 1", got)
	}
	syncRelayReader(t, connB, keyB)
}

func TestTenantExpiryRequiresCredentialCheck(t *testing.T) {
	s := NewServer(nil, false)
	now := time.Now()
	s.SetTenantAuthExpiry(func(string, types.PublicKey, time.Time) (time.Time, bool) {
		return now.Add(time.Hour), true
	})
	key := types.PublicKey{1}
	if _, _, ok := s.authenticateBindLocked(key, "", now); ok {
		t.Fatal("membership alone authorized a bind")
	}
	earlier := now.Add(time.Minute)
	s.SetAuthExpiry(func(_ types.PublicKey, token string, _ time.Time) (time.Time, bool) {
		return earlier, token == "valid"
	})
	if _, _, ok := s.authenticateBindLocked(key, "", now); ok {
		t.Fatal("tenant expiry displaced credential authentication")
	}
	if _, exp, ok := s.authenticateBindLocked(key, "valid", now); !ok || !exp.Equal(earlier) {
		t.Fatal("bind did not retain the earlier credential deadline")
	}
}

func TestRelayTenantBufferAndRateQuotas(t *testing.T) {
	srv := newPrefixTenantRelayServer()

	// 1. Verify MaxBufferBytes enforces tenant-level queue budget and releases on close.
	srv.SetTenantQuota("tenant-a", TenantQuota{MaxBufferBytes: 4096})
	tsA := func() *tenantState {
		srv.mu.RLock()
		defer srv.mu.RUnlock()
		return srv.tenants["tenant-a"]
	}()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sess := &clientSession{
		tenantID: "tenant-a",
		tenant:   tsA,
		nodeKey:  types.PublicKey{50},
		conn:     c2,
		sendCh:   make(chan queuedFrame, 16),
		done:     make(chan struct{}),
	}
	if !sess.enqueue(queuedFrame{data: make([]byte, 3000)}) {
		t.Fatal("first frame under tenant MaxBufferBytes should enqueue")
	}
	if sess.enqueue(queuedFrame{data: make([]byte, 2000)}) {
		t.Fatal("second frame exceeding tenant MaxBufferBytes must be rejected")
	}
	if got := srv.TenantStats("tenant-a").BufferQuotaDrops; got != 1 {
		t.Fatalf("BufferQuotaDrops=%d, want 1", got)
	}
	sess.close()
	if got := tsA.queuedBytes.Load(); got != 0 {
		t.Fatalf("tenant queuedBytes=%d after session close, want 0", got)
	}

	// 2. Verify MaxBytesPerSec rate-limits tenant-a without affecting tenant-b.
	fixedNow := time.Now()
	srv.nowFn = func() time.Time { return fixedNow }
	srv.SetTenantQuota("tenant-a", TenantQuota{MaxBytesPerSec: 200})

	keyA1, keyA2 := types.PublicKey{61}, types.PublicKey{62}
	keyB1, keyB2 := types.PublicKey{71}, types.PublicKey{72}
	connA1 := bindTenantRelayClient(t, srv, keyA1, "tenant-a:61")
	connA2 := bindTenantRelayClient(t, srv, keyA2, "tenant-a:62")
	connB1 := bindTenantRelayClient(t, srv, keyB1, "tenant-b:71")
	connB2 := bindTenantRelayClient(t, srv, keyB2, "tenant-b:72")

	// Frame size is header + 64B keys + 100B payload (~170 bytes): 1st passes, 2nd exceeds 200 B/s.
	payload := make([]byte, 100)
	fwd1 := protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyA1, keyA2, payload)
	if err := protocol.WriteFrame(connA1, fwd1); err != nil {
		t.Fatalf("write tenant-a frame 1: %v", err)
	}
	if err := protocol.WriteFrame(connA1, fwd1); err != nil {
		t.Fatalf("write tenant-a frame 2: %v", err)
	}
	_ = connA2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := protocol.ReadFrame(connA2); err != nil {
		t.Fatalf("expected 1st tenant-a frame: %v", err)
	}
	syncRelayReader(t, connA1, keyA1)
	if got := srv.TenantStats("tenant-a").RateLimitDrops; got != 1 {
		t.Fatalf("tenant-a RateLimitDrops=%d, want 1", got)
	}

	// tenant-b forwards unimpeded even while tenant-a is throttled.
	fwdB := protocol.EncodeRelayForward(protocol.DefaultHopTTL, keyB1, keyB2, payload)
	for range 3 {
		if err := protocol.WriteFrame(connB1, fwdB); err != nil {
			t.Fatalf("write tenant-b frame: %v", err)
		}
		_ = connB2.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := protocol.ReadFrame(connB2); err != nil {
			t.Fatalf("read tenant-b frame: %v", err)
		}
	}
	if got := srv.TenantStats("tenant-b").ForwardedFrames; got != 3 {
		t.Fatalf("tenant-b ForwardedFrames=%d, want 3", got)
	}
}
