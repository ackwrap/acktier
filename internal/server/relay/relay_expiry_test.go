package relay

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestRelaySessionClosesWhenOwnerAuthorizationExpires(t *testing.T) {
	keyA, _ := types.GeneratePrivateKey()
	keyB, _ := types.GeneratePrivateKey()
	pubA, pubB := keyA.Public(), keyB.Public()

	expiry := time.Now().Add(180 * time.Millisecond)
	srv := NewServer(nil, false)
	srv.SetAuthExpiry(func(key types.PublicKey, token string, now time.Time) (time.Time, bool) {
		if !now.Before(expiry) {
			return time.Time{}, false
		}
		return expiry, true
	})

	bindClient := func(pub types.PublicKey) (net.Conn, *bufio.Reader) {
		t.Helper()
		c1, c2 := net.Pipe()
		go srv.ServeConn(c2)
		if err := protocol.WriteFrame(c1, protocol.EncodeRelayBind(pub, "tok")); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c1)
		ack, err := protocol.ReadFrame(br)
		if err != nil {
			t.Fatal(err)
		}
		ok, _, err := protocol.DecodeRelayBindAck(ack)
		if err != nil || !ok {
			t.Fatalf("bind ack failed: ok=%v err=%v", ok, err)
		}
		return c1, br
	}

	connA, _ := bindClient(pubA)
	defer connA.Close()
	connB, brB := bindClient(pubB)
	defer connB.Close()

	// Before expiry, forwarding works.
	fwd := protocol.EncodeRelayForward(1, pubA, pubB, []byte("hello-before-expiry"))
	if err := protocol.WriteFrame(connA, fwd); err != nil {
		t.Fatal(err)
	}
	_ = connB.SetReadDeadline(time.Now().Add(time.Second))
	got, err := protocol.ReadFrame(brB)
	if err != nil {
		t.Fatalf("expected frame before expiry, got %v", err)
	}
	if _, _, _, inner, err := protocol.DecodeRelayForward(got); err != nil || string(inner) != "hello-before-expiry" {
		t.Fatalf("unexpected forwarded frame: %q (%v)", inner, err)
	}

	// Wait past authorization expiry; relay must stop forwarding and close both sessions.
	time.Sleep(240 * time.Millisecond)
	_ = protocol.WriteFrame(connA, protocol.EncodeRelayForward(1, pubA, pubB, []byte("after-expiry")))

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		clients, _, _ := srv.Stats()
		if clients == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	clients, _, _ := srv.Stats()
	t.Fatalf("expected expired relay sessions to close automatically, still connected=%d", clients)
}

func TestRelayRefreshAuthorizationsExtendsAndRevokesSessions(t *testing.T) {
	keyA, _ := types.GeneratePrivateKey()
	keyB, _ := types.GeneratePrivateKey()
	pubA, pubB := keyA.Public(), keyB.Public()

	initialExpiry := time.Now().Add(150 * time.Millisecond)
	srv := NewServer(nil, false)
	srv.SetAuthExpiry(func(key types.PublicKey, token string, now time.Time) (time.Time, bool) {
		return initialExpiry, true
	})

	bindClient := func(pub types.PublicKey) net.Conn {
		t.Helper()
		c1, c2 := net.Pipe()
		go srv.ServeConn(c2)
		if err := protocol.WriteFrame(c1, protocol.EncodeRelayBind(pub, "tok")); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c1)
		if _, err := protocol.ReadFrame(br); err != nil {
			t.Fatal(err)
		}
		return c1
	}

	connA := bindClient(pubA)
	defer connA.Close()
	connB := bindClient(pubB)
	defer connB.Close()

	// Renew A to +5s while revoking B.
	extendedExpiry := time.Now().Add(5 * time.Second)
	srv.RefreshAuthorizations(func(key types.PublicKey, now time.Time) (time.Time, bool) {
		if key == pubA {
			return extendedExpiry, true
		}
		return time.Time{}, false
	})

	// Wait past initialExpiry: B must be disconnected, while A stays connected due to extended expiry.
	time.Sleep(220 * time.Millisecond)
	clients, _, _ := srv.Stats()
	if clients != 1 {
		t.Fatalf("expected 1 renewed session remaining after refresh, got %d", clients)
	}
}

func TestRelayDisconnectIfSessionExpiredDoesNotCloseReconnectedSession(t *testing.T) {
	key, _ := types.GeneratePrivateKey()
	pub := key.Public()

	srv := NewServer(nil, false)
	now := time.Now()
	cOld1, cOld2 := net.Pipe()
	defer cOld1.Close()
	defer cOld2.Close()
	cNew1, cNew2 := net.Pipe()
	defer cNew1.Close()
	defer cNew2.Close()

	keyDef := sessionKey{tenantID: DefaultTenantID, nodeKey: pub}
	oldSess := &clientSession{
		tenantID: DefaultTenantID,
		nodeKey:  pub,
		conn:     cOld2,
		sendCh:   make(chan queuedFrame, 4),
		done:     make(chan struct{}),
	}
	oldSess.setExpiresAt(now.Add(-time.Second))

	newSess := &clientSession{
		tenantID: DefaultTenantID,
		nodeKey:  pub,
		conn:     cNew2,
		sendCh:   make(chan queuedFrame, 4),
		done:     make(chan struct{}),
	}
	newSess.setExpiresAt(now.Add(time.Hour))

	// Install newSess as the currently active session, then attempt stale cleanup of oldSess.
	srv.mu.Lock()
	srv.sessions[keyDef] = newSess
	srv.mu.Unlock()

	srv.disconnectIfSessionExpired(keyDef, oldSess, now)

	srv.mu.RLock()
	cur := srv.sessions[keyDef]
	srv.mu.RUnlock()
	if cur != newSess {
		t.Fatal("stale expired session cleanup removed freshly reconnected session")
	}
	select {
	case <-newSess.done:
		t.Fatal("stale expired session cleanup closed freshly reconnected session")
	default:
	}

	// Now expire newSess and verify cleanup DOES remove and close it when pointer matches.
	newSess.setExpiresAt(now.Add(-time.Second))
	srv.disconnectIfSessionExpired(keyDef, newSess, now)

	srv.mu.RLock()
	_, stillPresent := srv.sessions[keyDef]
	srv.mu.RUnlock()
	if stillPresent {
		t.Fatal("expected expired matching session to be removed")
	}
	select {
	case <-newSess.done:
	default:
		t.Fatal("expected expired matching session to be closed")
	}
}

func TestRelayPreAuthConcurrencyLimitProtectsCapacity(t *testing.T) {
	srv := NewServer(nil, false)
	srv.preAuthSem = make(chan struct{}, 2)

	// Hold 2 unauthenticated connections stalled before sending a bind frame.
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	defer c1a.Close()
	defer c2a.Close()
	go srv.ServeConn(c1b)
	go srv.ServeConn(c2b)

	// Wait until both pre-auth slots are occupied.
	deadline := time.Now().Add(time.Second)
	for len(srv.preAuthSem) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.preAuthSem) != 2 {
		t.Fatalf("expected 2 pre-auth slots occupied, got %d", len(srv.preAuthSem))
	}

	// Third unauthenticated connection must be rejected immediately.
	c3a, c3b := net.Pipe()
	defer c3a.Close()
	srv.ServeConn(c3b)
	_ = c3a.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var b [1]byte
	if _, err := c3a.Read(b[:]); err == nil {
		t.Fatal("expected 3rd unauthenticated relay connection to be closed immediately")
	}

	// Closing one stalled connection frees its pre-auth slot for a legitimate bind.
	_ = c1a.Close()
	deadline = time.Now().Add(time.Second)
	for len(srv.preAuthSem) >= 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := srv.AcquirePreAuth(); !ok {
		t.Fatal("expected pre-auth slot to become available after stalled connection closed")
	}
}
