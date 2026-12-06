package localapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

type testRendezvousHub struct {
	mu      sync.RWMutex
	clients map[string][]*testRendezvousClient
}

func newTestRendezvousHub() *testRendezvousHub {
	return &testRendezvousHub{clients: make(map[string][]*testRendezvousClient)}
}

func (h *testRendezvousHub) Factory() func([]byte, []string) (rendezvous.Provider, error) {
	return func(rvKey []byte, _ []string) (rendezvous.Provider, error) {
		return &testRendezvousClient{hub: h, topic: hex.EncodeToString(rvKey)}, nil
	}
}

func (h *testRendezvousHub) register(c *testRendezvousClient) {
	h.mu.Lock()
	h.clients[c.topic] = append(h.clients[c.topic], c)
	h.mu.Unlock()
}

func (h *testRendezvousHub) unregister(c *testRendezvousClient) {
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

func (h *testRendezvousHub) publish(topic string, b rendezvous.Beacon) {
	h.mu.RLock()
	targets := append([]*testRendezvousClient(nil), h.clients[topic]...)
	h.mu.RUnlock()
	for _, c := range targets {
		c.deliver(b)
	}
}

type testRendezvousClient struct {
	hub      *testRendezvousHub
	topic    string
	mu       sync.RWMutex
	closed   bool
	handlers []func(rendezvous.Beacon)
}

func (c *testRendezvousClient) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return rendezvous.ErrProviderClosed
	}
	c.mu.Unlock()
	c.hub.register(c)
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	return nil
}

func (c *testRendezvousClient) Publish(ctx context.Context, b rendezvous.Beacon) error {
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

func (c *testRendezvousClient) Subscribe(fn func(rendezvous.Beacon)) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.handlers = append(c.handlers, fn)
	c.mu.Unlock()
}

func (c *testRendezvousClient) Close() error {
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

func (c *testRendezvousClient) deliver(b rendezvous.Beacon) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return
	}
	hs := slices.Clone(c.handlers)
	c.mu.RUnlock()
	for _, h := range hs {
		go h(b)
	}
}

func newTestP2PLocalAPI(t *testing.T, dir, name string, hub *testRendezvousHub) (*Server, *engine.Engine, types.PublicKey) {
	t.Helper()
	st, err := state.LoadOrCreate(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	eng, err := engine.New(engine.Options{
		State:              st,
		TUN:                tun.NewMemoryDevice("mem-"+name, 1420),
		UDPConn:            udpConn,
		RendezvousProvider: hub.Factory(),
	})
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("engine.New: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	srv := NewServer(eng, "test-token-"+name)
	return srv, eng, st.Get().NodeKey.Public()
}

func doP2PReq(h http.Handler, token, method, path string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestP2PLocalAPIAuthAndLifecycle(t *testing.T) {
	hub := newTestRendezvousHub()
	tmp := t.TempDir()

	srvA, _, _ := newTestP2PLocalAPI(t, tmp, "admin", hub)
	srvB, _, keyB := newTestP2PLocalAPI(t, tmp, "member", hub)
	srvC, _, _ := newTestP2PLocalAPI(t, tmp, "recovered", hub)

	hA := srvA.Handler()
	hB := srvB.Handler()
	hC := srvC.Handler()

	// 1. Auth rejection: missing token, wrong token, browser Origin header.
	if rec := doP2PReq(hA, "", http.MethodGet, "/local/v1/p2p/status", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
	if rec := doP2PReq(hA, "wrong-token", http.MethodPost, "/local/v1/p2p/init", map[string]any{}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}
	originReq := httptest.NewRequest(http.MethodGet, "/local/v1/p2p/status", nil)
	originReq.Header.Set("Authorization", "Bearer "+srvA.Token())
	originReq.Header.Set("Origin", "https://evil.example")
	originRec := httptest.NewRecorder()
	hA.ServeHTTP(originRec, originReq)
	if originRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with Origin header, got %d", originRec.Code)
	}

	// 2. Initial status is disabled; inviting before init returns 409 Conflict.
	rec := doP2PReq(hA, srvA.Token(), http.MethodGet, "/local/v1/p2p/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status before init: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var st engine.DecentralizedStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.Enabled {
		t.Fatalf("expected disabled status, got err=%v st=%+v", err, st)
	}
	if rec := doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/invite", map[string]any{}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for invite before init, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Init decentralized mesh on A.
	rec = doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/init", engine.DecentralizedInitRequest{
		Hostname: "admin-node",
		AutoIPv6: true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("init failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode init status: %v", err)
	}
	if !st.Enabled || !st.IsAdmin || st.PolicyVersion != 1 || st.NetworkID == "" {
		t.Fatalf("unexpected init status: %+v", st)
	}

	// 4. Create manual-approval invite on A.
	if rec := doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/invite", map[string]any{"ttlSeconds": -1}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative ttlSeconds, got %d", rec.Code)
	}
	rec = doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/invite", map[string]any{
		"ttlSeconds":  300,
		"autoApprove": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("invite failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		URI         string    `json:"uri"`
		JoinCode    string    `json:"joinCode"`
		NetworkID   string    `json:"networkId"`
		ExpiresAt   time.Time `json:"expiresAt"`
		AutoApprove bool      `json:"autoApprove"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &invResp); err != nil {
		t.Fatalf("decode invite response: %v", err)
	}
	if invResp.URI == "" || invResp.JoinCode == "" || invResp.NetworkID != st.NetworkID || invResp.AutoApprove {
		t.Fatalf("unexpected invite response: %+v", invResp)
	}

	// 5. Reject bad invite URI on B, then join with real invite.
	if rec := doP2PReq(hB, srvB.Token(), http.MethodPost, "/local/v1/p2p/join", map[string]any{"invite": "not-an-invite"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad invite, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doP2PReq(hB, srvB.Token(), http.MethodPost, "/local/v1/p2p/join", engine.DecentralizedJoinRequest{
		Invite:   invResp.URI,
		Hostname: "member-node",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("join failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}

	// Wait for B to appear in A's pendingJoins.
	waitForCondition(t, 5*time.Second, "member-node pending join on admin", func() bool {
		r := doP2PReq(hA, srvA.Token(), http.MethodGet, "/local/v1/p2p/status", nil)
		if r.Code != http.StatusOK {
			return false
		}
		var cur engine.DecentralizedStatus
		if json.Unmarshal(r.Body.Bytes(), &cur) != nil {
			return false
		}
		for _, pj := range cur.PendingJoins {
			if pj.NodeKey == keyB {
				return true
			}
		}
		return false
	})

	// 6. Approve B on A (invalid key -> 400, non-admin -> 409, valid -> 200 v2).
	if rec := doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/approve", map[string]any{"nodeKey": "bad-key"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid approve key, got %d", rec.Code)
	}
	if rec := doP2PReq(hB, srvB.Token(), http.MethodPost, "/local/v1/p2p/approve", map[string]any{"nodeKey": keyB.String()}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for approve on non-admin, got %d", rec.Code)
	}
	rec = doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/approve", map[string]any{"nodeKey": keyB.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var approvedSt engine.DecentralizedStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &approvedSt); err != nil || approvedSt.PolicyVersion != 2 {
		t.Fatalf("expected policy v2 after approve, err=%v st=%+v", err, approvedSt)
	}

	// Wait for B to receive v2.
	waitForCondition(t, 8*time.Second, "member receives v2 policy", func() bool {
		r := doP2PReq(hB, srvB.Token(), http.MethodGet, "/local/v1/p2p/status", nil)
		var cur engine.DecentralizedStatus
		return r.Code == http.StatusOK && json.Unmarshal(r.Body.Bytes(), &cur) == nil && cur.PolicyVersion == 2 && !cur.PendingApproval
	})

	// 7. Revoke B on A (policy v3).
	rec = doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/revoke", map[string]any{"nodeKey": keyB.String()})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var revokedSt engine.DecentralizedStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &revokedSt); err != nil || revokedSt.PolicyVersion != 3 {
		t.Fatalf("expected policy v3 after revoke, err=%v st=%+v", err, revokedSt)
	}

	// 8. Export recovery on A (empty passphrase -> 400, non-admin -> 409, valid -> 200).
	if rec := doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/recovery/export", map[string]any{"passphrase": ""}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty export passphrase, got %d", rec.Code)
	}
	if rec := doP2PReq(hB, srvB.Token(), http.MethodPost, "/local/v1/p2p/recovery/export", map[string]any{"passphrase": "secret"}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for export on non-admin, got %d", rec.Code)
	}
	rec = doP2PReq(hA, srvA.Token(), http.MethodPost, "/local/v1/p2p/recovery/export", map[string]any{"passphrase": "backup-pass"})
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery export failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var expResp struct {
		Recovery json.RawMessage `json:"recovery"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &expResp); err != nil || len(expResp.Recovery) == 0 {
		t.Fatalf("unexpected recovery export response: err=%v body=%s", err, rec.Body.String())
	}

	// 9. Import recovery on C (wrong passphrase -> 400, valid -> 200 with admin=true and minVersion=4).
	if rec := doP2PReq(hC, srvC.Token(), http.MethodPost, "/local/v1/p2p/recovery/import", map[string]any{
		"recovery":   expResp.Recovery,
		"passphrase": "wrong-pass",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong import passphrase, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doP2PReq(hC, srvC.Token(), http.MethodPost, "/local/v1/p2p/recovery/import", map[string]any{
		"recovery":   expResp.Recovery,
		"passphrase": "backup-pass",
		"hostname":   "recovered-admin",
		"minVersion": 4,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("recovery import failed: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var recSt engine.DecentralizedStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &recSt); err != nil {
		t.Fatalf("decode recovery import status: %v", err)
	}
	if !recSt.Enabled || !recSt.IsAdmin || recSt.NetworkID != st.NetworkID || recSt.PolicyVersion != 4 {
		t.Fatalf("unexpected recovered status: %+v", recSt)
	}
}
