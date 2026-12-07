package control

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

// syncStreamRecorder is a concurrency-safe http.ResponseWriter + http.Flusher
// for testing long-lived map streams inside testing/synctest bubbles.
type syncStreamRecorder struct {
	mu          sync.Mutex
	header      http.Header
	code        int
	wroteHeader bool
	buf         bytes.Buffer
}

func newSyncStreamRecorder() *syncStreamRecorder {
	return &syncStreamRecorder{header: make(http.Header)}
}

func (r *syncStreamRecorder) Header() http.Header { return r.header }

func (r *syncStreamRecorder) WriteHeader(code int) {
	r.mu.Lock()
	if !r.wroteHeader {
		r.code = code
		r.wroteHeader = true
	}
	r.mu.Unlock()
}

func (r *syncStreamRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	if !r.wroteHeader {
		r.code = http.StatusOK
		r.wroteHeader = true
	}
	n, err := r.buf.Write(p)
	r.mu.Unlock()
	return n, err
}

func (r *syncStreamRecorder) Flush() {}

func (r *syncStreamRecorder) statusCode() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.wroteHeader {
		return http.StatusOK
	}
	return r.code
}

func (r *syncStreamRecorder) takeEvents(t *testing.T) []types.MapStreamEvent {
	t.Helper()
	r.mu.Lock()
	raw := append([]byte(nil), r.buf.Bytes()...)
	r.buf.Reset()
	r.mu.Unlock()
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var out []types.MapStreamEvent
	for {
		var ev types.MapStreamEvent
		err := dec.Decode(&ev)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode stream event: %v (raw=%q)", err, string(raw))
		}
		out = append(out, ev)
	}
	return out
}

func (r *syncStreamRecorder) bytesLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Len()
}

func TestMapStreamRateLimitBurstAndProtectsActiveStream(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{}, st)
	defer srv.Close()
	srv.hbMinInterval = time.Millisecond
	srv.hbBurst = 64
	srv.broadcastCoalesce = 10 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nk, tok := registerLegacyTestNode(t, ts, pak.Key, "rate-node", []types.Endpoint{
		{Proto: types.ProtoUDP, Addr: "203.0.113.10:15664"},
	})
	streamURL := ts.URL + "/api/v1/node/map/stream?nodeKey=" + url.QueryEscape(nk.String())

	// Unauthenticated requests MUST return 401 and NEVER consume the node's rate-limit bucket.
	for i := range 5 {
		req, _ := http.NewRequest(http.MethodGet, streamURL, nil)
		req.Header.Set("Authorization", "Bearer invalid-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("unauth request %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth request %d status=%d, want 401", i, resp.StatusCode)
		}
	}
	if got := srv.MapTrafficStats().RateLimited; got != 0 {
		t.Fatalf("unauth requests incremented RateLimited=%d, want 0", got)
	}

	openStream := func(ctx context.Context) (*http.Response, *bufio.Reader) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, streamURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("expected 200 OK, got %d body=%s", resp.StatusCode, raw)
		}
		br := bufio.NewReader(resp.Body)
		line, err := br.ReadBytes('\n')
		if err != nil || len(line) == 0 {
			resp.Body.Close()
			t.Fatalf("read initial netmap: err=%v len=%d", err, len(line))
		}
		return resp, br
	}

	// Burst of 3 connects must all succeed. Keep the 3rd stream open and healthy.
	ctx1, cancel1 := context.WithCancel(context.Background())
	resp1, _ := openStream(ctx1)
	cancel1()
	resp1.Body.Close()

	ctx2, cancel2 := context.WithCancel(context.Background())
	resp2, _ := openStream(ctx2)
	cancel2()
	resp2.Body.Close()

	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	resp3, br3 := openStream(ctx3)
	defer resp3.Body.Close()

	statsBefore := srv.MapTrafficStats()
	if statsBefore.InitMapsSent != 3 || statsBefore.InitMapBytes == 0 {
		t.Fatalf("after 3 connects: InitMapsSent=%d InitMapBytes=%d, want 3 and >0",
			statsBefore.InitMapsSent, statsBefore.InitMapBytes)
	}

	// 4th connect within the burst window MUST be rejected with 429 + Retry-After,
	// MUST NOT kick stream #3, MUST NOT build/send an initial map, and MUST NOT alter online state.
	req4, _ := http.NewRequest(http.MethodGet, streamURL, nil)
	req4.Header.Set("Authorization", "Bearer "+tok)
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	resp4.Body.Close()
	if resp4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("4th connect status=%d, want 429", resp4.StatusCode)
	}
	retrySecs, err := strconv.Atoi(resp4.Header.Get("Retry-After"))
	if err != nil || retrySecs < 1 || retrySecs > 30 {
		t.Fatalf("Retry-After=%q (parsed=%d err=%v), want 1..30", resp4.Header.Get("Retry-After"), retrySecs, err)
	}

	statsAfter := srv.MapTrafficStats()
	if statsAfter.RateLimited != 1 {
		t.Fatalf("RateLimited=%d, want 1", statsAfter.RateLimited)
	}
	if statsAfter.InitMapsSent != statsBefore.InitMapsSent || statsAfter.InitMapBytes != statsBefore.InitMapBytes {
		t.Fatalf("rate-limited connect built/sent init map: before=(%d,%dB) after=(%d,%dB)",
			statsBefore.InitMapsSent, statsBefore.InitMapBytes, statsAfter.InitMapsSent, statsAfter.InitMapBytes)
	}
	if p, ok := srv.Presence().Get(store.DefaultTenantID, nk); !ok || !p.Online {
		t.Fatalf("node presence altered by 429: ok=%v online=%v", ok, p.Online)
	}
	srv.subMu.RLock()
	activeSubs := len(srv.subscribers)
	pendingOffline := len(srv.offlineTimers)
	srv.subMu.RUnlock()
	if activeSubs != 1 || pendingOffline != 0 {
		t.Fatalf("activeSubs=%d pendingOffline=%d, want 1 and 0", activeSubs, pendingOffline)
	}

	// Prove existing stream #3 is still healthy and receives a live broadcast.
	postTestHeartbeat(t, ts, tok, types.HeartbeatRequest{
		NodeKey:         nk,
		Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.11:15664"}},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	lineCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		line, err := br3.ReadBytes('\n')
		if err != nil {
			errCh <- err
			return
		}
		lineCh <- line
	}()
	select {
	case err := <-errCh:
		t.Fatalf("existing healthy stream #3 failed after 429: %v", err)
	case line := <-lineCh:
		var ev types.MapStreamEvent
		if err := json.Unmarshal(line, &ev); err != nil || ev.Type != "netmap" || ev.NetMap == nil {
			t.Fatalf("unexpected broadcast event on stream #3: err=%v line=%s", err, string(line))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live broadcast on existing stream #3")
	}

	statsFinal := srv.MapTrafficStats()
	if statsFinal.BroadcastMapsSent != 1 || statsFinal.BroadcastMapBytes == 0 {
		t.Fatalf("BroadcastMapsSent=%d BroadcastMapBytes=%d, want 1 and >0",
			statsFinal.BroadcastMapsSent, statsFinal.BroadcastMapBytes)
	}
}

func TestMapStreamRateLimitExtendsOfflineGraceWithoutFalseOffline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, err := store.NewFileStore("")
		if err != nil {
			t.Fatal(err)
		}
		srv := NewServer(Config{}, st)
		defer func() {
			srv.Close()
			st.Close()
		}()
		// Explicitly assert defaults are 30s grace, 3 burst, 30s refill.
		if srv.offlineGracePeriod != 30*time.Second || srv.mapStreamRateBurst != 3 || srv.mapStreamRateRefill != 30*time.Second {
			t.Fatalf("unexpected defaults: grace=%v burst=%v refill=%v",
				srv.offlineGracePeriod, srv.mapStreamRateBurst, srv.mapStreamRateRefill)
		}

		pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		mk, _ := types.GeneratePrivateKey()
		nk, _ := types.GeneratePrivateKey()
		regBody, _ := json.Marshal(types.RegisterRequest{
			MachineKey: mk.Public(),
			NodeKey:    nk.Public(),
			Hostname:   "grace-collision-node",
			AuthKey:    pak.Key,
		})
		regReq := httptest.NewRequest(http.MethodPost, "/api/v1/node/register", bytes.NewReader(regBody))
		regRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(regRec, regReq)
		if regRec.Code != http.StatusOK {
			t.Fatalf("register status=%d body=%s", regRec.Code, regRec.Body.String())
		}
		var rr types.RegisterResponse
		if err := json.Unmarshal(regRec.Body.Bytes(), &rr); err != nil {
			t.Fatal(err)
		}
		nodeID := rr.NetMap.Self.ID
		streamPath := "/api/v1/node/map/stream?nodeKey=" + url.QueryEscape(nk.Public().String())

		startStream := func() (context.CancelFunc, *syncStreamRecorder, chan struct{}) {
			t.Helper()
			ctx, cancel := context.WithCancel(t.Context())
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, streamPath, nil)
			req.Header.Set("Authorization", "Bearer "+rr.NodeToken)
			rec := newSyncStreamRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.handleNodeMapStream(rec, req)
			}()
			synctest.Wait()
			return cancel, rec, done
		}
		isOnline := func() bool {
			p, ok := srv.Presence().Get(store.DefaultTenantID, nk.Public())
			return ok && p.Online
		}

		// Burn 3 burst tokens (connects 1, 2, 3).
		for i := range 3 {
			cancel, rec, done := startStream()
			if rec.statusCode() != http.StatusOK {
				t.Fatalf("burst connect %d status=%d, want 200", i+1, rec.statusCode())
			}
			if evs := rec.takeEvents(t); len(evs) != 1 || evs[0].Type != "netmap" {
				t.Fatalf("burst connect %d initial events=%d, want 1 netmap", i+1, len(evs))
			}
			cancel()
			<-done
			synctest.Wait()
		}

		// Stream 3 just closed -> 30s offline grace timer is now armed and node is still online.
		if !isOnline() {
			t.Fatal("node should still be online during offline grace window")
		}
		srv.subMu.RLock()
		hasTimer := srv.offlineTimers[nodeID] != nil
		srv.subMu.RUnlock()
		if !hasTimer {
			t.Fatal("expected offline grace timer to be armed after stream close")
		}
		baseBroadcasts := srv.broadcastCount.Load()

		// Reconnect immediately -> 429 with Retry-After: 30; offline timer MUST be extended.
		req4 := httptest.NewRequest(http.MethodGet, streamPath, nil)
		req4.Header.Set("Authorization", "Bearer "+rr.NodeToken)
		rec4 := httptest.NewRecorder()
		srv.handleNodeMapStream(rec4, req4)
		if rec4.Code != http.StatusTooManyRequests {
			t.Fatalf("4th connect status=%d, want 429", rec4.Code)
		}
		retryAfter, err := strconv.Atoi(rec4.Header().Get("Retry-After"))
		if err != nil || retryAfter != 30 {
			t.Fatalf("Retry-After=%q, want 30", rec4.Header().Get("Retry-After"))
		}

		// Advance virtual clock by exact Retry-After (30s): node MUST NOT have tripped offline!
		time.Sleep(time.Duration(retryAfter) * time.Second)
		synctest.Wait()
		if !isOnline() {
			t.Fatal("node falsely went offline while obeying Retry-After: 30")
		}
		if got := srv.broadcastCount.Load(); got != baseBroadcasts {
			t.Fatalf("unexpected broadcast while obeying Retry-After: got=%d want=%d", got, baseBroadcasts)
		}

		// Reconnect at t=30s -> succeeds with ZERO offline/online broadcasts!
		cancel5, rec5, done5 := startStream()
		if rec5.statusCode() != http.StatusOK {
			t.Fatalf("reconnect after Retry-After status=%d, want 200", rec5.statusCode())
		}
		if evs := rec5.takeEvents(t); len(evs) != 1 || evs[0].Type != "netmap" {
			t.Fatalf("reconnect after Retry-After events=%d, want 1 netmap", len(evs))
		}
		if !isOnline() {
			t.Fatal("node should remain online after reconnect")
		}
		if got := srv.broadcastCount.Load(); got != baseBroadcasts {
			t.Fatalf("expected ZERO offline/online broadcasts on compliant reconnect, got %d extra", got-baseBroadcasts)
		}

		// Close stream 5 (bucket is now at 0 tokens), trigger one 429 to arm the extended
		// grace timer (45s), and let it expire without reconnecting.
		cancel5()
		<-done5
		synctest.Wait()

		req6 := httptest.NewRequest(http.MethodGet, streamPath, nil)
		req6.Header.Set("Authorization", "Bearer "+rr.NodeToken)
		rec6 := httptest.NewRecorder()
		srv.handleNodeMapStream(rec6, req6)
		if rec6.Code != http.StatusTooManyRequests {
			t.Fatalf("6th connect status=%d, want 429", rec6.Code)
		}

		// At +35s (past normal 30s grace, before 45s extended grace): still online.
		time.Sleep(35 * time.Second)
		synctest.Wait()
		if !isOnline() {
			t.Fatal("node went offline before extended grace expired")
		}

		// At +50s (past 45s extended grace) without reconnecting: MUST transition offline cleanly!
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if isOnline() {
			t.Fatal("node did not transition offline after extended grace expired")
		}
		if got := srv.broadcastCount.Load(); got != baseBroadcasts+1 {
			t.Fatalf("expected 1 offline broadcast after extended grace expiry, got %d (base=%d)", got, baseBroadcasts)
		}
	})
}

func TestPerNodeFlapDampeningIsolationAndTrafficStats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, ownerKey, trust, authKey := setupOwnerControlTest(t, "")
		defer func() {
			srv.Close()
			srv.store.Close()
		}()
		srv.hbMinInterval = time.Millisecond
		srv.hbBurst = 64

		// Generate keys for Node A (flapping), Node B (healthy), Node C (observer), Node D (revocation target).
		mkA, _ := types.GeneratePrivateKey()
		nkA, _ := types.GeneratePrivateKey()
		mkB, _ := types.GeneratePrivateKey()
		nkB, _ := types.GeneratePrivateKey()
		mkC, _ := types.GeneratePrivateKey()
		nkC, _ := types.GeneratePrivateKey()
		mkD, _ := types.GeneratePrivateKey()
		nkD, _ := types.GeneratePrivateKey()

		publish := func(version uint64, members []owner.Member) {
			t.Helper()
			snap := owner.Snapshot{
				Version:      version,
				ExpiresAt:    time.Now().Add(24 * time.Hour),
				Overlay:      trust.Overlay,
				PacketFilter: []types.FilterRule{owner.DenyAll()},
				Members:      members,
			}
			env, err := owner.Sign(snap, ownerKey, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := srv.publishOwner(env); err != nil {
				t.Fatalf("publishOwner v%d: %v", version, err)
			}
		}

		allMembers := []owner.Member{
			{ID: 101, Name: "node-a", NodeKey: nkA.Public(), IPv4: netip.MustParseAddr("10.77.253.10")},
			{ID: 102, Name: "node-b", NodeKey: nkB.Public(), IPv4: netip.MustParseAddr("10.77.253.11")},
			{ID: 103, Name: "node-c", NodeKey: nkC.Public(), IPv4: netip.MustParseAddr("10.77.253.12")},
			{ID: 104, Name: "node-d", NodeKey: nkD.Public(), IPv4: netip.MustParseAddr("10.77.253.13")},
		}
		publish(1, allMembers)

		registerNode := func(mk, nk types.PublicKey, name, ep string) string {
			t.Helper()
			body, _ := json.Marshal(types.RegisterRequest{
				MachineKey:      mk,
				NodeKey:         nk,
				Hostname:        name,
				AuthKey:         authKey,
				OwnerNetworkID:  trust.NetworkID(),
				Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: ep}},
				CanRelay:        true,
				MeshSourceRoute: true,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/node/register", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("register %s status=%d body=%s", name, rec.Code, rec.Body.String())
			}
			var rr types.RegisterResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &rr); err != nil {
				t.Fatal(err)
			}
			return rr.NodeToken
		}

		tokA := registerNode(mkA.Public(), nkA.Public(), "node-a", "203.0.113.10:15000")
		tokB := registerNode(mkB.Public(), nkB.Public(), "node-b", "203.0.113.20:15000")
		tokC := registerNode(mkC.Public(), nkC.Public(), "node-c", "203.0.113.30:15000")
		_ = registerNode(mkD.Public(), nkD.Public(), "node-d", "203.0.113.40:15000")

		postHB := func(tok string, hb types.HeartbeatRequest) {
			t.Helper()
			hb.OwnerNetworkID = trust.NetworkID()
			raw, _ := json.Marshal(hb)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/node/heartbeat", bytes.NewReader(raw))
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("heartbeat status=%d body=%s", rec.Code, rec.Body.String())
			}
		}

		// Open map streams for Nodes A, B, and Observer C (just like live connected peers).
		openStream := func(key types.PublicKey, tok string) (*syncStreamRecorder, func()) {
			t.Helper()
			ctx, cancel := context.WithCancel(t.Context())
			q := url.Values{}
			q.Set("nodeKey", key.String())
			q.Set("ownerNetworkId", trust.NetworkID())
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/node/map/stream?"+q.Encode(), nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := newSyncStreamRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.handleNodeMapStream(rec, req)
			}()
			synctest.Wait()
			return rec, func() {
				cancel()
				<-done
			}
		}
		recA, closeA := openStream(nkA.Public(), tokA)
		defer closeA()
		recB, closeB := openStream(nkB.Public(), tokB)
		defer closeB()
		obsRec, closeObs := openStream(nkC.Public(), tokC)
		defer closeObs()
		_ = recA.takeEvents(t)
		_ = recB.takeEvents(t)

		initEvs := obsRec.takeEvents(t)
		if len(initEvs) != 1 || initEvs[0].Type != "netmap" {
			t.Fatalf("observer initial events=%d, want 1 netmap", len(initEvs))
		}
		findPeerEP := func(nm *types.NetMap, key types.PublicKey) string {
			for _, p := range nm.Peers {
				if p.NodeKey == key && len(p.Endpoints) > 0 {
					return p.Endpoints[0].Addr
				}
			}
			return ""
		}

		// 1. Node A flaps endpoints 6 times within 60s.
		// First 3 flaps MUST trigger fast 50ms broadcasts; flaps 4..6 MUST be dampened into 30s slow window.
		for i := 1; i <= 3; i++ {
			time.Sleep(time.Second)
			ep := fmt.Sprintf("203.0.113.10:%d", 15000+i)
			postHB(tokA, types.HeartbeatRequest{
				NodeKey:         nkA.Public(),
				Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: ep}},
				CanRelay:        true,
				MeshSourceRoute: true,
			})
			time.Sleep(60 * time.Millisecond)
			synctest.Wait()
			evs := obsRec.takeEvents(t)
			if len(evs) != 1 || evs[0].NetMap == nil || findPeerEP(evs[0].NetMap, nkA.Public()) != ep {
				t.Fatalf("fast flap %d: got events=%+v, want 1 netmap with ep=%s", i, evs, ep)
			}
		}

		for i := 4; i <= 6; i++ {
			time.Sleep(time.Second)
			ep := fmt.Sprintf("203.0.113.10:%d", 15000+i)
			postHB(tokA, types.HeartbeatRequest{
				NodeKey:         nkA.Public(),
				Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: ep}},
				CanRelay:        true,
				MeshSourceRoute: true,
			})
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			if evs := obsRec.takeEvents(t); len(evs) != 0 {
				t.Fatalf("dampened flap %d fired early: got %d events", i, len(evs))
			}
		}

		// When the 30s slow window expires, Observer C MUST receive Node A's latest endpoint (#6).
		time.Sleep(30 * time.Second)
		synctest.Wait()
		slowEvs := obsRec.takeEvents(t)
		var lastNetMap *types.NetMap
		for i := range slowEvs {
			if slowEvs[i].Type == "netmap" && slowEvs[i].NetMap != nil {
				lastNetMap = slowEvs[i].NetMap
			}
		}
		if lastNetMap == nil || findPeerEP(lastNetMap, nkA.Public()) != "203.0.113.10:15006" {
			t.Fatalf("slow window delivery missing Node A's latest endpoint #6: got=%v", lastNetMap)
		}

		// 2. While Node A is dampened (flap #7), healthy Node B changes endpoint ->
		// Node B MUST trigger a fast 50ms broadcast immediately, delivering both!
		time.Sleep(time.Second)
		postHB(tokA, types.HeartbeatRequest{
			NodeKey:         nkA.Public(),
			Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.10:15007"}},
			CanRelay:        true,
			MeshSourceRoute: true,
		})
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if evs := obsRec.takeEvents(t); len(evs) != 0 {
			t.Fatalf("dampened flap #7 fired early: got %d events", len(evs))
		}

		postHB(tokB, types.HeartbeatRequest{
			NodeKey:         nkB.Public(),
			Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.20:16001"}},
			CanRelay:        true,
			MeshSourceRoute: true,
		})
		time.Sleep(60 * time.Millisecond)
		synctest.Wait()
		bEvs := obsRec.takeEvents(t)
		if len(bEvs) != 1 || bEvs[0].NetMap == nil {
			t.Fatalf("healthy Node B did not trigger fast 50ms broadcast: got %d events", len(bEvs))
		}
		if gotB := findPeerEP(bEvs[0].NetMap, nkB.Public()); gotB != "203.0.113.20:16001" {
			t.Fatalf("Node B endpoint=%q, want 203.0.113.20:16001", gotB)
		}
		if gotA := findPeerEP(bEvs[0].NetMap, nkA.Public()); gotA != "203.0.113.10:15007" {
			t.Fatalf("coalesced Node A endpoint=%q, want 203.0.113.10:15007", gotA)
		}

		// 3. While Node A is dampened again (flap #8), owner/policy revocation MUST broadcast immediately!
		time.Sleep(time.Second)
		postHB(tokA, types.HeartbeatRequest{
			NodeKey:         nkA.Public(),
			Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.10:15008"}},
			CanRelay:        true,
			MeshSourceRoute: true,
		})
		policyBefore := srv.MapTrafficStats().PolicyBroadcasts
		publish(2, slices.Clone(allMembers[:3])) // revoke node-d
		synctest.Wait()
		polEvs := obsRec.takeEvents(t)
		if len(polEvs) != 1 || polEvs[0].NetMap == nil {
			t.Fatalf("owner revocation did not broadcast immediately: got %d events", len(polEvs))
		}
		if findPeerEP(polEvs[0].NetMap, nkD.Public()) != "" {
			t.Fatal("revoked node-d still present in observer netmap")
		}
		if got := srv.MapTrafficStats().PolicyBroadcasts; got != policyBefore+1 {
			t.Fatalf("PolicyBroadcasts=%d, want %d", got, policyBefore+1)
		}

		// 4. Metric-only link change on Node B -> tracked separately under MetricBroadcasts / Node B Metric.
		baseLink := types.PeerLink{
			Target:    nkA.Public(),
			RTTMillis: 50,
			Proto:     types.ProtoUDP,
			Protos:    []types.TransportProto{types.ProtoUDP},
		}
		postHB(tokB, types.HeartbeatRequest{
			NodeKey:         nkB.Public(),
			Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.20:16001"}},
			Links:           []types.PeerLink{baseLink},
			CanRelay:        true,
			MeshSourceRoute: true,
		})
		time.Sleep(60 * time.Millisecond)
		synctest.Wait()
		_ = obsRec.takeEvents(t) // initial structural link add

		spikeLink := baseLink
		spikeLink.RTTMillis = 90
		postHB(tokB, types.HeartbeatRequest{
			NodeKey:         nkB.Public(),
			Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.20:16001"}},
			Links:           []types.PeerLink{spikeLink},
			CanRelay:        true,
			MeshSourceRoute: true,
		})
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if evs := obsRec.takeEvents(t); len(evs) != 0 {
			t.Fatalf("metric-only change fired early: got %d events", len(evs))
		}
		time.Sleep(30 * time.Second)
		synctest.Wait()
		_ = obsRec.takeEvents(t)

		// 5. Verify MapTrafficStats accurately reports separate egress bytes, reasons, and per-node counts.
		stats := srv.MapTrafficStats()
		if stats.InitMapsSent != 3 || stats.InitMapBytes == 0 {
			t.Fatalf("InitMapsSent=%d InitMapBytes=%d, want 3 and >0", stats.InitMapsSent, stats.InitMapBytes)
		}
		if stats.BroadcastMapsSent == 0 || stats.BroadcastMapBytes == 0 {
			t.Fatalf("BroadcastMapsSent=%d BroadcastMapBytes=%d, want both >0", stats.BroadcastMapsSent, stats.BroadcastMapBytes)
		}
		if stats.PolicyBroadcasts < 2 {
			t.Fatalf("PolicyBroadcasts=%d, want >= 2", stats.PolicyBroadcasts)
		}
		if stats.StructuralBroadcasts != 5 {
			// Node A: 3 fast flaps; Node B: 1 endpoint change + 1 initial link add = 5.
			t.Fatalf("StructuralBroadcasts=%d, want 5", stats.StructuralBroadcasts)
		}
		if stats.DampenedBroadcasts != 5 {
			// Node A flaps #4, #5, #6, #7, #8 = 5 dampened triggers.
			t.Fatalf("DampenedBroadcasts=%d, want 5", stats.DampenedBroadcasts)
		}
		if stats.MetricBroadcasts != 1 {
			t.Fatalf("MetricBroadcasts=%d, want 1", stats.MetricBroadcasts)
		}
		wantA := NodeBroadcastCounts{Fast: 3, Dampened: 5, Reasons: NodeTriggerReasons{Endpoints: 8}}
		if gotA := stats.PerNodeTriggers[nkA.Public()]; gotA != wantA {
			t.Fatalf("PerNodeTriggers[A]=%+v, want %+v", gotA, wantA)
		}
		wantB := NodeBroadcastCounts{Fast: 2, Metric: 1, Reasons: NodeTriggerReasons{Endpoints: 1, LinkStructure: 1, LinkMetrics: 1}}
		if gotB := stats.PerNodeTriggers[nkB.Public()]; gotB != wantB {
			t.Fatalf("PerNodeTriggers[B]=%+v, want %+v", gotB, wantB)
		}

		// 6. After nodeFlapWindow (60s) elapses without flaps, Node A recovers to fast broadcasts.
		time.Sleep(61 * time.Second)
		synctest.Wait()
		_ = obsRec.takeEvents(t)
		postHB(tokA, types.HeartbeatRequest{
			NodeKey:         nkA.Public(),
			Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.10:15099"}},
			CanRelay:        true,
			MeshSourceRoute: true,
		})
		time.Sleep(60 * time.Millisecond)
		synctest.Wait()
		recEvs := obsRec.takeEvents(t)
		if len(recEvs) != 1 || recEvs[0].NetMap == nil || findPeerEP(recEvs[0].NetMap, nkA.Public()) != "203.0.113.10:15099" {
			t.Fatalf("Node A did not recover to fast broadcast after flap window elapsed: got=%+v", recEvs)
		}
		if gotA := srv.MapTrafficStats().PerNodeTriggers[nkA.Public()]; gotA.Fast != 4 {
			t.Fatalf("Node A Fast count after recovery=%d, want 4", gotA.Fast)
		}
	})
}

func TestMapTrafficStatsCountsPostGzipWireBytes(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pak, err := st.CreatePreAuthKey("test", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(Config{}, st)
	defer srv.Close()
	srv.hbMinInterval = time.Millisecond
	srv.hbBurst = 64
	srv.broadcastCoalesce = 10 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var nk0 types.PublicKey
	var tok0 string
	for i := range 6 {
		eps := []types.Endpoint{
			{Proto: types.ProtoUDP, Addr: fmt.Sprintf("203.0.113.%d:15664", 10+i)},
			{Proto: types.ProtoTCP, Addr: fmt.Sprintf("203.0.113.%d:15664", 10+i)},
		}
		nk, tok := registerLegacyTestNode(t, ts, pak.Key, fmt.Sprintf("gz-node-%d", i), eps)
		if i == 0 {
			nk0, tok0 = nk, tok
		}
	}

	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		ts.URL+"/api/v1/node/map/stream?nodeKey="+url.QueryEscape(nk0.String()), nil)
	req.Header.Set("Authorization", "Bearer "+tok0)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := rawClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	wireCounter := &countingReadCloser{ReadCloser: resp.Body}
	gzReader, err := gzip.NewReader(wireCounter)
	if err != nil {
		t.Fatal(err)
	}
	defer gzReader.Close()
	dec := bufio.NewReader(gzReader)

	ev1Raw, err := dec.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	wireAfterInit := wireCounter.bytes.Load()
	statsInit := srv.MapTrafficStats()
	if statsInit.InitMapsSent != 1 {
		t.Fatalf("InitMapsSent=%d, want 1", statsInit.InitMapsSent)
	}
	if statsInit.InitMapBytes == 0 || statsInit.InitMapBytes >= uint64(len(ev1Raw)) {
		t.Fatalf("InitMapBytes=%d should be post-gzip wire bytes (< raw %d)", statsInit.InitMapBytes, len(ev1Raw))
	}
	if statsInit.InitMapBytes != uint64(wireAfterInit) {
		t.Fatalf("InitMapBytes=%d != observed wire bytes=%d", statsInit.InitMapBytes, wireAfterInit)
	}

	// Trigger a live broadcast and verify BroadcastMapBytes matches post-gzip wire delta.
	postTestHeartbeat(t, ts, tok0, types.HeartbeatRequest{
		NodeKey:         nk0,
		Endpoints:       []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.99:15664"}},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	ev2Raw, err := dec.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	wireAfterBcast := wireCounter.bytes.Load()
	statsBcast := srv.MapTrafficStats()
	if statsBcast.BroadcastMapsSent != 1 {
		t.Fatalf("BroadcastMapsSent=%d, want 1", statsBcast.BroadcastMapsSent)
	}
	if statsBcast.BroadcastMapBytes == 0 || statsBcast.BroadcastMapBytes >= uint64(len(ev2Raw)) {
		t.Fatalf("BroadcastMapBytes=%d should be post-gzip wire bytes (< raw %d)", statsBcast.BroadcastMapBytes, len(ev2Raw))
	}
	if statsBcast.BroadcastMapBytes != uint64(wireAfterBcast-wireAfterInit) {
		t.Fatalf("BroadcastMapBytes=%d != observed wire delta=%d", statsBcast.BroadcastMapBytes, wireAfterBcast-wireAfterInit)
	}
}

type failingFlushRecorder struct {
	*httptest.ResponseRecorder
	flushErr error
}

func (f *failingFlushRecorder) FlushError() error { return f.flushErr }

func TestCountingResponseWriterPropagatesFlushError(t *testing.T) {
	want := errors.New("flush write failed")
	underlying := &failingFlushRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: want}
	cw := &countingResponseWriter{ResponseWriter: underlying}
	if got := http.NewResponseController(cw).Flush(); !errors.Is(got, want) {
		t.Fatalf("ResponseController.Flush() = %v, want %v", got, want)
	}
}
