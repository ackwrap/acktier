package control

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func registerLegacyTestNode(t *testing.T, ts *httptest.Server, authKey, name string, eps []types.Endpoint) (types.PublicKey, string) {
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
		MachineKey:      mk.Public(),
		NodeKey:         nk.Public(),
		Hostname:        name,
		AuthKey:         authKey,
		Endpoints:       eps,
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	resp, err := http.Post(ts.URL+"/api/v1/node/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("register %s status=%d body=%s", name, resp.StatusCode, raw)
	}
	var reg types.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatal(err)
	}
	return nk.Public(), reg.NodeToken
}

func postTestHeartbeat(t *testing.T, ts *httptest.Server, token string, hb types.HeartbeatRequest) {
	t.Helper()
	body, _ := json.Marshal(hb)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/node/heartbeat", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("heartbeat status=%d body=%s", resp.StatusCode, raw)
	}
}

func TestHeartbeatPermutedEndpointsDoNotBroadcast(t *testing.T) {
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
	srv.hbMinInterval = time.Millisecond
	srv.hbBurst = 64
	srv.broadcastCoalesce = 15 * time.Millisecond
	srv.metricBroadcastCoalesce = 100 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	epUDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "203.0.113.10:15664"}
	epTCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "203.0.113.10:15664"}
	epHY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "203.0.113.10:15665"}
	epAnyTLS := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "203.0.113.10:15665"}
	epLAN := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.168.1.10:15664", IsLAN: true}

	nk, tok := registerLegacyTestNode(t, ts, pak.Key, "node-a", []types.Endpoint{epAnyTLS, epUDP, epLAN, epTCP, epHY2})
	wantCanonical := []types.Endpoint{epUDP, epHY2, epTCP, epAnyTLS, epLAN}
	if got := sanitizeEndpoints([]types.Endpoint{epAnyTLS, epUDP, epUDP, epLAN, epTCP, epHY2}, types.Overlay{}); !slices.Equal(got, wantCanonical) {
		t.Fatalf("sanitizeEndpoints=%+v, want %+v", got, wantCanonical)
	}

	// Establish baseline online presence with an initial heartbeat.
	postTestHeartbeat(t, ts, tok, types.HeartbeatRequest{
		NodeKey:         nk,
		Endpoints:       []types.Endpoint{epUDP, epTCP, epHY2, epAnyTLS, epLAN},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	time.Sleep(40 * time.Millisecond)

	baseRev := srv.revision.Load()
	baseBroadcasts := srv.broadcastCount.Load()

	permutations := [][]types.Endpoint{
		{epAnyTLS, epHY2, epTCP, epUDP, epLAN},
		{epLAN, epTCP, epUDP, epAnyTLS, epHY2},
		{epHY2, epUDP, epUDP, epLAN, epAnyTLS, epTCP},
		{epTCP, epAnyTLS, epLAN, epHY2, epUDP},
	}
	for _, eps := range permutations {
		postTestHeartbeat(t, ts, tok, types.HeartbeatRequest{
			NodeKey:         nk,
			Endpoints:       eps,
			CanRelay:        true,
			MeshSourceRoute: true,
		})
	}
	time.Sleep(60 * time.Millisecond)

	if got := srv.revision.Load(); got != baseRev {
		t.Fatalf("permuted identical endpoints bumped revision from %d to %d", baseRev, got)
	}
	if got := srv.broadcastCount.Load(); got != baseBroadcasts {
		t.Fatalf("permuted identical endpoints triggered %d broadcasts", got-baseBroadcasts)
	}
}

func TestHeartbeatMetricOnlyLinkChangeIsThrottledSeparatelyFromStructural(t *testing.T) {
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
	srv.hbMinInterval = time.Millisecond
	srv.hbBurst = 64
	srv.broadcastCoalesce = 20 * time.Millisecond
	srv.metricBroadcastCoalesce = 160 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	epA := []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.11:15664"}}
	nkA, tokA := registerLegacyTestNode(t, ts, pak.Key, "node-a", epA)
	nkB, _ := registerLegacyTestNode(t, ts, pak.Key, "node-b", []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.12:15664"}})

	baseLink := types.PeerLink{
		Target:    nkB,
		RTTMillis: 50,
		Proto:     types.ProtoUDP,
		Protos:    []types.TransportProto{types.ProtoUDP},
	}
	postTestHeartbeat(t, ts, tokA, types.HeartbeatRequest{
		NodeKey:         nkA,
		Endpoints:       epA,
		Links:           []types.PeerLink{baseLink},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	time.Sleep(60 * time.Millisecond)
	baseBroadcasts := srv.broadcastCount.Load()

	// Routine WAN wobble (+24% and +12ms) must stay below the >35% && >15ms threshold.
	mild := baseLink
	mild.RTTMillis = 62
	postTestHeartbeat(t, ts, tokA, types.HeartbeatRequest{
		NodeKey:         nkA,
		Endpoints:       epA,
		Links:           []types.PeerLink{mild},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	time.Sleep(200 * time.Millisecond)
	if got := srv.broadcastCount.Load(); got != baseBroadcasts {
		t.Fatalf("mild RTT change triggered broadcast: before=%d after=%d", baseBroadcasts, got)
	}

	// Neither step from 50 to 62 to 72 exceeds the threshold alone, but peers
	// still have 50ms. The cumulative drift must start the slow metric window.
	spike := baseLink
	spike.RTTMillis = 72
	postTestHeartbeat(t, ts, tokA, types.HeartbeatRequest{
		NodeKey:         nkA,
		Endpoints:       epA,
		Links:           []types.PeerLink{spike},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	time.Sleep(60 * time.Millisecond)
	if got := srv.broadcastCount.Load(); got != baseBroadcasts {
		t.Fatalf("metric-only change fired too early in structural window: before=%d after=%d", baseBroadcasts, got)
	}
	time.Sleep(150 * time.Millisecond)
	if got := srv.broadcastCount.Load(); got != baseBroadcasts+1 {
		t.Fatalf("metric-only change did not coalesce into one slow broadcast: got=%d want=%d", got, baseBroadcasts+1)
	}

	// Structural change (protocol switch) must still broadcast quickly in the fast window.
	afterMetric := srv.broadcastCount.Load()
	protoSwitch := spike
	protoSwitch.Proto = types.ProtoTCP
	protoSwitch.Protos = []types.TransportProto{types.ProtoTCP}
	postTestHeartbeat(t, ts, tokA, types.HeartbeatRequest{
		NodeKey:         nkA,
		Endpoints:       epA,
		Links:           []types.PeerLink{protoSwitch},
		CanRelay:        true,
		MeshSourceRoute: true,
	})
	time.Sleep(60 * time.Millisecond)
	if got := srv.broadcastCount.Load(); got != afterMetric+1 {
		t.Fatalf("structural link change did not broadcast promptly: got=%d want=%d", got, afterMetric+1)
	}
}

type countingReadCloser struct {
	io.ReadCloser
	bytes atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.bytes.Add(int64(n))
	return n, err
}

func TestMapStreamGzipStreamingAndNegotiation(t *testing.T) {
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
	srv.hbMinInterval = time.Millisecond
	srv.hbBurst = 64
	srv.broadcastCoalesce = 10 * time.Millisecond
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Seed several nodes so the NetMap has realistic repeated peer structure.
	var nk0 types.PublicKey
	var tok0 string
	for i := 0; i < 8; i++ {
		eps := []types.Endpoint{
			{Proto: types.ProtoUDP, Addr: fmt.Sprintf("203.0.113.%d:15664", 10+i)},
			{Proto: types.ProtoTCP, Addr: fmt.Sprintf("203.0.113.%d:15664", 10+i)},
			{Proto: types.ProtoHY2, Addr: fmt.Sprintf("203.0.113.%d:15665", 10+i)},
			{Proto: types.ProtoAnyTLS, Addr: fmt.Sprintf("203.0.113.%d:15665", 10+i)},
		}
		nk, tok := registerLegacyTestNode(t, ts, pak.Key, fmt.Sprintf("node-%d", i), eps)
		if i == 0 {
			nk0, tok0 = nk, tok
		}
	}

	// Verify explicit rejection (gzip;q=0) stays uncompressed.
	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	streamURL := ts.URL + "/api/v1/node/map/stream?nodeKey=" + url.QueryEscape(nk0.String())
	ctxPlain, cancelPlain := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelPlain()
	plainReq, _ := http.NewRequestWithContext(ctxPlain, http.MethodGet, streamURL, nil)
	plainReq.Header.Set("Authorization", "Bearer "+tok0)
	plainReq.Header.Set("Accept-Encoding", "gzip;q=0, identity")
	plainResp, err := rawClient.Do(plainReq)
	if err != nil {
		t.Fatal(err)
	}
	if ce := plainResp.Header.Get("Content-Encoding"); ce != "" {
		plainResp.Body.Close()
		t.Fatalf("expected uncompressed stream for gzip;q=0, got Content-Encoding=%q", ce)
	}
	plainLine, err := bufio.NewReader(plainResp.Body).ReadBytes('\n')
	plainResp.Body.Close()
	if err != nil || len(plainLine) == 0 {
		t.Fatalf("read plain initial netmap: err=%v len=%d", err, len(plainLine))
	}

	// Verify gzip stream flushes each event immediately and achieves strong compression across events.
	ctxGz, cancelGz := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelGz()
	gzReq, _ := http.NewRequestWithContext(ctxGz, http.MethodGet, streamURL, nil)
	gzReq.Header.Set("Authorization", "Bearer "+tok0)
	gzReq.Header.Set("Accept-Encoding", "gzip")
	gzResp, err := rawClient.Do(gzReq)
	if err != nil {
		t.Fatal(err)
	}
	defer gzResp.Body.Close()
	if ce := gzResp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("Content-Encoding=%q, want gzip", ce)
	}
	counter := &countingReadCloser{ReadCloser: gzResp.Body}
	gzReader, err := gzip.NewReader(counter)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gzReader.Close()
	dec := bufio.NewReader(gzReader)

	ev1Raw, err := dec.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read gzip event 1: %v", err)
	}
	var ev1 types.MapStreamEvent
	if err := json.Unmarshal(ev1Raw, &ev1); err != nil || ev1.Type != "netmap" || ev1.NetMap == nil {
		t.Fatalf("invalid gzip event 1: err=%v ev=%+v", err, ev1)
	}
	wireAfterEv1 := counter.bytes.Load()

	// Trigger a second live broadcast while the stream stays open.
	postTestHeartbeat(t, ts, tok0, types.HeartbeatRequest{
		NodeKey: nk0,
		Endpoints: []types.Endpoint{
			{Proto: types.ProtoUDP, Addr: "203.0.113.99:15664"},
		},
		CanRelay:        true,
		MeshSourceRoute: true,
	})

	ev2Raw, err := dec.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read gzip event 2: %v", err)
	}
	var ev2 types.MapStreamEvent
	if err := json.Unmarshal(ev2Raw, &ev2); err != nil || ev2.Type != "netmap" || ev2.NetMap == nil || ev2.NetMap.Revision <= ev1.NetMap.Revision {
		t.Fatalf("invalid gzip event 2: err=%v ev1Rev=%d ev2=%+v", err, ev1.NetMap.Revision, ev2)
	}
	wireAfterEv2 := counter.bytes.Load()
	rawTotal := int64(len(ev1Raw) + len(ev2Raw))
	if wireAfterEv2 >= rawTotal/2 {
		t.Fatalf("expected >50%% gzip compression across 2 NetMaps, got wire=%d raw=%d", wireAfterEv2, rawTotal)
	}
	ev2Wire := wireAfterEv2 - wireAfterEv1
	if ev2Wire >= int64(len(ev2Raw))/3 {
		t.Fatalf("expected strong sliding-window compression on event 2, got ev2Wire=%d ev2Raw=%d", ev2Wire, len(ev2Raw))
	}
	t.Logf("gzip map stream: ev1=%d->%d B, ev2=%d->%d B (total %d->%d B, %.1f%% reduction)",
		len(ev1Raw), wireAfterEv1, len(ev2Raw), ev2Wire, rawTotal, wireAfterEv2, 100.0*(1.0-float64(wireAfterEv2)/float64(rawTotal)))
}
