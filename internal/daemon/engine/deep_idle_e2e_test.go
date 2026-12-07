package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// Delay packet arrival, so a maintenance heartbeat observes the outstanding
// probe, not an artificial synchronous Pong inside the transport write.
type idleTestPath struct {
	proto             types.TransportProto
	local, remote     string
	receiver          *engine.Engine
	delay             time.Duration
	sent, data        atomic.Int64
	dropPing, dropped atomic.Bool
}

func (p *idleTestPath) LocalAddr() string           { return p.local }
func (p *idleTestPath) Proto() types.TransportProto { return p.proto }
func (p *idleTestPath) Close() error                { return nil }
func (p *idleTestPath) Send(_ context.Context, addr string, frame []byte) error {
	if addr != p.remote {
		return nil
	}
	p.sent.Add(1)
	kind, _, _, _ := protocol.ParseHeader(frame)
	if kind == protocol.PacketPing && p.dropPing.Swap(false) {
		p.dropped.Store(true)
		return nil
	}
	if kind == protocol.PacketData {
		p.data.Add(1)
	}
	packet := bytes.Clone(frame)
	time.AfterFunc(p.delay, func() {
		p.receiver.OnTransportPacket(packet, types.Endpoint{Proto: p.proto, Addr: p.local})
	})
	return nil
}

func TestIdleTopologyAndFirstPayload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := store.NewFileStore("")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		key, err := db.CreatePreAuthKey("idle", true, false, nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		center := control.NewServer(control.Config{RelayAddr: "center.test:8080"}, db)
		defer center.Close()
		// Let any already-started calibration burst observe node shutdown.
		defer func() { time.Sleep(3 * time.Second); synctest.Wait() }()
		var history []string
		lastLinks := make(map[types.PublicKey][]types.PeerLink)
		var reportsMu sync.Mutex
		handler := center.Handler()
		start := time.Now()
		httpClient := &http.Client{Transport: &memRoundTripper{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/node/heartbeat" {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				var hb types.HeartbeatRequest
				if err := json.Unmarshal(raw, &hb); err != nil {
					t.Error(err)
					return
				}
				if hb.Links != nil {
					reportsMu.Lock()
					lastLinks[hb.NodeKey] = hb.Links
					history = append(history, fmt.Sprintf("%s %s %+v", time.Since(start), hb.NodeKey.ShortString(), hb.Links))
					reportsMu.Unlock()
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
			}
			handler.ServeHTTP(w, r)
		})}}
		var hubs [2]*transport.Hub
		var nodes [2]*engine.Engine
		var devices [2]*tun.MemoryDevice
		var ips [2]netip.Addr
		var keys [2]types.PublicKey
		addresses := [2]string{"198.51.100.1:41641", "198.51.100.2:41641"}
		for i := range nodes {
			stateMgr, err := state.LoadOrCreate("")
			if err != nil {
				t.Fatal(err)
			}
			hubs[i] = transport.NewHub()
			devices[i] = tun.NewMemoryDevice("idle", tun.DefaultMTU)
			nodes[i], err = engine.New(engine.Options{State: stateMgr, TUN: devices[i], Hub: hubs[i],
				HTTPClient: httpClient, RelayDial: makeRelayDialer(center.Relay())})
			if err != nil {
				t.Fatal(err)
			}
			defer nodes[i].Close()
		}
		var paths []*idleTestPath
		var primary *idleTestPath
		protos := []types.TransportProto{types.ProtoUDP, types.ProtoTCP, types.ProtoHY2, types.ProtoAnyTLS}
		for i := range nodes {
			for n, proto := range protos {
				path := &idleTestPath{proto: proto, local: addresses[i], remote: addresses[1-i],
					receiver: nodes[1-i], delay: time.Duration(1+10*n) * time.Millisecond}
				hubs[i].Register(path)
				paths = append(paths, path)
				if i == 0 && n == 0 {
					primary = path
				}
			}
		}
		for i, name := range []string{"west", "east"} {
			nm, err := nodes[i].Up(t.Context(), engine.UpRequest{ServerURL: "http://center.test", AuthKey: key.Key, Hostname: name})
			if err != nil {
				t.Fatal(err)
			}
			ips[i], keys[i] = nm.Self.IPv4, nm.Self.NodeKey
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		base := center.MapTrafficStats()
		if base.InitMapsSent < 2 || base.BroadcastMapsSent == 0 || !nodes[0].Status().RelayConnected {
			t.Fatalf("missing map or relay subscriptions: %+v", base)
		}
		for _, p := range paths {
			if p.sent.Load() == 0 {
				t.Fatalf("transport %s was never probed", p.proto)
			}
		}
		time.Sleep(5 * time.Minute)
		primary.dropPing.Store(true)
		time.Sleep(11 * time.Minute)
		count := func(data bool) int64 {
			var n int64
			for _, p := range paths {
				if data {
					n += p.data.Load()
				} else {
					n += p.sent.Load()
				}
			}
			return n
		}
		quiet := count(false)
		time.Sleep(4 * time.Minute)
		synctest.Wait()
		got := center.MapTrafficStats()
		if !primary.dropped.Load() || count(false) != quiet {
			t.Fatalf("drop=%v, deep idle sent %d direct frames", primary.dropped.Load(), count(false)-quiet)
		}
		reportsMu.Lock()
		finalLinks, trace := maps.Clone(lastLinks), slices.Clone(history)
		reportsMu.Unlock()
		for _, k := range keys {
			links := finalLinks[k]
			order := types.PeerTransports()
			if len(links) != 1 || !slices.Equal(links[0].Protos, order[:]) {
				t.Fatalf("idle source route capabilities: %v; reports: %v", links, trace)
			}
			if got.PerNodeTriggers[k].Reasons.LinkStructure != base.PerNodeTriggers[k].Reasons.LinkStructure {
				t.Fatalf("idle link structure changed: before=%+v after=%+v\nreports: %v", base.PerNodeTriggers[k], got.PerNodeTriggers[k], trace)
			}
		}
		if got.BroadcastMapsSent != base.BroadcastMapsSent {
			t.Fatalf("idle maps: before=%+v after=%+v", base, got)
		}
		deliver := func(message string) {
			t.Helper()
			packet := pktutil.BuildUDPPacket(ips[0], ips[1], 51000, 8080, []byte(message))
			if err := devices[0].InjectOutbound(packet); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-devices[1].ReceiveInbound():
				if !slices.Equal(got, packet) {
					t.Fatal("unexpected payload")
				}
			case <-time.After(time.Second):
				t.Fatalf("lost %q", message)
			}
		}
		beforeRelay := center.Relay().GlobalStats().ForwardedFrames
		beforeData := count(true)
		deliver("first, through center relay")
		if count(true) != beforeData || center.Relay().GlobalStats().ForwardedFrames == beforeRelay {
			t.Fatal("first payload did not use relay")
		}
		time.Sleep(500 * time.Millisecond)
		deliver("second, directly")
		if count(true) != beforeData+1 {
			t.Fatal("direct delivery did not resume on wake")
		}
	})
}
