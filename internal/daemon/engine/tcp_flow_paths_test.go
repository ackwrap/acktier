package engine

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestDirectTCPFlowPathsAndFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var engines [2]*Engine
	var devices [2]*tun.MemoryDevice
	var peers [2]types.PeerNode
	var endpoints [2]types.Endpoint
	var observed *observedTCPPaths
	for i, addr := range []string{"100.64.0.41", "100.64.0.42"} {
		st, err := state.LoadOrCreate("")
		if err != nil {
			t.Fatal(err)
		}
		dev := tun.NewMemoryDevice("tcp-flow-"+addr, 0)
		e, err := New(Options{State: st, TUN: dev, DisableUDP: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = e.Close() })
		engines[i], devices[i] = e, dev
		ip := netip.MustParseAddr(addr)
		peers[i] = types.PeerNode{NodeKey: e.cryptoMgr.LocalPublicKey(), IPv4: ip, AllowedIPs: []netip.Prefix{netip.PrefixFrom(ip, 32)}}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		driver := transport.NewTCPDriver(ln, nil, e.OnTransportPacket)
		if i == 0 {
			observed = &observedTCPPaths{TCPDriver: driver, ids: make(chan uint64, 8)}
			e.hub.Register(observed)
		} else {
			e.hub.Register(driver)
		}
		endpoints[i] = types.Endpoint{Proto: types.ProtoTCP, Addr: driver.LocalAddr()}
	}
	for i, e := range engines {
		peer := peers[1-i]
		pr := &peerRuntime{nodeKey: peer.NodeKey, meta: peer}
		e.mu.Lock()
		e.netMap.Self = peers[i]
		e.peersByKey[peer.NodeKey], e.peersByIP[peer.IPv4] = pr, pr
		e.mu.Unlock()
		e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{peer.NodeKey})
		e.selector.SetAllowLoopback(true)
		until := time.Now().Add(time.Minute)
		e.controlUntil.Store(&until)
	}
	a, b := engines[0], engines[1]
	bKey := peers[1].NodeKey
	probe := func() {
		a.probePeerCandidates(bKey, []types.Endpoint{endpoints[1]}, false)
		b.probePeerCandidates(peers[0].NodeKey, []types.Endpoint{endpoints[0]}, false)
	}
	probe()
	refresh := time.NewTicker(100 * time.Millisecond)
	defer refresh.Stop()
	var paths [2]transport.TCPPath
	for {
		var ok bool
		if paths, ok = a.selector.TCPPathPair(bKey, endpoints[1]); ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("both TCP connection instances did not verify: A sees %v, B sees %v",
				a.selector.AllCandidates(bKey), b.selector.AllCandidates(peers[0].NodeKey))
		case <-refresh.C:
			probe()
		case <-time.After(5 * time.Millisecond):
		}
	}
	if same, ok := a.selector.TCPPathPair(bKey, paths[0].Endpoint); !ok || same != paths {
		t.Fatal("changing the primary reordered the two TCP lanes")
	}
	if same, ok := a.selector.TCPPathPair(bKey, paths[1].Endpoint); !ok || same != paths {
		t.Fatal("changing the primary reordered the two TCP lanes")
	}
	init, err := a.cryptoMgr.InitiateHandshake(bKey)
	if err != nil {
		t.Fatal(err)
	}
	_, ack, _, err := b.cryptoMgr.HandleHandshakeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.cryptoMgr.HandleHandshakeAck(ack); err != nil {
		t.Fatal(err)
	}
	packet := func(port uint16, seq uint32) []byte {
		return pktutil.BuildTCPPacket(peers[0].IPv4, peers[1].IPv4, port, 80, seq, 0, pktutil.TCPFlagACK, 4096, []byte("TCP flow payload"))
	}
	ports := [2]uint16{32000, 32001}
	send := func(pkt []byte) {
		t.Helper()
		if err := devices[0].InjectOutbound(pkt); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-devices[1].ReceiveInbound():
			if !bytes.Equal(got, pkt) {
				t.Fatal("payload changed during direct delivery")
			}
		case <-ctx.Done():
			t.Fatal("did not deliver TCP payload")
		}
	}
	var assigned [2]uint64
	sentPath := func(pkt []byte) uint64 {
		t.Helper()
		send(pkt)
		select {
		case id := <-observed.ids:
			return id
		case <-ctx.Done():
			t.Fatal("application data did not use an exact TCP path")
			return 0
		}
	}
	send(packet(ports[0], 1))
	if got := observed.sends.Load(); got != 0 {
		t.Fatal("a lone inner flow should use normal TCP routing")
	}
	assigned[1] = sentPath(packet(ports[1], 1))
	assigned[0] = sentPath(packet(ports[0], 2))
	for seq := uint32(1); seq <= 2; seq++ {
		for lane, port := range ports {
			if id := sentPath(packet(port, seq+2)); id != assigned[lane] {
				t.Fatalf("flow changed TCP stream: got %d, want %d", id, assigned[lane])
			}
		}
	}
	if assigned[0] == assigned[1] {
		t.Fatal("both inner flows used the same TCP stream")
	}
	observed.fail.Store(assigned[1])
	send(packet(ports[1], 5))
}

type observedTCPPaths struct {
	*transport.TCPDriver
	ids   chan uint64
	fail  atomic.Uint64
	sends atomic.Uint64
}

// Exercise the two-candidate fallback used when a peer does not complete
// a lane challenge. New peers use their authenticated per-hop pool instead.
func (d *observedTCPPaths) BeginLaneProbe(string, uint64, types.PublicKey) uint64 { return 0 }

func (d *observedTCPPaths) CanReuseTCPPaths(paths [2]transport.TCPPath, _ time.Time) bool {
	// This test exercises flow routing and failure recovery, not platform
	// congestion telemetry. Both real connections must still be present.
	for _, path := range paths {
		if d.TCPConnectionID(path.Endpoint.Addr) != path.ConnID {
			return false
		}
	}
	return true
}

func (d *observedTCPPaths) SendTCPConnectionBatch(ctx context.Context, addr string, connID uint64, pkts [][]byte) (int, error) {
	d.sends.Add(1)
	if d.fail.Load() == connID {
		return 0, net.ErrClosed
	}
	n, err := d.TCPDriver.SendTCPConnectionBatch(ctx, addr, connID, pkts)
	if n > 0 {
		d.ids <- connID
	}
	return n, err
}
