package engine

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func buildTestSYNPacket(src, dst netip.Addr, mss uint16) []byte {
	pkt := make([]byte, 44)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	s4, d4 := src.As4(), dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], 40000)
	binary.BigEndian.PutUint16(pkt[22:24], 5201)
	pkt[32] = 6 << 4 // 24-byte TCP header (4B MSS option)
	pkt[33] = pktutil.TCPFlagSYN
	pkt[40] = 2 // Kind = MSS
	pkt[41] = 4 // Length = 4
	binary.BigEndian.PutUint16(pkt[42:44], mss)
	return pkt
}

type limitedHY2 struct {
	scriptedRelayDriver
	limit int
}

func (*limitedHY2) Proto() types.TransportProto       { return types.ProtoHY2 }
func (d *limitedHY2) DatagramPayloadLimit(string) int { return d.limit }

func TestReturnMSSFollowsHY2DatagramLimit(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	hy := &limitedHY2{}
	e.hub.Register(hy)
	ep := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.1:8443"}
	peer, relay := mustGenKey(t), mustGenKey(t)
	e.selector.RecordRx(peer, ep, time.Millisecond)
	e.selector.RecordRx(relay, ep, time.Millisecond)
	pr := &peerRuntime{nodeKey: peer}
	via := returnRoute{meshLen: 2, strict: true}
	via.meshHops[0] = types.PeerRouteHop{Target: relay, Proto: types.ProtoHY2}
	via.meshHops[1] = types.PeerRouteHop{Target: peer, Proto: types.ProtoHY2}
	e.mu.Lock()
	e.peersByKey[relay] = &peerRuntime{nodeKey: relay, meta: types.PeerNode{Links: []types.PeerLink{
		{Target: peer, Proto: types.ProtoHY2, DatagramBudget: types.DatagramBudget{HY2: 1175}},
	}}}
	e.mu.Unlock()
	for _, route := range []returnRoute{directReturnRoute(ep), via} {
		for _, limit := range []int{1200, 1150} {
			hy.limit = limit
			want := limit - protocol.DataWireOverhead - 40
			if route.hasMesh() {
				want = min(limit, 1175) - protocol.DataWireOverhead - 40 - protocol.MeshDatagramOverhead(2)
			}
			for _, flags := range []byte{0x02, 0x12} {
				p := buildTestSYNPacket(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("100.64.0.2"), 1460)
				p[33] = flags
				parsed, err := pktutil.Parse(p)
				if err != nil {
					t.Fatal(err)
				}
				e.clampReturnMSS(pr, route, parsed, p)
				if got := int(binary.BigEndian.Uint16(p[42:44])); got != want {
					t.Fatalf("mesh=%t flags=%#x limit=%d got MSS=%d want=%d", route.hasMesh(), flags, limit, got, want)
				}
			}
		}
	}
}

func TestDynamicPMTUDUpgradeEndpointBindingAndPTB(t *testing.T) {
	privA, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubA, pubB := privA.Public(), privB.Public()

	stMgr, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	if err := stMgr.Update(func(s *state.ConfigState) {
		s.NodeKey = privA
	}); err != nil {
		t.Fatal(err)
	}
	memTUN := tun.NewMemoryDevice("pmtud-test", 1400)
	e, err := New(Options{State: stMgr, TUN: memTUN, Hub: transport.NewHub(), UnmanagedUnderlay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	ipA := netip.MustParseAddr("100.64.0.1")
	ipB := netip.MustParseAddr("100.64.0.2")
	epB1 := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.2:51820"}
	epB2 := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.3:51820"}

	e.applyNetMap(types.NetMap{
		Self: types.PeerNode{NodeKey: pubA, IPv4: ipA, Online: true},
		Peers: []types.PeerNode{
			{NodeKey: pubB, IPv4: ipB, Online: true, Endpoints: []types.Endpoint{epB1, epB2}},
		},
	}, true)
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)
	e.selector.RecordRx(pubB, epB1, 10*time.Millisecond)

	pr := e.getPeerRuntime(pubB)
	if pr == nil {
		t.Fatal("missing peer runtime")
	}

	// 1. Before PMTUD probe ack, direct UDP starts conservatively at MinPathMTU (1280) -> SYN MSS clamped to 1240.
	if got := e.effectivePeerMTU(pr); got != tun.MinPathMTU {
		t.Fatalf("initial effectivePeerMTU=%d, want %d", got, tun.MinPathMTU)
	}
	syn1 := buildTestSYNPacket(ipA, ipB, 1460)
	if peer, _ := e.routeOutboundPacket(syn1); peer != pr {
		t.Fatal("SYN did not route to peer")
	}
	if gotMSS := binary.BigEndian.Uint16(syn1[42:44]); gotMSS != tun.MinPathMTU-40 {
		t.Fatalf("pre-PMTUD clamped MSS=%d, want %d", gotMSS, tun.MinPathMTU-40)
	}

	// 2. Packet exceeding effectivePeerMTU (1280) before probe is dropped and triggers ICMP Packet Too Big (1280).
	oversized := pktutil.BuildUDPPacket(ipA, ipB, 40000, 5201, make([]byte, 1380-28))
	if peer, _ := e.routeOutboundPacket(oversized); peer != nil {
		t.Fatal("packet exceeding effectivePeerMTU should be dropped with ICMP PTB")
	}
	select {
	case ptb := <-memTUN.ReceiveInbound():
		if len(ptb) < 28 || ptb[9] != 1 || ptb[20] != 3 || ptb[21] != 4 {
			t.Fatalf("expected ICMPv4 Fragmentation Needed, got %x", ptb[:min(len(ptb), 28)])
		}
		if gotMTU := int(binary.BigEndian.Uint16(ptb[26:28])); gotMTU != tun.MinPathMTU {
			t.Fatalf("ICMP PTB MTU=%d, want %d", gotMTU, tun.MinPathMTU)
		}
	case <-time.After(time.Second):
		t.Fatal("did not receive ICMP Packet Too Big for oversized outbound packet")
	}

	// 3. Verified PacketMTUProbeAck for epB1 upgrades effectivePeerMTU to 1400.
	cmB := crypto.NewManager(privB)
	cmB.SetAuthorizedPeers([]types.PublicKey{pubA})
	const probeID uint64 = 777
	pr.mtuProbeMu.Lock()
	pr.pendingMTUProbes = map[uint64]pendingMTUProbe{
		probeID: {targetMTU: 1400, ep: epB1, sentAt: time.Now()},
	}
	pr.mtuProbeMu.Unlock()

	ackPkt, err := protocol.EncodeMTUProbeAck(protocol.MTUProbe{
		Sender: pubB, ProbeID: probeID, TargetMTU: 1400, SentAt: time.Now().Unix(),
	}, pubA, cmB.SignMeshHop)
	if err != nil {
		t.Fatal(err)
	}
	e.handleIncomingMTUProbeAck(ackPkt, epB1, sourceDirect)

	if got := e.effectivePeerMTU(pr); got != 1400 {
		t.Fatalf("upgraded effectivePeerMTU=%d, want 1400", got)
	}
	if peer, _ := e.routeOutboundPacket(oversized); peer != pr {
		t.Fatal("1380B packet failed to route after PMTUD upgraded to 1400")
	}
	syn2 := buildTestSYNPacket(ipA, ipB, 1460)
	if peer, _ := e.routeOutboundPacket(syn2); peer != pr {
		t.Fatal("post-PMTUD SYN did not route")
	}
	if gotMSS := binary.BigEndian.Uint16(syn2[42:44]); gotMSS != 1400-40 {
		t.Fatalf("post-PMTUD clamped MSS=%d, want %d", gotMSS, 1400-40)
	}

	// 4. An unconfirmed challenger does not change the active path's MTU.
	// Once the primary fails over, epB2 must not reuse epB1's probed 1400 MTU.
	e.selector.RecordRx(pubB, epB2, 1*time.Millisecond)
	if got := e.effectivePeerMTU(pr); got != 1400 {
		t.Fatalf("unconfirmed challenger changed effectivePeerMTU=%d, want 1400", got)
	}
	e.selector.RecordSendFailure(pubB, epB1)
	if got := e.effectivePeerMTU(pr); got != tun.MinPathMTU {
		t.Fatalf("after endpoint switch effectivePeerMTU=%d, want %d", got, tun.MinPathMTU)
	}
}
