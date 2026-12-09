package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/ctrlproxy"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type replyRecorder struct {
	proto    types.TransportProto
	failAddr string
	calls    []string
}

func (d *replyRecorder) Proto() types.TransportProto { return d.proto }
func (*replyRecorder) LocalAddr() string             { return "" }
func (*replyRecorder) Close() error                  { return nil }
func (d *replyRecorder) Send(_ context.Context, addr string, _ []byte) error {
	d.calls = append(d.calls, addr)
	if addr == d.failAddr {
		return net.ErrClosed
	}
	return nil
}

func TestDirectEchoReplyKeepsReceivedTransport(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("reply-transport", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	local, remote := netip.MustParseAddr("10.77.77.1"), netip.MustParseAddr("10.77.77.2")
	pr := &peerRuntime{nodeKey: types.PublicKey{2}}
	udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:15662"}
	backup := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:15663"}
	tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
	ud := &replyRecorder{proto: udp.Proto, failAddr: udp.Addr}
	td := &replyRecorder{proto: tcp.Proto}
	e.hub.Register(ud)
	e.hub.Register(td)
	e.selector.RecordRx(pr.nodeKey, tcp, time.Millisecond)
	e.selector.RecordRx(pr.nodeKey, udp, 40*time.Millisecond)
	e.selector.RecordRx(pr.nodeKey, backup, 50*time.Millisecond)

	receive := func(seq uint16, arrival types.Endpoint) pktutil.ParsedPacket {
		t.Helper()
		raw := pktutil.BuildUDPPacket(remote, local, 0, 0, nil)
		raw[9] = pktutil.ProtoICMPv4
		clear(raw[20:])
		raw[20] = 8
		binary.BigEndian.PutUint16(raw[24:], 41)
		binary.BigEndian.PutUint16(raw[26:], seq)
		req, err := pktutil.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		e.returnPaths.observe(pr, req, directReturnRoute(arrival))
		reply, ok := pktutil.BuildICMPEchoReply(req)
		if !ok {
			t.Fatal("could not build Echo reply")
		}
		pkt, err := pktutil.Parse(reply)
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	outbound := func(pkt pktutil.ParsedPacket) outboundFrame {
		return outboundFrame{peer: pr, wire: []byte{byte(pkt.ICMPSeq)}, reply: e.returnPaths.outbound(pr, pkt)}
	}
	first := receive(1, udp)
	second := receive(2, tcp)
	e.dispatchOutboundFrames([]outboundFrame{outbound(first), outbound(second)}, nil)
	if !slices.Equal(ud.calls, []string{udp.Addr, backup.Addr}) || !slices.Equal(td.calls, []string{tcp.Addr}) {
		t.Fatalf("unexpected protocol dispatch: UDP=%v TCP=%v", ud.calls, td.calls)
	}
	ud.failAddr = backup.Addr
	e.dispatchOutboundFrames([]outboundFrame{outbound(receive(3, backup))}, nil)
	if len(td.calls) != 1 {
		t.Fatalf("failed UDP reply fell back to TCP: %v", td.calls)
	}
}

func TestFlowInitiatorCanStillChangePaths(t *testing.T) {
	var paths returnPathTable
	pr := new(peerRuntime)
	local, remote := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	request, err := pktutil.Parse(pktutil.BuildUDPPacket(local, remote, 45100, 443, nil))
	if err != nil {
		t.Fatal(err)
	}
	response, err := pktutil.Parse(pktutil.BuildUDPPacket(remote, local, 443, 45100, nil))
	if err != nil {
		t.Fatal(err)
	}
	udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:15662"}
	hy2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.2:15663"}
	if paths.outbound(pr, request).active() {
		t.Fatal("locally initiated flow did not go through normal selection")
	}
	paths.observe(pr, response, directReturnRoute(hy2))
	if paths.outbound(pr, request).active() {
		t.Fatal("a reply pinned the locally initiated flow")
	}
	paths.reset()
	paths.observe(pr, response, directReturnRoute(hy2))
	if got := paths.outbound(pr, request); got.direct != hy2 {
		t.Fatalf("responding flow used %v, want %v", got, hy2)
	}
	paths.observe(pr, response, directReturnRoute(udp))
	if got := paths.outbound(pr, request); got.direct != udp {
		t.Fatalf("responding flow did not follow the protocol change: %v", got)
	}
}

func TestMeshReturnPathMirrorsMultiHopProtocols(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("mesh-return", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	srcA := types.PublicKey{10}
	r1 := types.PublicKey{11}
	r2 := types.PublicKey{12}
	prA := &peerRuntime{nodeKey: srcA}
	prR1 := &peerRuntime{nodeKey: r1, meta: types.PeerNode{NodeKey: r1, Online: true, CanRelay: true, MeshSourceRoute: true}}
	prR2 := &peerRuntime{nodeKey: r2, meta: types.PeerNode{NodeKey: r2, Online: true, CanRelay: true, MeshSourceRoute: true}}
	e.mu.Lock()
	e.peersByKey[srcA] = prA
	e.peersByKey[r1] = prR1
	e.peersByKey[r2] = prR2
	e.mu.Unlock()

	r2UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.22:41641"}
	r2HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.22:41643"}
	ud := &replyRecorder{proto: types.ProtoUDP}
	hd := &replyRecorder{proto: types.ProtoHY2}
	e.hub.Register(ud)
	e.hub.Register(hd)
	e.selector.RecordRx(r2, r2UDP, 2*time.Millisecond)
	e.selector.RecordRx(r2, r2HY2, 25*time.Millisecond)

	// Inbound packet traversed A --(TCP)--> R1 --(UDP)--> R2 --(HY2)--> C.
	trail := []protocol.MeshRouteHop{
		{Peer: r1, Proto: types.ProtoUDP},
		{Proto: types.ProtoTCP},
	}
	ret := meshReturnRoute(srcA, r2, types.ProtoHY2, trail, false)
	if !ret.hasMesh() || ret.meshLen != 3 {
		t.Fatalf("unexpected meshReturnRoute: %+v", ret)
	}
	plan, ok := e.resolveReturnMeshPlan(srcA, ret)
	if !ok {
		t.Fatal("resolveReturnMeshPlan failed")
	}
	if plan.nextHop != r2 || plan.proto != types.ProtoHY2 || plan.endpoint != r2HY2 {
		t.Fatalf("unexpected first return hop: %+v", plan)
	}
	if len(plan.remaining) != 2 ||
		plan.remaining[0].Peer != r1 || plan.remaining[0].Proto != types.ProtoUDP ||
		!plan.remaining[1].Peer.IsZero() || plan.remaining[1].Proto != types.ProtoTCP {
		t.Fatalf("unexpected remaining return hops: %+v", plan.remaining)
	}

	// Verify returnPathTable records and replays the mesh return route for the reply flow.
	local, remote := netip.MustParseAddr("10.77.77.5"), netip.MustParseAddr("10.77.77.1")
	req, err := pktutil.Parse(pktutil.BuildUDPPacket(remote, local, 55000, 8080, nil))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := pktutil.Parse(pktutil.BuildUDPPacket(local, remote, 8080, 55000, nil))
	if err != nil {
		t.Fatal(err)
	}
	e.returnPaths.observe(prA, req, ret)
	got := e.returnPaths.outbound(prA, resp)
	if got != ret {
		t.Fatalf("returnPaths.outbound = %+v, want %+v", got, ret)
	}
}

func TestMeshReturnPathDoesNotFallBackToDirectOrOtherProtocol(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("mesh-return-strict", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	srcA := types.PublicKey{20}
	r1 := types.PublicKey{21}
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{srcA, r1})
	prA := &peerRuntime{nodeKey: srcA, meta: types.PeerNode{NodeKey: srcA, Online: true}}
	prR1 := &peerRuntime{nodeKey: r1, meta: types.PeerNode{NodeKey: r1, Online: true, CanRelay: true, MeshSourceRoute: true}}
	e.mu.Lock()
	e.peersByKey[srcA] = prA
	e.peersByKey[r1] = prR1
	e.mu.Unlock()

	directA := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.30:41641"}
	r1UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.31:41641"}
	r1HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.31:41643"}
	ud := &replyRecorder{proto: types.ProtoUDP}
	hd := &replyRecorder{proto: types.ProtoHY2, failAddr: r1HY2.Addr}
	e.hub.Register(ud)
	e.hub.Register(hd)
	e.selector.RecordRx(srcA, directA, 2*time.Millisecond)
	e.selector.RecordRx(r1, r1UDP, 3*time.Millisecond)
	e.selector.RecordRx(r1, r1HY2, 10*time.Millisecond)

	ret := meshReturnRoute(srcA, r1, types.ProtoHY2, []protocol.MeshRouteHop{{Proto: types.ProtoTCP}}, true)
	// Even if srcA has a pending direct wake path, a mesh return route must not
	// bypass the symmetric relay path or fall back to direct/UDP when HY2 fails.
	prA.wakePath.Store(&idleWakePath{endpoint: directA, started: time.Now()})
	e.sendDataBatch(prA, [][]byte{[]byte("reply-payload")}, nil, ret)
	if len(hd.calls) == 0 || hd.calls[0] != r1HY2.Addr {
		t.Fatalf("expected HY2 attempt to %s, got %v", r1HY2.Addr, hd.calls)
	}
	if len(ud.calls) != 0 {
		t.Fatalf("failed mesh return fell back to UDP/direct: %v", ud.calls)
	}

	// Once HY2 recovers, the reply uses R1 over HY2 while still ignoring directA.
	hd.failAddr = ""
	hd.calls = nil
	e.selector.RecordRx(r1, r1HY2, 10*time.Millisecond)
	e.sendDataBatch(prA, [][]byte{[]byte("reply-recovered")}, nil, ret)
	if !slices.Equal(hd.calls, []string{r1HY2.Addr}) {
		t.Fatalf("recovered mesh return calls = %v, want [%s]", hd.calls, r1HY2.Addr)
	}
	if len(ud.calls) != 0 {
		t.Fatalf("recovered mesh return leaked to UDP/direct: %v", ud.calls)
	}
}

func TestAllowInboundPeerRouteEnforcesPinnedHopsAndProtocols(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("inbound-route-lock", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	dst := types.PublicKey{30}
	r1 := types.PublicKey{31}
	r2 := types.PublicKey{32}

	routes := map[types.PublicKey][]types.PeerRouteHop{
		dst: {
			{Target: r1, Proto: types.ProtoTCP},
			{Target: r2, Proto: types.ProtoHY2},
			{Target: dst, Proto: types.ProtoAnyTLS},
		},
	}
	e.peerRoutes.Store(&routes)

	exact := meshReturnRoute(dst, r1, types.ProtoTCP, []protocol.MeshRouteHop{
		{Peer: r2, Proto: types.ProtoHY2},
		{Proto: types.ProtoAnyTLS},
	}, true)
	if !e.allowInboundPeerRoute(dst, sourcePeerRelay, exact) {
		t.Fatal("exact matching multi-hop return route was rejected")
	}
	if e.allowInboundPeerRoute(dst, sourceDirect, returnRoute{}) {
		t.Fatal("direct inbound packet should be rejected when peer route is pinned")
	}
	if e.allowInboundPeerRoute(dst, sourceCenterRelay, returnRoute{}) {
		t.Fatal("center-relay inbound packet should be rejected when peer route is pinned")
	}
	wrongProto := meshReturnRoute(dst, r1, types.ProtoUDP, []protocol.MeshRouteHop{
		{Peer: r2, Proto: types.ProtoHY2},
		{Proto: types.ProtoAnyTLS},
	}, true)
	if e.allowInboundPeerRoute(dst, sourcePeerRelay, wrongProto) {
		t.Fatal("wrong first-hop protocol should be rejected")
	}
	wrongLastProto := meshReturnRoute(dst, r1, types.ProtoTCP, []protocol.MeshRouteHop{
		{Peer: r2, Proto: types.ProtoHY2},
		{Proto: types.ProtoUDP},
	}, true)
	if e.allowInboundPeerRoute(dst, sourcePeerRelay, wrongLastProto) {
		t.Fatal("wrong downstream protocol should be rejected")
	}
	wrongHop := meshReturnRoute(dst, r2, types.ProtoTCP, []protocol.MeshRouteHop{
		{Peer: r1, Proto: types.ProtoHY2},
		{Proto: types.ProtoAnyTLS},
	}, true)
	if e.allowInboundPeerRoute(dst, sourcePeerRelay, wrongHop) {
		t.Fatal("wrong relay order should be rejected")
	}
	shorter := meshReturnRoute(dst, r1, types.ProtoTCP, []protocol.MeshRouteHop{
		{Proto: types.ProtoAnyTLS},
	}, true)
	if e.allowInboundPeerRoute(dst, sourcePeerRelay, shorter) {
		t.Fatal("mismatched hop count should be rejected")
	}

	// Single first-hop pin with auto protocol allows matching first hop only.
	firstOnly := map[types.PublicKey][]types.PeerRouteHop{
		dst: {{Target: r1}},
	}
	e.peerRoutes.Store(&firstOnly)
	if !e.allowInboundPeerRoute(dst, sourcePeerRelay, shorter) {
		t.Fatal("first-hop pin should allow matching first hop with any protocol")
	}
	if e.allowInboundPeerRoute(dst, sourcePeerRelay, wrongHop) {
		t.Fatal("first-hop pin should reject traffic returning from a different relay")
	}
	if e.allowInboundPeerRoute(dst, sourceDirect, returnRoute{}) {
		t.Fatal("first-hop pin should reject direct inbound traffic")
	}
}

func TestPinnedPeerRelaySuppressesDirectProbes(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("suppress-direct-probes", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	dst := types.PublicKey{40}
	r1 := types.PublicKey{41}
	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.40:41641"}
	prDst := &peerRuntime{nodeKey: dst, meta: types.PeerNode{NodeKey: dst, Online: true, Endpoints: []types.Endpoint{ep}}}
	e.mu.Lock()
	e.peersByKey[dst] = prDst
	e.mu.Unlock()

	ud := &replyRecorder{proto: types.ProtoUDP}
	e.hub.Register(ud)
	e.selector.SetCandidates(dst, []types.Endpoint{ep})
	e.selector.RecordRx(dst, ep, 5*time.Millisecond)

	routes := map[types.PublicKey][]types.PeerRouteHop{
		dst: {{Target: r1, Proto: types.ProtoAnyTLS}, {Target: dst, Proto: types.ProtoAnyTLS}},
	}
	e.peerRoutes.Store(&routes)
	e.selector.ResetPeerProofs(dst)

	if _, _, ok := e.selector.BestEndpoint(dst); ok {
		t.Fatal("ResetPeerProofs did not clear verified direct endpoint")
	}
	if cands := e.selector.AllCandidates(dst); len(cands) != 1 || cands[0] != ep {
		t.Fatalf("ResetPeerProofs lost candidates: %v", cands)
	}
	e.probePeerCandidates(dst, []types.Endpoint{ep}, true)
	e.executePunchBurst(dst, []types.Endpoint{ep}, 0, 0, false)
	e.probeMaintenancePeer(dst, time.Now())
	e.onAuthenticatedInboundDirectRx(prDst, dst, ep)
	time.Sleep(30 * time.Millisecond)
	if len(ud.calls) != 0 {
		t.Fatalf("pinned relay target received direct probes: %v", ud.calls)
	}
	if links := e.collectDirectLinks(); len(links) != 0 {
		t.Fatalf("collectDirectLinks advertised pinned relay target: %+v", links)
	}
}

func TestAutoMeshReturnFallsBackWhenReverseRelayFails(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("auto-mesh-fallback", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	srcA := types.PublicKey{50}
	r1 := types.PublicKey{51}
	r2 := types.PublicKey{52}
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{srcA, r1, r2})
	prA := &peerRuntime{nodeKey: srcA, meta: types.PeerNode{NodeKey: srcA, Online: true}}
	prR1 := &peerRuntime{nodeKey: r1, meta: types.PeerNode{NodeKey: r1, Online: true, CanRelay: true, MeshSourceRoute: true}}
	prR2 := &peerRuntime{nodeKey: r2, meta: types.PeerNode{NodeKey: r2, Online: true, CanRelay: true, MeshSourceRoute: true}}
	e.mu.Lock()
	e.peersByKey[srcA] = prA
	e.peersByKey[r1] = prR1
	e.peersByKey[r2] = prR2
	e.mu.Unlock()

	directA := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.50:41641"}
	r1HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.51:41643"}
	r2UDP := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.52:41641"}
	ud := &replyRecorder{proto: types.ProtoUDP}
	hd := &replyRecorder{proto: types.ProtoHY2, failAddr: r1HY2.Addr}
	e.hub.Register(ud)
	e.hub.Register(hd)
	e.selector.RecordRx(srcA, directA, 5*time.Millisecond)
	e.selector.RecordRx(r1, r1HY2, 10*time.Millisecond)
	e.selector.RecordRx(r2, r2UDP, 8*time.Millisecond)
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: r2, RTTMillis: 8, Proto: types.ProtoUDP, Protos: []types.TransportProto{types.ProtoUDP}}},
		[]types.PeerNode{
			{NodeKey: r2, Online: true, CanRelay: true, MeshSourceRoute: true, Links: []types.PeerLink{{Target: srcA, RTTMillis: 8, Proto: types.ProtoUDP, Protos: []types.TransportProto{types.ProtoUDP}}}},
			{NodeKey: srcA, Online: true},
		},
	)

	autoRet := meshReturnRoute(srcA, r1, types.ProtoHY2, []protocol.MeshRouteHop{{Proto: types.ProtoTCP}}, false)
	e.sendDataBatch(prA, [][]byte{[]byte("auto-reply")}, nil, autoRet)
	if len(hd.calls) == 0 || hd.calls[0] != r1HY2.Addr {
		t.Fatalf("expected initial symmetric attempt via %s, got %v", r1HY2.Addr, hd.calls)
	}
	if !slices.Equal(ud.calls, []string{directA.Addr}) {
		t.Fatalf("auto mesh return did not fall back to direct UDP: %v", ud.calls)
	}

	// Control replies (HandshakeAck / Pong) also fall back for auto mesh, but not for strict pinned routes.
	ud.calls = nil
	hd.calls = nil
	e.selector.RecordRx(r1, r1HY2, 10*time.Millisecond)
	e.sendReplyOverMeshReturn(srcA, []byte("auto-pong"), sourcePeerRelay, autoRet)
	if !slices.Equal(ud.calls, []string{r2UDP.Addr}) {
		t.Fatalf("auto control reply did not fall back to backup relay %s: %v", r2UDP.Addr, ud.calls)
	}

	ud.calls = nil
	hd.calls = nil
	e.selector.RecordRx(r1, r1HY2, 10*time.Millisecond)
	strictRet := meshReturnRoute(srcA, r1, types.ProtoHY2, []protocol.MeshRouteHop{{Proto: types.ProtoTCP}}, true)
	e.sendReplyOverMeshReturn(srcA, []byte("strict-pong"), sourcePeerRelay, strictRet)
	if len(ud.calls) != 0 {
		t.Fatalf("strict control reply fell back to backup relay: %v", ud.calls)
	}
}

func TestStrictPinnedInboundRefreshesExpiredFlowMarkedInitiated(t *testing.T) {
	var paths returnPathTable
	pr := &peerRuntime{nodeKey: types.PublicKey{60}}
	r1 := types.PublicKey{61}
	local, remote := netip.MustParseAddr("10.77.77.5"), netip.MustParseAddr("10.77.77.8")
	req, err := pktutil.Parse(pktutil.BuildUDPPacket(remote, local, 55000, 8080, []byte("from-origin")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := pktutil.Parse(pktutil.BuildUDPPacket(local, remote, 8080, 55000, []byte("from-target")))
	if err != nil {
		t.Fatal(err)
	}

	// Initial pinned flow learns strict return route.
	strictRet := meshReturnRoute(pr.nodeKey, r1, types.ProtoAnyTLS, []protocol.MeshRouteHop{{Proto: types.ProtoAnyTLS}}, true)
	paths.observe(pr, req, strictRet)
	if got := paths.outbound(pr, resp); got != strictRet {
		t.Fatalf("initial outbound = %+v, want %+v", got, strictRet)
	}

	// Simulate idle expiry followed by target sending first, which marks the tuple initiated=true.
	paths.reset()
	if got := paths.outbound(pr, resp); got.active() {
		t.Fatalf("expected empty route immediately after idle expiry, got %+v", got)
	}
	// Non-strict inbound must still not overwrite a locally initiated flow.
	autoRet := meshReturnRoute(pr.nodeKey, r1, types.ProtoUDP, []protocol.MeshRouteHop{{Proto: types.ProtoUDP}}, false)
	paths.observe(pr, req, autoRet)
	if got := paths.outbound(pr, resp); got.active() {
		t.Fatalf("non-strict inbound overwrote initiated flow: %+v", got)
	}
	// Authenticated strict pinned inbound on the same 5-tuple must recover the return route.
	paths.observe(pr, req, strictRet)
	if got := paths.outbound(pr, resp); got != strictRet {
		t.Fatalf("strict inbound failed to refresh expired flow: got %+v, want %+v", got, strictRet)
	}
}

func TestControlProxyPreservesMeshReturnRoutePerSession(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("ctrlproxy-mesh-return", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	peerA, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	engA, err := New(Options{State: peerA, TUN: tun.NewMemoryDevice("ctrlproxy-peer-a", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer engA.Close()

	srcA := engA.cryptoMgr.LocalPublicKey()
	r1 := types.PublicKey{71}
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{srcA, r1})
	engA.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{e.cryptoMgr.LocalPublicKey()})
	initPkt, err := engA.cryptoMgr.InitiateHandshake(e.cryptoMgr.LocalPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_, ackPkt, _, err := e.cryptoMgr.HandleHandshakeInit(initPkt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engA.cryptoMgr.HandleHandshakeAck(ackPkt); err != nil {
		t.Fatal(err)
	}

	prA := &peerRuntime{nodeKey: srcA, meta: types.PeerNode{NodeKey: srcA, Online: true}}
	prR1 := &peerRuntime{nodeKey: r1, meta: types.PeerNode{NodeKey: r1, Online: true, CanRelay: true, MeshSourceRoute: true}}
	e.mu.Lock()
	e.peersByKey[srcA] = prA
	e.peersByKey[r1] = prR1
	e.mu.Unlock()

	directA := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.70:41641"}
	r1HY2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.71:41643"}
	ud := &replyRecorder{proto: types.ProtoUDP}
	hd := &replyRecorder{proto: types.ProtoHY2}
	e.hub.Register(ud)
	e.hub.Register(hd)
	e.selector.RecordRx(srcA, directA, 2*time.Millisecond)
	e.selector.RecordRx(r1, r1HY2, 10*time.Millisecond)

	const streamID uint64 = 4242
	strictRet := meshReturnRoute(srcA, r1, types.ProtoHY2, []protocol.MeshRouteHop{{Proto: types.ProtoAnyTLS}}, true)
	synRaw := (ctrlproxy.Frame{Kind: ctrlproxy.KindSYN, StreamID: streamID}).Marshal()
	if !e.handleInboundCtrlProxyFrame(prA, srcA, synRaw, types.Endpoint{}, sourcePeerRelay, strictRet) {
		t.Fatal("handleInboundCtrlProxyFrame did not consume SYN")
	}
	// AllowServerPeer is false in this minimal setup, so Manager immediately replied with RST
	// over sendCtrlProxyFrame; verify it used the pinned mesh return route and never direct UDP.
	if len(hd.calls) == 0 || hd.calls[0] != r1HY2.Addr {
		t.Fatalf("ctrlproxy reply did not use mesh return hop %s: hy2=%v udp=%v", r1HY2.Addr, hd.calls, ud.calls)
	}
	if len(ud.calls) != 0 {
		t.Fatalf("ctrlproxy reply leaked to direct UDP: %v", ud.calls)
	}

	// Verify an active session continues using its saved mesh return route for DATA replies
	// and does not fall back to direct UDP when the pinned return hop fails.
	hd.calls = nil
	ud.calls = nil
	activeKey := ctrlProxyStreamKey{peer: srcA, streamID: streamID + 1}
	e.ctrlMu.Lock()
	e.ctrlProxyReplies[activeKey] = ctrlProxyReplyEntry{route: strictRet, updatedAt: time.Now()}
	e.ctrlMu.Unlock()
	dataOut := (ctrlproxy.Frame{Kind: ctrlproxy.KindDATA, StreamID: streamID + 1, Seq: 1, Payload: []byte("ok")}).Marshal()
	e.sendCtrlProxyFrame(srcA, dataOut)
	if !slices.Equal(hd.calls, []string{r1HY2.Addr}) || len(ud.calls) != 0 {
		t.Fatalf("ctrlproxy DATA reply used wrong path: hy2=%v udp=%v", hd.calls, ud.calls)
	}

	hd.calls = nil
	ud.calls = nil
	hd.failAddr = r1HY2.Addr
	e.sendCtrlProxyFrame(srcA, dataOut)
	if len(hd.calls) == 0 || len(ud.calls) != 0 {
		t.Fatalf("failed strict ctrlproxy reply fell back to direct: hy2=%v udp=%v", hd.calls, ud.calls)
	}

	// A direct frame from a new port refreshes older direct streams (e.g. after reboot/NAT rebind)
	// without overwriting an active mesh stream's return route.
	oldDirectKey := ctrlProxyStreamKey{peer: srcA, streamID: streamID + 2}
	newDirectEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.70:42641"}
	e.selector.RecordRx(srcA, newDirectEp, 2*time.Millisecond)
	e.ctrlMu.Lock()
	e.ctrlProxyReplies[oldDirectKey] = ctrlProxyReplyEntry{route: directReturnRoute(directA), updatedAt: time.Now()}
	e.ctrlMu.Unlock()
	ackRaw := (ctrlproxy.Frame{Kind: ctrlproxy.KindACK, StreamID: streamID + 3}).Marshal()
	if !e.handleInboundCtrlProxyFrame(prA, srcA, ackRaw, newDirectEp, sourceDirect, directReturnRoute(newDirectEp)) {
		t.Fatal("handleInboundCtrlProxyFrame did not consume direct ACK")
	}
	e.ctrlMu.Lock()
	refreshedDirect := e.ctrlProxyReplies[oldDirectKey].route
	keptMesh := e.ctrlProxyReplies[activeKey].route
	e.ctrlMu.Unlock()
	if refreshedDirect != directReturnRoute(newDirectEp) {
		t.Fatalf("stale direct ctrlproxy stream did not refresh to %+v: got %+v", newDirectEp, refreshedDirect)
	}
	if keptMesh != strictRet {
		t.Fatalf("direct ctrlproxy frame overwrote mesh stream return route: got %+v want %+v", keptMesh, strictRet)
	}
}

func TestPinnedRelaySameFlowRecoversAfterIdleExpiry(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := st.CreatePreAuthKey("pinned-expiry-e2e", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := control.NewServer(control.Config{}, st)
	srv.SetNodeFlapLimit(0, 0)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	tmpDir := t.TempDir()

	startEngine := func(name string, mode types.RelayMode) (*Engine, *tun.MemoryDevice, types.PeerNode) {
		t.Helper()
		mgr, err := state.LoadOrCreate(filepath.Join(tmpDir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dev := tun.NewMemoryDevice(name, tun.DefaultMTU)
		eng, err := New(Options{
			State:   mgr,
			TUN:     dev,
			UDPConn: udpConn,
		})
		if err != nil {
			_ = udpConn.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Close() })
		nm, err := eng.Up(ctx, UpRequest{
			ServerURL: ts.URL,
			AuthKey:   pak.Key,
			Hostname:  name,
			RelayMode: mode,
			CanRelay:  mode == types.RelayModeOn,
		})
		if err != nil {
			t.Fatalf("Up(%s): %v", name, err)
		}
		return eng, dev, nm.Self
	}

	origin, tunOrigin, selfOrigin := startEngine("exp-origin", types.RelayModeOff)
	relay, _, selfRelay := startEngine("exp-relay", types.RelayModeOn)
	target, tunTarget, selfTarget := startEngine("exp-target", types.RelayModeOff)

	waitPath := func(e *Engine, peerName, want string) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			for _, p := range e.Status().Peers {
				if p.Name == peerName && p.ActivePath == want {
					return
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("peer %s did not reach path %q", peerName, want)
	}
	waitPath(origin, selfTarget.Name, "direct-udp")
	waitPath(origin, selfRelay.Name, "direct-udp")
	waitPath(relay, selfTarget.Name, "direct-udp")

	if err := origin.SetPeerRelayPath(selfTarget.Name, selfRelay.Name, []types.PeerRelayHopSpec{
		{Peer: selfRelay.Name, Protocol: types.ProtoUDP},
		{Peer: selfTarget.Name, Protocol: types.ProtoUDP},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath: %v", err)
	}
	waitPath(origin, selfTarget.Name, "peer-relay")

	expectPkt := func(src, dst *tun.MemoryDevice, pkt []byte) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if err := src.InjectOutbound(pkt); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-dst.ReceiveInbound():
				if bytes.Equal(got, pkt) {
					return
				}
			case <-time.After(80 * time.Millisecond):
			}
		}
		t.Fatal("timed out waiting for expected packet")
	}

	// 1. Establish the flow over the pinned relay.
	req1 := pktutil.BuildUDPPacket(selfOrigin.IPv4, selfTarget.IPv4, 41100, 42100, []byte("initial-pinned"))
	rep1 := pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 42100, 41100, []byte("initial-return"))
	expectPkt(tunOrigin, tunTarget, req1)
	expectPkt(tunTarget, tunOrigin, rep1)

	// 2. Simulate idle expiry on target, then have target send first on the SAME 5-tuple.
	// Target marks the flow initiated and attempts direct, which origin must drop.
	target.returnPaths.reset()
	staleReply := pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 42100, 41100, []byte("target-first-after-expiry"))
	if err := tunTarget.InjectOutbound(staleReply); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-tunOrigin.ReceiveInbound():
		t.Fatalf("origin accepted direct packet after target flow expiry: %q", got)
	case <-time.After(200 * time.Millisecond):
	}

	// 3. Origin sends again on the SAME 5-tuple over the pinned relay (StrictReturn=true).
	// Target must overwrite the stale initiated entry and reply back through the pinned relay.
	req2 := pktutil.BuildUDPPacket(selfOrigin.IPv4, selfTarget.IPv4, 41100, 42100, []byte("relearn-same-tuple"))
	rep2 := pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 42100, 41100, []byte("recovered-return"))
	before := relay.Status().PeerRelayedFrames
	expectPkt(tunOrigin, tunTarget, req2)
	afterFwd := relay.Status().PeerRelayedFrames
	if afterFwd <= before {
		t.Fatalf("relearn packet bypassed pinned relay: before=%d after=%d", before, afterFwd)
	}
	expectPkt(tunTarget, tunOrigin, rep2)
	afterRev := relay.Status().PeerRelayedFrames
	if afterRev <= afterFwd {
		t.Fatalf("recovered reply bypassed pinned relay: afterFwd=%d afterRev=%d", afterFwd, afterRev)
	}
}
