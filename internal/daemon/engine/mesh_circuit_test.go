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
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestMeshCircuitRequiresConfirmationOnSamePath(t *testing.T) {
	var tx, rx meshCircuits
	var zero protocol.MeshCircuitID
	now := time.Now()
	a, b, c := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{3}
	route := protocol.MeshCircuitRoute{Source: a, Target: c, TTL: protocol.DefaultHopTTL}
	rxKey := meshCircuitKey{
		peer: a, route: route, connID: 12,
		ep: types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.1:30101"},
	}
	txKey := meshCircuitKey{
		peer: b, route: route, connID: 11,
		ep: types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.2:30100"},
	}
	id, nonce := tx.outgoing(txKey, now)
	if id != zero || nonce == ([16]byte{}) {
		t.Fatal("send path did not start unconfirmed")
	}
	msg := protocol.MeshCircuitSetup{MeshCircuitRoute: route, Nonce: nonce, SentAt: now.UnixNano()}
	in := meshCircuitIn{key: rxKey, next: c, openedAt: msg.SentAt, expires: now.Add(meshCircuitLease)}
	phase, id := rx.accept(in, msg, now)
	if phase != protocol.MeshCircuitChallenge || id == zero {
		t.Fatal("new circuit did not issue a challenge")
	}
	msg.ID, msg.Phase = id, protocol.MeshCircuitReady
	tx.handleReply(txKey, msg, now)
	if got, _ := tx.outgoing(txKey, now); got != zero {
		t.Fatal("ready message without challenge confirmation enabled transmit")
	}
	if _, ok := rx.receive(id, rxKey.ep, rxKey.connID, now); ok {
		t.Fatal("challenge ID was usable for forwarding")
	}

	msg.Phase = protocol.MeshCircuitChallenge
	if !tx.handleReply(txKey, msg, now) {
		t.Fatal("matching challenge did not trigger a confirmation")
	}
	msg.Phase = protocol.MeshCircuitConfirm
	other := in
	other.key.connID++
	if _, got := rx.accept(other, msg, now); got != zero {
		t.Fatal("confirmation on a different TCP connection installed a circuit")
	}
	phase, got := rx.accept(in, msg, now)
	if phase != protocol.MeshCircuitReady || got != id {
		t.Fatal("confirmation did not activate circuit")
	}
	msg.Phase = protocol.MeshCircuitReady
	tx.handleReply(txKey, msg, now)
	if got, _ := tx.outgoing(txKey, now); got != id {
		t.Fatal("matching ready message did not activate transmit")
	}
	if _, ok := rx.receive(id, rxKey.ep, rxKey.connID+1, now); ok {
		t.Fatal("old token worked on a new connection")
	}
	wrongEndpoint := rxKey.ep
	wrongEndpoint.Addr = "192.0.2.3:30101"
	if _, ok := rx.receive(id, wrongEndpoint, rxKey.connID, now); ok {
		t.Fatal("token worked at a different source endpoint")
	}

	renewAt := now.Add(time.Second)
	current, renew := tx.outgoing(txKey, renewAt)
	if current != id || renew == ([16]byte{}) {
		t.Fatal("active circuit did not request renewal while continuing to send")
	}
	msg.Phase, msg.Nonce, msg.SentAt = protocol.MeshCircuitOpen, renew, renewAt.UnixNano()
	in.openedAt, in.expires = msg.SentAt, renewAt.Add(meshCircuitLease)
	if phase, got := rx.accept(in, msg, renewAt); phase != protocol.MeshCircuitReady || got != id {
		t.Fatal("valid renewal changed the active circuit ID")
	}
	if _, got := rx.accept(in, msg, renewAt); got != zero {
		t.Fatal("setup replay extended the circuit")
	}
	if _, ok := rx.receive(id, rxKey.ep, rxKey.connID, in.expires); ok {
		t.Fatal("expired circuit still permitted forwarding")
	}
	// A receiver that restarted under the same NodeKey has no old binding.
	// An outstanding renewal has to complete a fresh challenge there.
	var restarted meshCircuits
	phase, newID := restarted.accept(in, msg, renewAt)
	if phase != protocol.MeshCircuitChallenge || newID == zero || newID == id {
		t.Fatal("restarted receiver accepted the previous token")
	}
	msg.Phase, msg.ID = phase, newID
	if !tx.handleReply(txKey, msg, renewAt) {
		t.Fatal("outstanding renewal could not rebind after restart")
	}
	msg.Phase = protocol.MeshCircuitConfirm
	if phase, got := restarted.accept(in, msg, renewAt); phase != protocol.MeshCircuitReady || got != newID {
		t.Fatal("receiver did not activate the replacement token")
	}
	msg.Phase = protocol.MeshCircuitReady
	tx.handleReply(txKey, msg, renewAt)
	if got, _ := tx.outgoing(txKey, renewAt); got != newID {
		t.Fatal("sender kept the previous token after a confirmed restart")
	}
	rx.removePeer(c)
	if _, ok := rx.receive(id, rxKey.ep, rxKey.connID, renewAt); ok {
		t.Fatal("revoking the fixed next hop did not remove the circuit")
	}
	tx.reset()
	if got, _ := tx.outgoing(txKey, renewAt); got != zero {
		t.Fatal("authorization reset retained transmit circuit")
	}
}

func TestMeshCircuitAcrossPlainCarriers(t *testing.T) {
	for _, carriers := range [][2]types.TransportProto{
		{types.ProtoUDP, types.ProtoTCP},
		{types.ProtoTCP, types.ProtoUDP},
	} {
		t.Run(string(carriers[0])+"-"+string(carriers[1]), func(t *testing.T) {
			testMeshCircuitAcrossPlainCarriers(t, carriers)
		})
	}
}

func testMeshCircuitAcrossPlainCarriers(t *testing.T, carriers [2]types.TransportProto) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var nodes [3]*Engine
	var members [3]types.PeerNode
	var devices [3]*tun.MemoryDevice
	for i, ip := range []string{"100.64.0.31", "100.64.0.32", "100.64.0.33"} {
		st, err := state.LoadOrCreate("")
		if err != nil {
			t.Fatal(err)
		}
		mode := types.RelayModeOff
		if i == 1 {
			mode = types.RelayModeOn
		}
		if err := st.Update(func(s *state.ConfigState) { s.RelayMode = mode }); err != nil {
			t.Fatal(err)
		}
		devices[i] = tun.NewMemoryDevice("mesh-circuit-"+ip, 0)
		e, err := New(Options{State: st, TUN: devices[i]})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = e.Close() })
		nodes[i] = e
		members[i] = types.PeerNode{NodeKey: e.cryptoMgr.LocalPublicKey(), IPv4: netip.MustParseAddr(ip)}
	}
	for i, e := range nodes {
		var peers []types.PublicKey
		e.mu.Lock()
		e.netMap.Self = members[i]
		for j, member := range members {
			if j != i {
				peers = append(peers, member.NodeKey)
				e.peersByKey[member.NodeKey] = &peerRuntime{nodeKey: member.NodeKey, meta: member}
			}
		}
		e.mu.Unlock()
		e.cryptoMgr.SetAuthorizedPeers(peers)
		e.selector.SetAllowLoopback(true)
		until := time.Now().Add(time.Minute)
		e.controlUntil.Store(&until)
	}
	a, b, c := nodes[0], nodes[1], nodes[2]
	aKey, bKey, cKey := members[0].NodeKey, members[1].NodeKey, members[2].NodeKey
	var txA, txB atomic.Uint64
	bInbound := startCircuitTestCarrier(t, b, carriers[0], nil)
	cInbound := startCircuitTestCarrier(t, c, carriers[1], nil)
	startCircuitTestCarrier(t, a, carriers[0], &txA)
	startCircuitTestCarrier(t, b, carriers[1], &txB)
	a.selector.RecordRx(bKey, bInbound, time.Millisecond)
	b.selector.RecordRx(cKey, cInbound, time.Millisecond)

	// Install the normal end-to-end session before feeding ciphertext to Mesh.
	init, err := a.cryptoMgr.InitiateHandshake(cKey)
	if err != nil {
		t.Fatal(err)
	}
	_, ack, _, err := c.cryptoMgr.HandleHandshakeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.cryptoMgr.HandleHandshakeAck(ack); err != nil {
		t.Fatal(err)
	}
	frame := protocol.MeshForward{TTL: protocol.DefaultHopTTL, Source: aKey, Target: cKey}
	send := func(inner []byte) {
		t.Helper()
		frame.Inner = inner
		if err := a.sendMeshHop(bKey, frame); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(port uint16, msg string) ([]byte, []byte) {
		t.Helper()
		raw := pktutil.BuildUDPPacket(members[0].IPv4, members[2].IPv4, 34000, port, []byte(msg))
		inner, err := a.cryptoMgr.SealPacket(cKey, raw)
		if err != nil {
			t.Fatal(err)
		}
		return raw, inner
	}
	receive := func(want []byte) {
		t.Helper()
		select {
		case got := <-devices[2].ReceiveInbound():
			if !bytes.Equal(got, want) {
				t.Fatalf("unexpected packet delivered to C: %x; expected %x", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("did not deliver payload to C: %v", ctx.Err())
		}
	}
	raw, first := encode(34001, "authenticated fallback")
	send(first)
	receive(raw)
	if txA.Load() != 0 || txB.Load() != 0 {
		t.Fatal("first packet used a circuit before confirmation")
	}

	var alreadyDelivered []byte
	for {
		beforeA, beforeB := txA.Load(), txB.Load()
		raw, inner := encode(34001, "verified circuit data")
		send(inner)
		receive(raw)
		if txA.Load() > beforeA && txB.Load() > beforeB {
			alreadyDelivered = inner
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// B forwards opaque packets on the live path. C remains the verifier.
	srcPrefixes := []netip.Prefix{netip.PrefixFrom(members[0].IPv4, 32)}
	dstPrefixes := []netip.Prefix{netip.PrefixFrom(members[2].IPv4, 32)}
	c.pktFilter.SetRules([]types.FilterRule{
		{Action: types.FilterDrop, SrcPrefixes: srcPrefixes, DstPrefixes: dstPrefixes, DstPortStart: 34002, DstPortEnd: 34002},
		{Action: types.FilterAccept, SrcPrefixes: srcPrefixes, DstPrefixes: dstPrefixes},
	})
	_, corrupted := encode(34001, "ciphertext tampered")
	corrupted[len(corrupted)-1] ^= 1
	_, denied := encode(34002, "denied at C")
	beforeB := txB.Load()
	send(alreadyDelivered)
	send(corrupted)
	send(denied)
	raw, valid := encode(34001, "delivery after rejections")
	send(valid)
	receive(raw)
	if got := txB.Load() - beforeB; got != 4 {
		t.Fatalf("B forwarded %d circuit frames, want 4", got)
	}
}

func startCircuitTestCarrier(t *testing.T, e *Engine, proto types.TransportProto, count *atomic.Uint64) types.Endpoint {
	t.Helper()
	const addr = "127.0.0.1:0"
	var driver transport.Driver
	if proto == types.ProtoUDP {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		udp := transport.NewBorrowingUDPDriver(conn, e.OnTransportPacket, e.OnTransportPacketBatch)
		driver = circuitTestUDP{UDPDriver: udp, count: count}
	} else {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		tcp := transport.NewTCPDriver(ln, nil, e.OnTransportPacket)
		driver = circuitTestTCP{TCPDriver: tcp, count: count}
	}
	e.hub.Register(driver)
	return types.Endpoint{Proto: proto, Addr: driver.LocalAddr()}
}

type circuitTestUDP struct {
	*transport.UDPDriver
	count *atomic.Uint64
}

func (d circuitTestUDP) Send(ctx context.Context, addr string, pkt []byte) error {
	countCircuitFrame(d.count, pkt)
	return d.UDPDriver.Send(ctx, addr, pkt)
}

func (d circuitTestUDP) SendBatch(ctx context.Context, addr string, pkts [][]byte) (int, error) {
	for _, pkt := range pkts {
		countCircuitFrame(d.count, pkt)
	}
	return d.UDPDriver.SendBatch(ctx, addr, pkts)
}

type circuitTestTCP struct {
	*transport.TCPDriver
	count *atomic.Uint64
}

func (d circuitTestTCP) SendTCPConnectionBatch(ctx context.Context, addr string, connID uint64, pkts [][]byte) (int, error) {
	for _, pkt := range pkts {
		countCircuitFrame(d.count, pkt)
	}
	return d.TCPDriver.SendTCPConnectionBatch(ctx, addr, connID, pkts)
}

func countCircuitFrame(count *atomic.Uint64, pkt []byte) {
	if count != nil && len(pkt) >= protocol.HeaderMinSize && protocol.PacketType(pkt[2]) == protocol.PacketMeshCircuitData {
		count.Add(1)
	}
}

func TestMeshCircuitDataRejectsTamperedAndReplayedFramesAtRelay(t *testing.T) {
	var nodes [3]*Engine
	var members [3]types.PeerNode
	for i, ip := range []string{"100.64.0.41", "100.64.0.42", "100.64.0.43"} {
		st, err := state.LoadOrCreate("")
		if err != nil {
			t.Fatal(err)
		}
		mode := types.RelayModeOff
		if i == 1 {
			mode = types.RelayModeOn
		}
		if err := st.Update(func(s *state.ConfigState) { s.RelayMode = mode }); err != nil {
			t.Fatal(err)
		}
		e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("mesh-replay-"+ip, 0)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = e.Close() })
		nodes[i] = e
		members[i] = types.PeerNode{NodeKey: e.cryptoMgr.LocalPublicKey(), IPv4: netip.MustParseAddr(ip)}
	}
	for i, e := range nodes {
		var peers []types.PublicKey
		e.mu.Lock()
		e.netMap.Self = members[i]
		for j, m := range members {
			if j != i {
				peers = append(peers, m.NodeKey)
				e.peersByKey[m.NodeKey] = &peerRuntime{nodeKey: m.NodeKey, meta: m}
			}
		}
		e.mu.Unlock()
		e.cryptoMgr.SetAuthorizedPeers(peers)
	}
	a, b := nodes[0], nodes[1]
	aKey, bKey, cKey := members[0].NodeKey, members[1].NodeKey, members[2].NodeKey

	// Register a valid inbound circuit on relay B for A -> B -> C.
	srcEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:40001"}
	nextEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:40002"}
	b.selector.SetAllowLoopback(true)
	b.selector.RecordRx(cKey, nextEp, time.Millisecond)
	cid := protocol.MeshCircuitID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.meshCircuits.mu.Lock()
	b.meshCircuits.in = map[protocol.MeshCircuitID]meshCircuitIn{
		cid: {
			key: meshCircuitKey{
				peer: aKey, ep: srcEp,
				route: protocol.MeshCircuitRoute{Source: aKey, Target: cKey, TTL: protocol.DefaultHopTTL},
			},
			next:    cKey,
			nextEP:  nextEp,
			expires: time.Now().Add(time.Minute),
		},
	}
	b.meshCircuits.mu.Unlock()

	// Build an opaque inner data frame from A to C.
	inner := make([]byte, protocol.DataHeaderSize+16)
	protocol.WriteHeader(inner, protocol.PacketData, 0)
	copy(inner[4:36], aKey[:])

	// 1. Hop-MAC authenticated PacketMeshCircuitData: accepted once, exact duplicate & tampered rejected before relay queue.
	wireHop, err := a.encodeMeshCircuitDataFrame(nil, bKey, cid, time.Now().Unix(), inner, a.getPeerRuntime(bKey))
	if err != nil {
		t.Fatalf("encodeMeshCircuitDataFrame (hop): %v", err)
	}
	if _, relayOK, _, _, _, _ := b.processInboundMeshFrameCached(wireHop, protocol.PacketMeshCircuitData, srcEp, sourceDirect, 0, nil, nil); !relayOK {
		t.Fatal("valid hop-authenticated circuit frame was rejected by relay B")
	}
	if _, relayOK, _, _, _, _ := b.processInboundMeshFrameCached(wireHop, protocol.PacketMeshCircuitData, srcEp, sourceDirect, 0, nil, nil); relayOK {
		t.Fatal("duplicate hop-authenticated circuit frame MUST NOT enter relay queue")
	}
	tamperedHop := bytes.Clone(wireHop)
	tamperedHop[protocol.MeshCircuitHeaderSize] ^= 0xff
	if _, relayOK, _, _, _, _ := b.processInboundMeshFrameCached(tamperedHop, protocol.PacketMeshCircuitData, srcEp, sourceDirect, 0, nil, nil); relayOK {
		t.Fatal("tampered hop-authenticated circuit frame MUST NOT enter relay queue")
	}

	// 2. AES-GMAC authenticated PacketMeshCircuitData: bind GMAC, verify once, reject duplicate & tampered.
	salt, ok := a.cryptoMgr.MeshTxSalt(bKey)
	if !ok {
		t.Fatal("expected MeshTxSalt for peer B")
	}
	if accepted, _ := b.cryptoMgr.AcceptMeshBind(aKey, time.Now().UnixNano(), salt); !accepted {
		t.Fatal("AcceptMeshBind failed")
	}
	a.getPeerRuntime(bKey).meshFastTxReady.Store(true)

	wireGMAC, err := a.encodeMeshCircuitDataFrame(nil, bKey, cid, time.Now().Unix(), inner, a.getPeerRuntime(bKey))
	if err != nil {
		t.Fatalf("encodeMeshCircuitDataFrame (gmac): %v", err)
	}
	if _, relayOK, _, _, _, _ := b.processInboundMeshFrameCached(wireGMAC, protocol.PacketMeshCircuitData, srcEp, sourceDirect, 0, nil, nil); !relayOK {
		t.Fatal("valid GMAC-authenticated circuit frame was rejected by relay B")
	}
	if _, relayOK, _, _, _, _ := b.processInboundMeshFrameCached(wireGMAC, protocol.PacketMeshCircuitData, srcEp, sourceDirect, 0, nil, nil); relayOK {
		t.Fatal("duplicate GMAC-authenticated circuit frame MUST NOT enter relay queue")
	}
	tamperedGMAC := bytes.Clone(wireGMAC)
	tamperedGMAC[len(tamperedGMAC)-1] ^= 0x01
	if _, relayOK, _, _, _, _ := b.processInboundMeshFrameCached(tamperedGMAC, protocol.PacketMeshCircuitData, srcEp, sourceDirect, 0, nil, nil); relayOK {
		t.Fatal("tampered GMAC-authenticated circuit frame MUST NOT enter relay queue")
	}
}

func TestMeshCircuitReselectsStaleNextHopWithinTTL(t *testing.T) {
	sender := newRelayTestEngine(t, &scriptedRelayDriver{})
	driver := &scriptedRelayDriver{}
	relay := newRelayTestEngine(t, driver)
	source, local := sender.cryptoMgr.LocalPublicKey(), relay.cryptoMgr.LocalPublicKey()
	target, backup := mustGenKey(t), mustGenKey(t)
	relay.mu.Lock()
	for _, peer := range []types.PublicKey{source, target, backup} {
		relay.peersByKey[peer] = &peerRuntime{nodeKey: peer}
	}
	relay.mu.Unlock()
	sender.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{local})
	relay.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{source, target, backup})
	lease := time.Now().Add(time.Minute)
	relay.controlUntil.Store(&lease)

	incoming := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.1:41641"}
	original := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:41641"}
	alternate := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.3:41641"}
	relay.selector.RecordRx(target, original, time.Millisecond)
	relay.selector.RecordRx(backup, alternate, 10*time.Millisecond)
	relay.meshRouter.Recompute(
		[]types.PeerLink{{Target: backup, Proto: types.ProtoUDP, RTTMillis: 10}},
		[]types.PeerNode{
			{NodeKey: backup, Online: true, CanRelay: true, Links: []types.PeerLink{{Target: target, Proto: types.ProtoUDP, RTTMillis: 10}}},
			{NodeKey: target, Online: true},
		},
	)

	id := protocol.MeshCircuitID{1}
	relay.meshCircuits.mu.Lock()
	relay.meshCircuits.in = map[protocol.MeshCircuitID]meshCircuitIn{
		id: {
			key: meshCircuitKey{
				peer: source, ep: incoming, route: protocol.NewMeshCircuitRoute(source, target, 3, nil),
			},
			next: target, nextEP: original, expires: time.Now().Add(meshCircuitLease),
		},
	}
	relay.meshCircuits.mu.Unlock()

	wire := func(seq uint64) []byte {
		t.Helper()
		packet, err := sender.encodeMeshCircuitDataFrame(nil, local, id, time.Now().Unix(), buildDummyInnerData(source, seq), nil)
		if err != nil {
			t.Fatal(err)
		}
		return packet
	}
	enqueue := func(seq uint64) queuedRelayFrame {
		t.Helper()
		item, ok, _, _, _, _ := relay.processInboundMeshFrameCached(wire(seq), protocol.PacketMeshCircuitData, incoming, sourceDirect, 0, &lease, nil)
		if !ok {
			t.Fatal("circuit data was dropped despite a usable route")
		}
		return item
	}

	queued := []queuedRelayFrame{enqueue(1)}
	defer queued[0].release()
	if queued[0].ep != original {
		t.Fatalf("initial endpoint = %v, want verified endpoint %v", queued[0].ep, original)
	}
	relay.selector.RecordSendFailure(target, original)
	var scratch [maxOutboundBatch][outboundWireBufSize]byte
	relay.flushQueuedRelayFrames(queued, &scratch)
	if old, new := driver.countData(original.Addr), driver.countData(alternate.Addr); old != 0 || new != 1 {
		t.Fatalf("queued frame sends: old endpoint %d, backup %d; want 0 and 1", old, new)
	}

	fresh := enqueue(2)
	defer fresh.release()
	if fresh.ep != alternate || fresh.nextPeer != backup || fresh.frame.TTL != 2 {
		t.Fatalf("queued circuit fallback chose %v via %v with TTL %d", fresh.nextPeer, fresh.ep, fresh.frame.TTL)
	}
	inline, ok := relay.processInboundMeshFrame(wire(3), protocol.PacketMeshCircuitData, incoming, sourceDirect, 0, nil)
	if !ok || inline.ep != alternate || inline.nextPeer != backup || inline.frame.TTL != 2 {
		t.Fatalf("inline circuit fallback = %v via %v, TTL %d, ok=%v", inline.nextPeer, inline.ep, inline.frame.TTL, ok)
	}
}
