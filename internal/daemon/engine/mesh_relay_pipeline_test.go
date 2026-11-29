package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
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

func TestPeerMeshEndpointCoalescesBatchDecryptAndTUNWrite(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	const totalPkts = 24
	dev := &asyncOrderedSystemTUN{
		MemoryDevice: tun.NewMemoryDevice("mesh-endpoint-batch", 0),
		doneCh:       make(chan struct{}),
		wantCount:    totalPkts,
	}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })

	srcPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hopPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	srcCrypto := crypto.NewManager(srcPriv)
	hopCrypto := crypto.NewManager(hopPriv)
	srcPub := srcCrypto.LocalPublicKey()
	hopPub := hopCrypto.LocalPublicKey()
	dstPub := e.cryptoMgr.LocalPublicKey()

	srcIP := netip.MustParseAddr("100.64.0.51")
	hopIP := netip.MustParseAddr("100.64.0.52")
	dstIP := netip.MustParseAddr("100.64.0.53")

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: dstPub, IPv4: dstIP}
	e.peersByKey[srcPub] = &peerRuntime{nodeKey: srcPub, meta: types.PeerNode{NodeKey: srcPub, IPv4: srcIP}}
	e.peersByKey[hopPub] = &peerRuntime{nodeKey: hopPub, meta: types.PeerNode{NodeKey: hopPub, IPv4: hopIP}}
	e.mu.Unlock()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{srcPub, hopPub})
	srcCrypto.SetAuthorizedPeers([]types.PublicKey{dstPub})
	hopCrypto.SetAuthorizedPeers([]types.PublicKey{dstPub})

	initPkt, err := srcCrypto.InitiateHandshake(dstPub)
	if err != nil {
		t.Fatal(err)
	}
	_, ackPkt, _, err := e.cryptoMgr.HandleHandshakeInit(initPkt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srcCrypto.HandleHandshakeAck(ackPkt); err != nil {
		t.Fatal(err)
	}
	hopSalt, ok := hopCrypto.MeshTxSalt(dstPub)
	if !ok {
		t.Fatal("missing hop mesh salt")
	}
	if accepted, _ := e.cryptoMgr.AcceptMeshBind(hopPub, time.Now().UnixNano(), hopSalt); !accepted {
		t.Fatal("failed to install hop mesh bind salt")
	}

	e.pktFilter.SetRules([]types.FilterRule{{
		Action:      types.FilterAccept,
		SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")},
		DstPrefixes: []netip.Prefix{netip.PrefixFrom(dstIP, 32)},
	}})

	meshWires := make([][]byte, totalPkts)
	for i := range totalPkts {
		var payload [4]byte
		binary.BigEndian.PutUint32(payload[:], uint32(i+1))
		raw := pktutil.BuildUDPPacket(srcIP, dstIP, 45000, 48080, payload[:])
		inner, err := srcCrypto.SealPacket(dstPub, raw)
		if err != nil {
			t.Fatal(err)
		}
		frame := protocol.MeshForward{
			TTL:      protocol.DefaultHopTTL - 1,
			Previous: hopPub,
			Source:   srcPub,
			Target:   dstPub,
			SentAt:   time.Now().Unix(),
			Inner:    inner,
		}
		wrapped, err := hopCrypto.EncodeMeshFast(nil, dstPub, frame, false)
		if err != nil {
			t.Fatal(err)
		}
		meshWires[i] = wrapped
	}

	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:42000"}
	e.OnTransportPacketBatch(meshWires, ep, 0)
	for _, w := range meshWires {
		clear(w)
	}

	select {
	case <-dev.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for peer mesh endpoint batch delivery")
	}

	dev.mu.Lock()
	defer dev.mu.Unlock()
	for i, got := range dev.seqs {
		if want := uint32(i + 1); got != want {
			t.Fatalf("mesh endpoint order mismatch at %d: got %d want %d", i, got, want)
		}
	}
}

type scriptedRelayDriver struct {
	mu       sync.Mutex
	onSend   func(addr string, pkts [][]byte) (int, error)
	sentByEp map[string][][]byte
}

func (d *scriptedRelayDriver) Proto() types.TransportProto { return types.ProtoUDP }
func (d *scriptedRelayDriver) LocalAddr() string           { return "127.0.0.1:49000" }
func (d *scriptedRelayDriver) Close() error                { return nil }

func (d *scriptedRelayDriver) Send(ctx context.Context, addr string, pkt []byte) error {
	_, err := d.SendBatch(ctx, addr, [][]byte{pkt})
	return err
}

func (d *scriptedRelayDriver) setOnSend(fn func(addr string, pkts [][]byte) (int, error)) {
	d.mu.Lock()
	d.onSend = fn
	d.mu.Unlock()
}

func (d *scriptedRelayDriver) SendBatch(_ context.Context, addr string, pkts [][]byte) (int, error) {
	d.mu.Lock()
	fn := d.onSend
	d.mu.Unlock()
	if fn != nil {
		n, err := fn(addr, pkts)
		if err != nil {
			return n, err
		}
	}
	d.mu.Lock()
	if d.sentByEp == nil {
		d.sentByEp = make(map[string][][]byte)
	}
	for _, p := range pkts {
		cp := append([]byte(nil), p...)
		d.sentByEp[addr] = append(d.sentByEp[addr], cp)
	}
	d.mu.Unlock()
	return len(pkts), nil
}

func isMeshForwardedDataFrame(pkt []byte) bool {
	pt, _, _, err := protocol.ParseHeader(pkt)
	if err != nil {
		return false
	}
	return pt == protocol.PacketMeshCircuitData || pt == protocol.PacketMeshBound ||
		pt == protocol.PacketMeshFast || pt == protocol.PacketMeshForward
}

func (d *scriptedRelayDriver) countData(addr string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, p := range d.sentByEp[addr] {
		if isMeshForwardedDataFrame(p) {
			n++
		}
	}
	return n
}

func (d *scriptedRelayDriver) dataPackets(addr string) [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out [][]byte
	for _, p := range d.sentByEp[addr] {
		if isMeshForwardedDataFrame(p) {
			out = append(out, p)
		}
	}
	return out
}

func (d *scriptedRelayDriver) count(addr string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sentByEp[addr])
}

func (d *scriptedRelayDriver) packets(addr string) [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([][]byte, len(d.sentByEp[addr]))
	copy(out, d.sentByEp[addr])
	return out
}

func newRelayTestEngine(t *testing.T, drv *scriptedRelayDriver) *Engine {
	t.Helper()
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Update(func(cfg *state.ConfigState) {
		cfg.CanRelay = true
		cfg.RelayMode = types.RelayModeOn
	})
	hub := transport.NewHub()
	hub.Register(drv)
	e, err := New(Options{
		State: st,
		TUN:   tun.NewMemoryDevice("relay-test", 0),
		Hub:   hub,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.selector.SetAllowLoopback(true)
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func mustGenKey(t *testing.T) types.PublicKey {
	t.Helper()
	priv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv.Public()
}

func buildDummyInnerData(source types.PublicKey, seq uint64) []byte {
	out := make([]byte, protocol.DataHeaderSize+32)
	protocol.WriteHeader(out, protocol.PacketData, 0)
	copy(out[4:12], source[:8])
	binary.BigEndian.PutUint64(out[12:20], seq)
	return out
}

func TestPeerMeshRelayFallbackNeverRoutesBackToUpstream(t *testing.T) {
	upstreamEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49101"}
	badTargetEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49102"}

	var badAttempts atomic.Int32
	drv := &scriptedRelayDriver{
		onSend: func(addr string, pkts [][]byte) (int, error) {
			if addr == badTargetEp.Addr {
				for _, p := range pkts {
					if isMeshForwardedDataFrame(p) {
						badAttempts.Add(1)
					}
				}
				return 0, errors.New("simulated primary next-hop failure")
			}
			return 0, nil
		},
	}
	e := newRelayTestEngine(t, drv)

	srcPub := mustGenKey(t)
	upPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	upCrypto := crypto.NewManager(upPriv)
	upPub := upCrypto.LocalPublicKey()
	dstPub := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub, IPv4: netip.MustParseAddr("100.64.0.1")}
	e.peersByKey[srcPub] = &peerRuntime{nodeKey: srcPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.mu.Unlock()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{srcPub, upPub, dstPub})
	upCrypto.SetAuthorizedPeers([]types.PublicKey{localPub})
	upSalt, _ := upCrypto.MeshTxSalt(localPub)
	if ok, _ := e.cryptoMgr.AcceptMeshBind(upPub, time.Now().UnixNano(), upSalt); !ok {
		t.Fatal("failed to bind upstream salt")
	}

	// Primary direct path to dstPub will fail; meshRouter's only alternate route
	// points back through upPub (the upstream hop we received the frame from).
	e.selector.RecordRx(dstPub, badTargetEp, 5*time.Millisecond)
	e.selector.RecordRx(upPub, upstreamEp, 5*time.Millisecond)
	e.meshRouter.Recompute(
		[]types.PeerLink{{Target: upPub, RTTMillis: 5}},
		[]types.PeerNode{{NodeKey: upPub, CanRelay: true, Links: []types.PeerLink{{Target: dstPub, RTTMillis: 5}}}},
	)

	frame := protocol.MeshForward{
		TTL:      protocol.DefaultHopTTL - 1,
		Previous: upPub,
		Source:   srcPub,
		Target:   dstPub,
		SentAt:   time.Now().Unix(),
		Inner:    buildDummyInnerData(srcPub, 1),
	}
	wire, err := upCrypto.EncodeMeshFast(nil, localPub, frame, false)
	if err != nil {
		t.Fatal(err)
	}

	e.OnTransportPacketBatch([][]byte{wire}, upstreamEp, 0)

	deadline := time.Now().Add(2 * time.Second)
	for badAttempts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if badAttempts.Load() == 0 {
		t.Fatal("expected primary next-hop send attempt")
	}
	time.Sleep(40 * time.Millisecond)
	if got := drv.countData(upstreamEp.Addr); got != 0 {
		t.Fatalf("fallback looped %d frame(s) back to upstream hop %s", got, upstreamEp.Addr)
	}
}

func TestPeerMeshSlowNextHopDoesNotBlockOrDropHealthyNextHop(t *testing.T) {
	slowEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49201"}
	fastEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49202"}
	upEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49200"}

	slowStarted := make(chan struct{}, 1)
	unblockSlow := make(chan struct{})
	drv := &scriptedRelayDriver{
		onSend: func(addr string, _ [][]byte) (int, error) {
			if addr == slowEp.Addr {
				select {
				case slowStarted <- struct{}{}:
				default:
				}
				<-unblockSlow
			}
			return 0, nil
		},
	}
	defer close(unblockSlow)
	e := newRelayTestEngine(t, drv)

	upPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	upCrypto := crypto.NewManager(upPriv)
	upPub := upCrypto.LocalPublicKey()
	slowDst := mustGenKey(t)
	fastDst := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[slowDst] = &peerRuntime{nodeKey: slowDst}
	e.peersByKey[fastDst] = &peerRuntime{nodeKey: fastDst}
	e.mu.Unlock()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{upPub, slowDst, fastDst})
	upCrypto.SetAuthorizedPeers([]types.PublicKey{localPub})
	upSalt, _ := upCrypto.MeshTxSalt(localPub)
	if ok, _ := e.cryptoMgr.AcceptMeshBind(upPub, time.Now().UnixNano(), upSalt); !ok {
		t.Fatal("failed to bind upstream salt")
	}

	e.selector.RecordRx(slowDst, slowEp, 5*time.Millisecond)
	e.selector.RecordRx(fastDst, fastEp, 5*time.Millisecond)

	makeWire := func(dst types.PublicKey, seq uint64) []byte {
		f := protocol.MeshForward{
			TTL:      protocol.DefaultHopTTL,
			Previous: upPub,
			Source:   upPub,
			Target:   dst,
			SentAt:   time.Now().Unix(),
			Inner:    buildDummyInnerData(upPub, seq),
		}
		w, err := upCrypto.EncodeMeshFast(nil, localPub, f, false)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	// Overflow slowDst's per-hop ring (600 frames > relayPerHopFrameLimit=512).
	for i := range 600 {
		e.OnTransportPacketBatch([][]byte{makeWire(slowDst, uint64(i+1))}, upEp, 0)
	}
	select {
	case <-slowStarted:
	case <-time.After(time.Second):
		t.Fatal("slow next-hop worker never started")
	}

	// While slowDst is completely stalled and overflowing, send 10 frames to fastDst,
	// confirming each batch so single-core runs (GOMAXPROCS=1) do not overflow fastDst's
	// own 8-batch queue before its worker is scheduled.
	const fastFrames = 10
	for i := range fastFrames {
		e.OnTransportPacketBatch([][]byte{makeWire(fastDst, uint64(100+i))}, upEp, 0)
		want := i + 1
		deadline := time.Now().Add(500 * time.Millisecond)
		for drv.countData(fastEp.Addr) < want && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		if got := drv.countData(fastEp.Addr); got < want {
			t.Fatalf("healthy next-hop stalled at frame %d/%d while slow next-hop was blocked", got, fastFrames)
		}
	}
}

func TestPeerMeshQueuedFramesRevalidateCircuitExpiryAndLease(t *testing.T) {
	dstEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49301"}
	upEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49300"}

	gateReady := make(chan struct{}, 1)
	releaseGate := make(chan struct{})
	var firstSend atomic.Bool
	drv := &scriptedRelayDriver{
		onSend: func(addr string, pkts [][]byte) (int, error) {
			if addr == dstEp.Addr && len(pkts) > 0 && isMeshForwardedDataFrame(pkts[0]) && firstSend.CompareAndSwap(false, true) {
				gateReady <- struct{}{}
				<-releaseGate
			}
			return 0, nil
		},
	}
	e := newRelayTestEngine(t, drv)

	upPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	upCrypto := crypto.NewManager(upPriv)
	upPub := upCrypto.LocalPublicKey()
	dstPub := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.mu.Unlock()
	lease1 := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease1)

	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{upPub, dstPub})
	upCrypto.SetAuthorizedPeers([]types.PublicKey{localPub})
	upSalt, _ := upCrypto.MeshTxSalt(localPub)
	if ok, _ := e.cryptoMgr.AcceptMeshBind(upPub, time.Now().UnixNano(), upSalt); !ok {
		t.Fatal("failed to bind upstream salt")
	}
	e.selector.RecordRx(dstPub, dstEp, 5*time.Millisecond)

	// Install a short-lived outbound circuit that will expire while batch #2 sits in queue.
	circuitKey := meshCircuitKey{
		peer: dstPub,
		ep:   dstEp,
		route: protocol.MeshCircuitRoute{
			Source: upPub,
			Target: dstPub,
			TTL:    protocol.DefaultHopTTL - 1,
		},
	}
	expiredID := protocol.MeshCircuitID{1, 2, 3, 4}
	e.meshCircuits.mu.Lock()
	e.meshCircuits.out = map[meshCircuitKey]meshCircuitOut{
		circuitKey: {
			id:      expiredID,
			expires: time.Now().Add(90 * time.Millisecond),
		},
	}
	e.meshCircuits.mu.Unlock()

	makeWire := func(seq uint64) []byte {
		f := protocol.MeshForward{
			TTL:      protocol.DefaultHopTTL,
			Previous: upPub,
			Source:   upPub,
			Target:   dstPub,
			SentAt:   time.Now().Unix(),
			Inner:    buildDummyInnerData(upPub, seq),
		}
		w, err := upCrypto.EncodeMeshFast(nil, localPub, f, false)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	// Batch 1 pauses inside the worker; batch 2 queues behind it while the circuit is still valid.
	e.OnTransportPacketBatch([][]byte{makeWire(1)}, upEp, 0)
	select {
	case <-gateReady:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach gate")
	}
	e.OnTransportPacketBatch([][]byte{makeWire(2)}, upEp, 0)

	// Wait for the outbound circuit to expire BEFORE batch 2 is dequeued and encoded.
	time.Sleep(110 * time.Millisecond)
	close(releaseGate)

	deadline := time.Now().Add(time.Second)
	for drv.countData(dstEp.Addr) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	sent := drv.dataPackets(dstEp.Addr)
	if len(sent) < 2 {
		t.Fatalf("expected at least 2 forwarded data packets, got %d", len(sent))
	}
	pt1, _, _, err := protocol.ParseHeader(sent[0])
	if err != nil || pt1 != protocol.PacketMeshCircuitData {
		t.Fatalf("expected batch 1 to use active PacketMeshCircuitData, got %v (err=%v)", pt1, err)
	}
	pt2, _, _, err := protocol.ParseHeader(sent[1])
	if err != nil {
		t.Fatalf("parse batch 2 header: %v", err)
	}
	if pt2 == protocol.PacketMeshCircuitData {
		t.Fatal("queued frame used expired PacketMeshCircuitData ID instead of re-checking at send time")
	}
	if pt2 != protocol.PacketMeshForward && pt2 != protocol.PacketMeshFast {
		t.Fatalf("expected queued frame after circuit expiry to fall back to authenticated mesh hop framing, got %v", pt2)
	}

	// Now verify authorization lease rotation discards already-queued batches.
	gateReady2 := make(chan struct{}, 1)
	releaseGate2 := make(chan struct{})
	var gateArmed atomic.Bool
	drv.setOnSend(func(addr string, pkts [][]byte) (int, error) {
		if addr == dstEp.Addr && len(pkts) > 0 && isMeshForwardedDataFrame(pkts[0]) && gateArmed.CompareAndSwap(false, true) {
			gateReady2 <- struct{}{}
			<-releaseGate2
		}
		return 0, nil
	})
	before := drv.countData(dstEp.Addr)
	e.OnTransportPacketBatch([][]byte{makeWire(3)}, upEp, 0)
	select {
	case <-gateReady2:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach second gate")
	}
	// Batch 4 is queued under lease1.
	e.OnTransportPacketBatch([][]byte{makeWire(4)}, upEp, 0)
	// Rotate authorization snapshot before batch 4 is dequeued.
	lease2 := time.Now().Add(2 * time.Minute)
	e.controlUntil.Store(&lease2)
	close(releaseGate2)

	time.Sleep(50 * time.Millisecond)
	if got := drv.countData(dstEp.Addr) - before; got != 1 {
		t.Fatalf("expected stale-lease queued batch to be dropped (only 1 in-flight packet sent), got %d", got)
	}
}

func TestPeerMeshRelayQueueNeverLeaksGlobalBudgetOnWorkerExit(t *testing.T) {
	dstEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49401"}
	drv := &scriptedRelayDriver{}
	e := newRelayTestEngine(t, drv)

	dstPub := mustGenKey(t)
	healthyPub := mustGenKey(t)
	healthyEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49402"}
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.peersByKey[healthyPub] = &peerRuntime{nodeKey: healthyPub}
	e.mu.Unlock()
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{dstPub, healthyPub})

	// Race concurrent enqueues against removePeer/reset far past the per-hop frame limit.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 600 {
			inner, pb := cloneRelayInnerOwned(buildDummyInnerData(healthyPub, 1))
			e.relayQueues.enqueueFrames(e, dstPub, []queuedRelayFrame{{
				nextPeer: dstPub,
				ep:       dstEp,
				frame: protocol.MeshForward{
					TTL:      protocol.DefaultHopTTL - 1,
					Previous: healthyPub,
					Source:   healthyPub,
					Target:   dstPub,
					Inner:    inner,
				},
				poolBuf: pb,
				lease:   &lease,
			}})
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 200 {
			if i%2 == 0 {
				e.relayQueues.removePeer(dstPub)
			} else {
				e.relayQueues.reset()
			}
			time.Sleep(50 * time.Microsecond)
		}
	}()
	wg.Wait()

	// Tear down any remaining churn workers and verify zero leaked quota.
	e.relayQueues.reset()
	e.relayQueues.wg.Wait()
	if got := e.relayQueues.queued.Load(); got != 0 {
		t.Fatalf("leaked global relay queue budget after worker exits: queued=%d, want 0", got)
	}

	// Verify a healthy next-hop can still enqueue and forward immediately.
	inner, pb := cloneRelayInnerOwned(buildDummyInnerData(dstPub, 7))
	e.relayQueues.enqueueFrames(e, healthyPub, []queuedRelayFrame{{
		nextPeer: healthyPub,
		ep:       healthyEp,
		frame: protocol.MeshForward{
			TTL:      protocol.DefaultHopTTL - 1,
			Previous: dstPub,
			Source:   dstPub,
			Target:   healthyPub,
			Inner:    inner,
		},
		poolBuf: pb,
		lease:   &lease,
	}})

	deadline := time.Now().Add(time.Second)
	for drv.countData(healthyEp.Addr) < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := drv.countData(healthyEp.Addr); got != 1 {
		t.Fatalf("healthy path failed after churn: got %d forwarded frames, want 1", got)
	}
}

func TestPeerMeshRelayRevalidatesCircuitAfterBlockingCircuitSetup(t *testing.T) {
	dstEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49501"}
	upEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49500"}

	var setupBlocked atomic.Bool
	drv := &scriptedRelayDriver{
		onSend: func(addr string, pkts [][]byte) (int, error) {
			if addr == dstEp.Addr && len(pkts) > 0 {
				if pt, _, _, err := protocol.ParseHeader(pkts[0]); err == nil && pt == protocol.PacketMeshCircuitSetup {
					if setupBlocked.CompareAndSwap(false, true) {
						// Delay the synchronous renewal send past the circuit's 40ms expiry.
						time.Sleep(70 * time.Millisecond)
					}
				}
			}
			return 0, nil
		},
	}
	e := newRelayTestEngine(t, drv)

	upPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	upCrypto := crypto.NewManager(upPriv)
	upPub := upCrypto.LocalPublicKey()
	dstPub := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.mu.Unlock()
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)

	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{upPub, dstPub})
	upCrypto.SetAuthorizedPeers([]types.PublicKey{localPub})
	upSalt, _ := upCrypto.MeshTxSalt(localPub)
	if ok, _ := e.cryptoMgr.AcceptMeshBind(upPub, time.Now().UnixNano(), upSalt); !ok {
		t.Fatal("failed to bind upstream salt")
	}
	e.selector.RecordRx(dstPub, dstEp, 5*time.Millisecond)

	circuitKey := meshCircuitKey{
		peer: dstPub,
		ep:   dstEp,
		route: protocol.MeshCircuitRoute{
			Source: upPub,
			Target: dstPub,
			TTL:    protocol.DefaultHopTTL - 1,
		},
	}
	e.meshCircuits.mu.Lock()
	e.meshCircuits.out = map[meshCircuitKey]meshCircuitOut{
		circuitKey: {
			id:      protocol.MeshCircuitID{9, 8, 7, 6},
			expires: time.Now().Add(40 * time.Millisecond),
		},
	}
	e.meshCircuits.mu.Unlock()

	f := protocol.MeshForward{
		TTL:      protocol.DefaultHopTTL,
		Previous: upPub,
		Source:   upPub,
		Target:   dstPub,
		SentAt:   time.Now().Unix(),
		Inner:    buildDummyInnerData(upPub, 42),
	}
	wire, err := upCrypto.EncodeMeshFast(nil, localPub, f, false)
	if err != nil {
		t.Fatal(err)
	}

	e.OnTransportPacketBatch([][]byte{wire}, upEp, 0)

	deadline := time.Now().Add(2 * time.Second)
	for drv.countData(dstEp.Addr) < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !setupBlocked.Load() {
		t.Fatal("expected blocking PacketMeshCircuitSetup renewal before data send")
	}
	sent := drv.dataPackets(dstEp.Addr)
	if len(sent) != 1 {
		t.Fatalf("expected 1 forwarded data frame, got %d", len(sent))
	}
	pt, _, _, err := protocol.ParseHeader(sent[0])
	if err != nil {
		t.Fatalf("parse forwarded header: %v", err)
	}
	if pt == protocol.PacketMeshCircuitData {
		t.Fatal("transmitted expired PacketMeshCircuitData after blocking circuit setup write")
	}
	if pt != protocol.PacketMeshForward && pt != protocol.PacketMeshFast {
		t.Fatalf("expected GMAC/HMAC fallback after setup-induced expiry, got %v", pt)
	}
}

func TestPeerMeshUDPSinglePacketsCoalesceOnEgress(t *testing.T) {
	dstEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49601"}
	upEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49600"}

	gateReady := make(chan struct{}, 1)
	releaseGate := make(chan struct{})
	var firstSend atomic.Bool
	var maxBatchSeen atomic.Int32
	drv := &scriptedRelayDriver{
		onSend: func(addr string, pkts [][]byte) (int, error) {
			if addr == dstEp.Addr && len(pkts) > 0 && isMeshForwardedDataFrame(pkts[0]) {
				if firstSend.CompareAndSwap(false, true) {
					gateReady <- struct{}{}
					<-releaseGate
				}
				for cur := maxBatchSeen.Load(); int32(len(pkts)) > cur; cur = maxBatchSeen.Load() {
					if maxBatchSeen.CompareAndSwap(cur, int32(len(pkts))) {
						break
					}
				}
			}
			return 0, nil
		},
	}
	e := newRelayTestEngine(t, drv)

	upPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	upCrypto := crypto.NewManager(upPriv)
	upPub := upCrypto.LocalPublicKey()
	dstPub := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.mu.Unlock()
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)

	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{upPub, dstPub})
	upCrypto.SetAuthorizedPeers([]types.PublicKey{localPub})
	upSalt, _ := upCrypto.MeshTxSalt(localPub)
	if ok, _ := e.cryptoMgr.AcceptMeshBind(upPub, time.Now().UnixNano(), upSalt); !ok {
		t.Fatal("failed to bind upstream salt")
	}
	e.selector.RecordRx(dstPub, dstEp, 5*time.Millisecond)

	makeWire := func(seq uint64) []byte {
		f := protocol.MeshForward{
			TTL:      protocol.DefaultHopTTL,
			Previous: upPub,
			Source:   upPub,
			Target:   dstPub,
			SentAt:   time.Now().Unix(),
			Inner:    buildDummyInnerData(upPub, seq),
		}
		w, err := upCrypto.EncodeMeshFast(nil, localPub, f, false)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	// Trigger worker on frame 0, then enqueue 32 single-packet UDP arrivals while it's busy.
	e.OnTransportPacketBatch([][]byte{makeWire(1)}, upEp, 0)
	select {
	case <-gateReady:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach gate")
	}
	const burst = 32
	for i := range burst {
		e.OnTransportPacketBatch([][]byte{makeWire(uint64(i + 2))}, upEp, 0)
	}
	close(releaseGate)

	deadline := time.Now().Add(2 * time.Second)
	for drv.countData(dstEp.Addr) < 1+burst && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := drv.countData(dstEp.Addr); got != 1+burst {
		t.Fatalf("expected all %d single-packet arrivals delivered without drop, got %d", 1+burst, got)
	}
	if gotMax := maxBatchSeen.Load(); gotMax != burst {
		t.Fatalf("expected 32 single-packet arrivals to coalesce into 1 egress SendBatch of %d, max batch was %d", burst, gotMax)
	}
}

func TestPeerMeshRelayPreservesStrictOrderAcrossEndpointSwitch(t *testing.T) {
	epA := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49701"}
	epB := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49702"}

	var orderMu sync.Mutex
	var order []string
	drv := &scriptedRelayDriver{
		onSend: func(addr string, pkts [][]byte) (int, error) {
			for _, p := range pkts {
				if isMeshForwardedDataFrame(p) {
					orderMu.Lock()
					order = append(order, addr)
					orderMu.Unlock()
				}
			}
			return 0, nil
		},
	}
	e := newRelayTestEngine(t, drv)
	dstPub := mustGenKey(t)
	upPub := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.mu.Unlock()
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{upPub, dstPub})

	makeItem := func(ep types.Endpoint, seq uint64) queuedRelayFrame {
		inner, pb := cloneRelayInnerOwned(buildDummyInnerData(upPub, seq))
		return queuedRelayFrame{
			nextPeer: dstPub,
			ep:       ep,
			frame: protocol.MeshForward{
				TTL:      protocol.DefaultHopTTL - 1,
				Previous: upPub,
				Source:   upPub,
				Target:   dstPub,
				Inner:    inner,
			},
			poolBuf: pb,
			lease:   &lease,
		}
	}

	// Enqueue A -> B -> A in a single flush; must emit A, B, A (never A, A, B).
	items := []queuedRelayFrame{makeItem(epA, 1), makeItem(epB, 2), makeItem(epA, 3)}
	var scratch [maxOutboundBatch][outboundWireBufSize]byte
	e.flushQueuedRelayFrames(items, &scratch)
	for i := range items {
		items[i].release()
	}

	want := []string{epA.Addr, epB.Addr, epA.Addr}
	orderMu.Lock()
	defer orderMu.Unlock()
	if len(order) != len(want) {
		t.Fatalf("expected %d sends, got %d (%v)", len(want), len(order), order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("endpoint switch reordered frames: got %v, want %v", order, want)
		}
	}
}

func TestPeerMeshRetiredWorkerDropsQueuedBacklogWithoutSending(t *testing.T) {
	dstEp := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49801"}

	gateReady := make(chan struct{}, 1)
	releaseGate := make(chan struct{})
	var firstSend atomic.Bool
	drv := &scriptedRelayDriver{
		onSend: func(addr string, pkts [][]byte) (int, error) {
			if addr == dstEp.Addr && len(pkts) > 0 && isMeshForwardedDataFrame(pkts[0]) && firstSend.CompareAndSwap(false, true) {
				gateReady <- struct{}{}
				<-releaseGate
			}
			return 0, nil
		},
	}
	e := newRelayTestEngine(t, drv)
	dstPub := mustGenKey(t)
	upPub := mustGenKey(t)
	localPub := e.cryptoMgr.LocalPublicKey()

	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: localPub}
	e.peersByKey[upPub] = &peerRuntime{nodeKey: upPub}
	e.peersByKey[dstPub] = &peerRuntime{nodeKey: dstPub}
	e.mu.Unlock()
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{upPub, dstPub})

	enqueueOne := func(seq uint64) {
		inner, pb := cloneRelayInnerOwned(buildDummyInnerData(upPub, seq))
		e.relayQueues.enqueueFrames(e, dstPub, []queuedRelayFrame{{
			nextPeer: dstPub,
			ep:       dstEp,
			frame: protocol.MeshForward{
				TTL:      protocol.DefaultHopTTL - 1,
				Previous: upPub,
				Source:   upPub,
				Target:   dstPub,
				Inner:    inner,
			},
			poolBuf: pb,
			lease:   &lease,
		}})
	}

	// Frame 1 blocks inside the worker; frames 2 & 3 wait in the hop ring.
	enqueueOne(1)
	select {
	case <-gateReady:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach gate")
	}
	enqueueOne(2)
	enqueueOne(3)

	// Retire this hop while frames 2 & 3 are still queued, then unblock frame 1.
	e.relayQueues.removePeer(dstPub)
	close(releaseGate)
	e.relayQueues.wg.Wait()

	if got := drv.countData(dstEp.Addr); got != 1 {
		t.Fatalf("retired worker transmitted backlog frames: got %d sent, want only the 1 in-flight frame", got)
	}
	if got := e.relayQueues.queued.Load(); got != 0 {
		t.Fatalf("retired worker leaked global queue quota: queued=%d, want 0", got)
	}
}
