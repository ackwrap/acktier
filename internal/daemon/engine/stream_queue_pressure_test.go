package engine

import (
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// Occupy all bulk writer credits without creating hundreds of blocked test
// sockets. All shards still go through real admission and priority dispatch.
func TestStreamPriorityWithManyReadyShards(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	m := &e.relayQueues
	m.writers[0] = relayBulkWriters
	ep := types.Endpoint{Proto: types.ProtoTCP, Addr: "127.0.0.1:49741"}
	got := make(chan uint64, 4)
	pipeLaneDriver(e, func(p []byte) { got <- binary.BigEndian.Uint64(p[12:20]) })
	for node := range 17 {
		peer := types.PublicKey{byte(node + 1)}
		for slot := uint8(1); slot <= protocol.DataFlowSlotMax; slot++ {
			p := buildDummyInnerData(peer, 1)
			p[3] = protocol.EncodeDataFlags(true, false, slot)
			m.enqueueFramesFrom(e, types.ProtoTCP, peer, []queuedRelayFrame{{ep: ep, lease: &lease, frame: protocol.MeshForward{Inner: p}}})
		}
	}
	if len(m.hops) != 17*protocol.DataFlowSlotMax {
		t.Fatalf("accepted %d bulk shards", len(m.hops))
	}
	peer := types.PublicKey{99}
	pr := &peerRuntime{nodeKey: peer}
	e.peersByKey[peer] = pr
	e.selector.RecordRx(peer, ep, time.Millisecond)
	for i := range 4 {
		p := buildDummyInnerData(peer, uint64(i+1))
		p[3] = protocol.EncodeDataFlags(true, true, 0)
		e.sendDataBatch(pr, [][]byte{p}, nil, directReturnRoute(ep))
		select {
		case seq := <-got:
			if seq != uint64(i+1) {
				t.Fatal(seq)
			}
		case <-time.After(time.Second):
			t.Fatal("priority write waited for a bulk credit")
		}
	}
	m.reset()
	m.wg.Wait()
	if len(m.hops) != 0 || m.queued.Load() != 0 || len(m.peerQueued) != 0 {
		t.Fatal("retired shards leaked budget")
	}
}

func TestAgedStreamRingAcceptsBurstAndBackpressures(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		e := newRelayTestEngine(t, &scriptedRelayDriver{})
		lease := time.Now().Add(time.Minute)
		e.controlUntil.Store(&lease)
		peer := mustGenKey(t)
		ep := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "127.0.0.1:49742"}
		m := &e.relayQueues
		m.writers[0] = relayBulkWriters
		makeBatch := func(start, n int) []queuedRelayFrame {
			items := make([]queuedRelayFrame, n)
			for i := range items {
				p := buildDummyInnerData(peer, uint64(start+i))
				p[3] = protocol.EncodeDataFlags(false, false, 2)
				items[i] = queuedRelayFrame{ep: ep, lease: &lease, frame: protocol.MeshForward{Inner: p}}
			}
			return items
		}
		m.enqueueFramesFrom(e, ep.Proto, peer, makeBatch(0, 1))
		key := relayQueueKey{peer: peer, stream: true, slot: 2}
		h := m.hops[key]
		h.bulk.frames[h.bulk.head].enqueuedNano = time.Now().Add(-time.Second).UnixNano()
		m.enqueueFramesFrom(e, ep.Proto, peer, makeBatch(1, 64))
		if h.bulk.count != 65 {
			t.Fatalf("aged ring accepted only %d frames", h.bulk.count)
		}
		m.enqueueFramesFrom(e, ep.Proto, peer, makeBatch(65, 63))
		done := make(chan struct{})
		go func() { m.enqueueFramesFrom(e, ep.Proto, peer, makeBatch(128, 64)); close(done) }()
		select {
		case <-done:
			t.Fatal("full reliable queue discarded the suffix")
		case <-time.After(2 * relayStreamBackpressureWait):
		}
		if cancel {
			m.removePeer(peer)
		} else {
			m.mu.Lock()
			for i := range 64 {
				f := h.bulk.pop()
				if binary.BigEndian.Uint64(f.frame.Inner[12:20]) != uint64(i) {
					t.Fatal("reordered head")
				}
			}
			m.releaseBudgetLocked(peer, 64)
			m.mu.Unlock()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("producer never woke")
		}
		if !cancel {
			for i := 64; i < 192; i++ {
				f := h.bulk.pop()
				if binary.BigEndian.Uint64(f.frame.Inner[12:20]) != uint64(i) {
					t.Fatalf("lost or reordered sequence %d", i)
				}
			}
			m.releaseBudgetLocked(peer, 128)
		}
		m.reset()
		if m.queued.Load() != 0 || len(m.waiters) != 0 {
			t.Fatal("leaked credits or blocked producer")
		}
	}
}

// Local TUN and exit-gateway IP loops are shared by every peer and probe. A
// full slot must shed its own overflow immediately rather than stall them.
func TestLocalIPOverflowNeverBlocksSharedProducer(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	lease := time.Now().Add(time.Hour)
	e.controlUntil.Store(&lease)
	peer := mustGenKey(t)
	ep := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "127.0.0.1:49746"}
	m := &e.relayQueues
	m.writers[0] = relayBulkWriters
	items := make([]queuedRelayFrame, relayStreamHopFrameLimit/4+64)
	for i := range items {
		p := buildDummyInnerData(peer, uint64(i))
		p[3] = protocol.EncodeDataFlags(true, false, 3)
		items[i] = queuedRelayFrame{localPeer: &peerRuntime{nodeKey: peer}, ep: ep, lease: &lease, frame: protocol.MeshForward{Inner: p}}
	}
	done := make(chan struct{})
	go func() { m.enqueueFramesFrom(e, ep.Proto, peer, items); close(done) }()
	select {
	case <-done:
	case <-time.After(relayStreamBackpressureWait):
		t.Fatal("local IP overflow stalled the shared producer")
	}
	key := relayQueueKey{peer: peer, local: true, stream: true, slot: 3}
	if got := m.hops[key].bulk.count; got != relayStreamHopFrameLimit/4 {
		t.Fatalf("slot admitted %d frames, want %d", got, relayStreamHopFrameLimit/4)
	}
	m.reset()
	if m.queued.Load() != 0 || len(m.waiters) != 0 {
		t.Fatal("leaked credits or waiter")
	}
}

// A slow slot must not stall exitstream's per-peer drainer, however long it
// lasts. Its frames stay queued in order, exactly once, outside relay budgets.
func TestLocalReliableSlowSlotNeverBlocksOrDrops(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	lease := time.Now().Add(time.Hour)
	e.controlUntil.Store(&lease)
	peer := mustGenKey(t)
	ep := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "127.0.0.1:49747"}
	m := &e.relayQueues
	m.writers[0] = relayBulkWriters // the slow slot's writer never drains
	local := &peerRuntime{nodeKey: peer}
	batch := func(slot uint8, start, n int) []queuedRelayFrame {
		items := make([]queuedRelayFrame, n)
		for i := range items {
			p := buildDummyInnerData(peer, uint64(start+i))
			p[3] = protocol.EncodeDataFlags(false, false, slot)
			items[i] = queuedRelayFrame{localPeer: local, ep: ep, lease: &lease, frame: protocol.MeshForward{Inner: p}}
		}
		return items
	}
	const slow = 3 * relayStreamHopFrameLimit / 4
	begin := time.Now()
	for i := 0; i < slow; i += maxOutboundBatch {
		m.enqueueFramesFrom(e, ep.Proto, peer, batch(1, i, maxOutboundBatch))
	}
	m.enqueueFramesFrom(e, ep.Proto, peer, batch(2, 0, 4))
	if d := time.Since(begin); d > relayStreamBackpressureWait {
		t.Fatalf("slow slot stalled the exitstream producer for %v", d)
	}
	slowKey := relayQueueKey{peer: peer, local: true, stream: true, slot: 1}
	fastKey := relayQueueKey{peer: peer, local: true, stream: true, slot: 2}
	if m.hops[slowKey].bulk.count != slow || m.hops[fastKey].bulk.count != 4 {
		t.Fatalf("queued slow=%d fast=%d", m.hops[slowKey].bulk.count, m.hops[fastKey].bulk.count)
	}
	if m.queued.Load() != 0 || len(m.peerQueued) != 0 {
		t.Fatal("local reliable frames consumed relay budget")
	}
	m.mu.Lock()
	frames := make([]queuedRelayFrame, 0, slow)
	for h := m.hops[slowKey]; h.bulk.count > 0; {
		frames = append(frames, h.bulk.pop())
	}
	m.releaseFramesLocked(slowKey, frames)
	m.mu.Unlock()
	for i, f := range frames {
		if seq := binary.BigEndian.Uint64(f.frame.Inner[12:20]); seq != uint64(i) {
			t.Fatalf("frame %d carried sequence %d", i, seq)
		}
		f.release()
	}
	fastQuotaKey := localReliableKey{dst: peer, hop: peer, slot: 2}
	if m.localReliable[fastQuotaKey] != 4 {
		t.Fatalf("local credits after drain = %d, want 4", m.localReliable[fastQuotaKey])
	}
	m.reset()
	if len(m.localReliable) != 0 || m.queued.Load() != 0 {
		t.Fatal("leaked local credits")
	}
}

// Hitting localReliableFrameLimit on one stalled stream must never drop frames
// on healthy slots or on other destinations sharing the same next-hop relay.
func TestLocalReliableCapIsolatesDestinationsAndHealthySlots(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	lease := time.Now().Add(time.Hour)
	e.controlUntil.Store(&lease)
	relay := mustGenKey(t)
	dst1 := mustGenKey(t)
	dst2 := mustGenKey(t)
	ep := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "127.0.0.1:49749"}
	m := &e.relayQueues
	m.writers[0] = relayBulkWriters // keep rings queued without draining
	pr1 := &peerRuntime{nodeKey: dst1}
	pr2 := &peerRuntime{nodeKey: dst2}

	batch := func(local *peerRuntime, slot uint8, start, n int) []queuedRelayFrame {
		items := make([]queuedRelayFrame, n)
		for i := range items {
			p := buildDummyInnerData(local.nodeKey, uint64(start+i))
			p[3] = protocol.EncodeDataFlags(false, false, slot)
			items[i] = queuedRelayFrame{localPeer: local, ep: ep, lease: &lease, frame: protocol.MeshForward{Inner: p}}
		}
		return items
	}

	// Push dst1 slot 1 past localReliableFrameLimit (32,768).
	const overflow = 512
	begin := time.Now()
	for i := 0; i < localReliableFrameLimit+overflow; i += maxOutboundBatch {
		m.enqueueFramesFrom(e, ep.Proto, relay, batch(pr1, 1, i, maxOutboundBatch))
	}
	// Healthy slot on dst1, plus both healthy slot 2 and shared slot 1 on dst2 via the same relay.
	m.enqueueFramesFrom(e, ep.Proto, relay, batch(pr1, 2, 0, 64))
	m.enqueueFramesFrom(e, ep.Proto, relay, batch(pr2, 2, 100, 64))
	m.enqueueFramesFrom(e, ep.Proto, relay, batch(pr2, 1, 200, 64))
	if d := time.Since(begin); d > 500*time.Millisecond {
		t.Fatalf("local reliable saturation stalled producer for %v", d)
	}

	if got := m.localReliable[localReliableKey{dst: dst1, hop: relay, slot: 1}]; got != localReliableFrameLimit {
		t.Fatalf("stalled (dst1, slot1) count = %d, want %d", got, localReliableFrameLimit)
	}
	if got := m.localReliable[localReliableKey{dst: dst1, hop: relay, slot: 2}]; got != 64 {
		t.Fatalf("healthy (dst1, slot2) dropped frames: got %d, want 64", got)
	}
	if got := m.localReliable[localReliableKey{dst: dst2, hop: relay, slot: 2}]; got != 64 {
		t.Fatalf("healthy (dst2, slot2) via shared relay dropped frames: got %d, want 64", got)
	}
	if got := m.localReliable[localReliableKey{dst: dst2, hop: relay, slot: 1}]; got != 64 {
		t.Fatalf("healthy (dst2, slot1) via shared relay dropped frames: got %d, want 64", got)
	}

	// Removing dst1 while relay remains online must reclaim dst1's frames and quota
	// without disturbing dst2's queued frames in FIFO order.
	m.removePeer(dst1)
	if _, ok := m.localReliable[localReliableKey{dst: dst1, hop: relay, slot: 1}]; ok {
		t.Fatal("removed destination leaked slot 1 quota")
	}
	if _, ok := m.localReliable[localReliableKey{dst: dst1, hop: relay, slot: 2}]; ok {
		t.Fatal("removed destination leaked slot 2 quota")
	}
	slot1 := m.hops[relayQueueKey{peer: relay, local: true, stream: true, slot: 1}]
	slot2 := m.hops[relayQueueKey{peer: relay, local: true, stream: true, slot: 2}]
	if slot1 == nil || slot1.bulk.count != 64 || slot2 == nil || slot2.bulk.count != 64 {
		t.Fatalf("unexpected remaining counts on shared relay after dst1 removal: slot1=%v slot2=%v", slot1, slot2)
	}
	for i := range 64 {
		f := slot1.bulk.pop()
		if f.localPeer != pr2 || binary.BigEndian.Uint64(f.frame.Inner[12:20]) != uint64(200+i) {
			t.Fatalf("dst2 slot1 frame %d corrupted after dst1 removal", i)
		}
		m.releaseFramesLocked(slot1.key, []queuedRelayFrame{f})
		f.release()
	}

	m.reset()
	if len(m.localReliable) != 0 || len(m.hops) != 0 || m.queued.Load() != 0 {
		t.Fatal("leaked local reliable state after reset")
	}
}

// A spurious wakeup from another shard must not charge the elapsed wait twice
// when the lease, not the class cap, bounds the deadline.
func TestRelayWaitUsesSingleAbsoluteDeadline(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	lease := time.Now().Add(240 * time.Millisecond)
	e.controlUntil.Store(&lease)
	peer := mustGenKey(t)
	ep := types.Endpoint{Proto: types.ProtoAnyTLS, Addr: "127.0.0.1:49748"}
	m := &e.relayQueues
	m.writers[0] = relayBulkWriters
	batch := func(start, n int) []queuedRelayFrame {
		items := make([]queuedRelayFrame, n)
		for i := range items {
			p := buildDummyInnerData(peer, uint64(start+i))
			p[3] = protocol.EncodeDataFlags(false, false, 5)
			items[i] = queuedRelayFrame{ep: ep, lease: &lease, frame: protocol.MeshForward{Inner: p}}
		}
		return items
	}
	full := relayStreamHopFrameLimit / 4
	for i := 0; i < full; i += maxOutboundBatch {
		m.enqueueFramesFrom(e, ep.Proto, peer, batch(i, maxOutboundBatch))
	}
	done := make(chan struct{})
	go func() { m.enqueueFramesFrom(e, ep.Proto, peer, batch(full, 1)); close(done) }()
	time.Sleep(130 * time.Millisecond)
	m.mu.Lock()
	close(m.space) // another shard released credit; this slot is still full
	m.space = nil
	m.mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("frame dropped while its lease was still active")
	default:
	}
	// An aged ring admits again only once drained below its AQM floor.
	key := relayQueueKey{peer: peer, stream: true, slot: 5}
	const keep = 100
	m.mu.Lock()
	for m.hops[key].bulk.count > keep {
		f := m.hops[key].bulk.pop()
		f.release()
	}
	m.releaseBudgetLocked(peer, full-keep)
	m.mu.Unlock()
	select {
	case <-done:
	case <-time.After(40 * time.Millisecond):
		t.Fatal("producer did not resume")
	}
	if got := m.hops[key].bulk.count; got != keep+1 {
		t.Fatalf("slot holds %d frames, want %d", got, keep+1)
	}
	m.reset()
}

func TestLocalStreamFIFOThroughFirstAuthentication(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	peer := mustGenKey(t)
	pr := &peerRuntime{nodeKey: peer}
	e.peersByKey[peer] = pr
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	ep := types.Endpoint{Proto: types.ProtoTCP, Addr: "127.0.0.1:49743"}
	e.selector.RecordRx(peer, ep, time.Millisecond)
	entered, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	got := make(chan uint64, 2)
	d := pipeLaneDriver(e, func(p []byte) {
		seq := binary.BigEndian.Uint64(p[12:20])
		if seq == 1 {
			close(entered)
			<-release
		}
		got <- seq
	})
	send := func(seq uint64) {
		p := buildDummyInnerData(peer, seq)
		p[3] = protocol.EncodeDataFlags(true, false, 4)
		e.sendDataBatch(pr, [][]byte{p}, nil, directReturnRoute(ep))
	}
	sent := make(chan struct{})
	go func() { send(1); close(sent) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first write not started")
	}
	select {
	case <-sent:
	case <-time.After(time.Second):
		t.Fatal("first send bypassed FIFO")
	}
	id := d.TCPConnectionID(ep.Addr)
	d.SetLaneReadyHandler(func(peer types.PublicKey, ep types.Endpoint, id uint64) {
		d.ConfirmLaneProbe(ep.Addr, id, peer, d.BeginLaneProbe(ep.Addr, id, peer))
	})
	if !d.ConfirmLaneProbe(ep.Addr, id, peer, d.BeginLaneProbe(ep.Addr, id, peer)) {
		t.Fatal("authentication failed")
	}
	send(2)
	select {
	case n := <-got:
		t.Fatalf("%d overtook first write", n)
	default:
	}
	close(release)
	var seqs []uint64
	for range 2 {
		select {
		case seq := <-got:
			seqs = append(seqs, seq)
		case <-time.After(time.Second):
			t.Fatal("lost frame")
		}
	}
	if !slices.Equal(seqs, []uint64{1, 2}) {
		t.Fatal(seqs)
	}
}

func TestLocalMeshChargesNextHopAndHonorsDirectOverride(t *testing.T) {
	udp := &scriptedRelayDriver{}
	e := newRelayTestEngine(t, udp)
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	relay := mustGenKey(t)
	relayEP := types.Endpoint{Proto: types.ProtoTCP, Addr: "127.0.0.1:49744"}
	e.peersByKey[relay] = &peerRuntime{nodeKey: relay, meta: types.PeerNode{Online: true, CanRelay: true, MeshSourceRoute: true}}
	e.selector.RecordRx(relay, relayEP, time.Millisecond)
	pipeLaneDriver(e, func([]byte) {})
	e.relayQueues.writers[0] = relayBulkWriters
	direct := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:49745"}
	for _, strict := range []bool{false, true} {
		dst := mustGenKey(t)
		pr := &peerRuntime{nodeKey: dst}
		e.peersByKey[dst] = pr
		ret := meshReturnRoute(dst, relay, relayEP.Proto, []protocol.MeshRouteHop{{Proto: types.ProtoTCP}}, strict)
		p := buildDummyInnerData(dst, 1)
		p[3] = protocol.EncodeDataFlags(true, false, 2)
		e.sendDataBatch(pr, [][]byte{p}, nil, ret)
		if e.relayQueues.peerQueued[dst] != 0 {
			t.Fatal("charged destination rather than shared next hop")
		}
		if !strict {
			e.selector.RecordRx(dst, direct, time.Millisecond)
			override := map[types.PublicKey]types.TransportProto{dst: types.ProtoUDP}
			e.peerTransports.Store(&override)
			e.sendDataBatch(pr, [][]byte{p}, nil, ret)
			if udp.count(direct.Addr) != 1 {
				t.Fatal("UDP override entered the reverse TCP queue")
			}
		}
	}
	if got := e.relayQueues.peerQueued[relay]; got != 2 {
		t.Fatalf("shared next-hop budget = %d, want 2", got)
	}
}
