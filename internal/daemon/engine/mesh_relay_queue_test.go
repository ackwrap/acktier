package engine

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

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
	e.selector.RecordRx(dstPub, epA, time.Millisecond)
	e.selector.RecordRx(dstPub, epB, time.Millisecond)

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
	e.selector.RecordRx(dstPub, dstEp, time.Millisecond)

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
