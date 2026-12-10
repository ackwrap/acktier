package engine

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type gatedLaneConn struct {
	net.Conn
	beforeWrite func([]byte)
}

func (c *gatedLaneConn) Write(p []byte) (int, error) {
	// Test frames fit in a single buffered write with a two-byte length prefix.
	if len(p) >= 2+protocol.HeaderMinSize {
		c.beforeWrite(p[2:])
	}
	return c.Conn.Write(p)
}

func pipeLaneDriver(e *Engine, beforeWrite func([]byte)) *transport.TCPDriver {
	d := transport.NewTCPDriver(nil, func(context.Context, string, string) (net.Conn, error) {
		c, r := net.Pipe()
		go func() {
			defer r.Close()
			io.Copy(io.Discard, r)
		}()
		return &gatedLaneConn{c, beforeWrite}, nil
	}, nil)
	e.hub.Register(d)
	return d
}

func TestBlockedSocketIsolatesOtherStreamAndPriority(t *testing.T) {
	for _, origin := range []string{"exit-return", "exitstream", "relay"} {
		t.Run(origin, func(t *testing.T) {
			e := newRelayTestEngine(t, &scriptedRelayDriver{})
			ep := types.Endpoint{Proto: types.ProtoTCP, Addr: "127.0.0.1:49410"}
			src, dst := mustGenKey(t), mustGenKey(t)
			pr := &peerRuntime{nodeKey: dst, meta: types.PeerNode{NodeKey: dst, Online: true}}
			e.peersByKey[dst], e.peersByKey[src] = pr, &peerRuntime{nodeKey: src}
			lease := time.Now().Add(time.Minute)
			e.controlUntil.Store(&lease)
			e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{src, dst})
			e.selector.RecordRx(dst, ep, time.Millisecond)

			var armed atomic.Bool
			var once sync.Once
			blocked, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			delivered := make(chan uint8, 8)
			d := pipeLaneDriver(e, func(pkt []byte) {
				if !armed.Load() {
					return
				}
				prio, slot := protocol.ClassifyWireFrame(pkt)
				if slot == 1 {
					once.Do(func() { close(blocked) })
					<-release
				} else if prio || slot == 2 {
					delivered <- slot
				}
			})
			ready := make(chan bool, 16)
			d.SetLaneReadyHandler(func(peer types.PublicKey, target types.Endpoint, id uint64) {
				ready <- d.ConfirmLaneProbe(target.Addr, id, peer, d.BeginLaneProbe(target.Addr, id, peer))
			})
			if err := d.Send(t.Context(), ep.Addr, []byte{0}); err != nil {
				t.Fatal(err)
			}
			id := d.TCPConnectionID(ep.Addr)
			if !d.ConfirmLaneProbe(ep.Addr, id, dst, d.BeginLaneProbe(ep.Addr, id, dst)) {
				t.Fatal("bootstrap authentication")
			}
			d.SelectPeerConn(dst, ep.Addr, false, 1)
			for range transport.DefaultPeerStreamLanes - 1 {
				select {
				case ok := <-ready:
					if !ok {
						t.Fatal("extra lane authentication")
					}
				case <-time.After(time.Second):
					t.Fatal("pool did not warm")
				}
			}
			armed.Store(true)
			send := func(slots ...uint8) {
				var packets [][]byte
				for _, slot := range slots {
					pkt := buildDummyInnerData(src, uint64(slot)+1)
					pkt[3] = protocol.EncodeDataFlags(origin != "exitstream", slot == 0, slot)
					packets = append(packets, pkt)
				}
				if origin == "exit-return" || origin == "exitstream" {
					e.sendDataBatch(pr, packets, nil, directReturnRoute(ep))
					return
				}
				var items []queuedRelayFrame
				for _, p := range packets {
					inner, pb := cloneRelayInnerOwned(p)
					items = append(items, queuedRelayFrame{nextPeer: dst, ep: ep, lease: &lease, poolBuf: pb,
						frame: protocol.MeshForward{TTL: protocol.DefaultHopTTL - 1, Source: src, Previous: src, Target: dst, Inner: inner}})
				}
				e.relayQueues.enqueueFramesFrom(e, types.ProtoTCP, dst, items)
			}
			send(1)
			select {
			case <-blocked:
			case <-time.After(time.Second):
				t.Fatal("bulk write did not reach gate")
			}
			if origin == "exitstream" {
				// Overfill the blocked slot past its ring limit. Reliable frames
				// must neither stall the shared producer nor be discarded.
				burst := make([]uint8, relayStreamHopFrameLimit/4+256)
				for i := range burst {
					burst[i] = 1
				}
				begin := time.Now()
				send(append(burst, 2, 0)...)
				if d := time.Since(begin); d > 200*time.Millisecond {
					t.Fatalf("blocked slot stalled the exitstream producer for %v", d)
				}
			} else {
				send(1, 2, 0)
			}
			seen := map[uint8]bool{}
			timeout := time.After(time.Second)
			for !seen[0] || !seen[2] {
				select {
				case slot := <-delivered:
					seen[slot] = true
				case <-timeout:
					t.Fatalf("still waiting behind blocked socket: delivered=%v", seen)
				}
			}
		})
	}
}

func TestLaneChallengeWithExhaustedPingBudget(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	remote := newRelayTestEngine(t, &scriptedRelayDriver{})
	peer, self := remote.cryptoMgr.LocalPublicKey(), e.cryptoMgr.LocalPublicKey()
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{peer})
	remote.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{self})
	pr := &peerRuntime{nodeKey: peer}
	e.peersByKey[peer] = pr
	lease := time.Now().Add(time.Minute)
	e.controlUntil.Store(&lease)
	replies := make(chan []byte, 4)
	d := pipeLaneDriver(e, func(pkt []byte) {
		if protocol.PacketType(pkt[2]) == protocol.PacketPong {
			replies <- append([]byte(nil), pkt...)
		}
	})
	ep := types.Endpoint{Proto: types.ProtoTCP, Addr: "127.0.0.1:49411"}
	if err := d.Send(t.Context(), ep.Addr, []byte{0}); err != nil {
		t.Fatal(err)
	}
	id := d.TCPConnectionID(ep.Addr)
	for range peerInboundProbeLimit {
		if !e.allowInboundPeerPing(pr) {
			t.Fatal("unexpected quota")
		}
	}
	if e.allowInboundPeerPing(pr) {
		t.Fatal("ordinary Ping budget not exhausted")
	}
	pkt, err := remote.buildAuthProbe(protocol.PacketPing, self, 123, time.Now().UnixNano(), streamFastLaneProbe)
	if err != nil {
		t.Fatal(err)
	}
	e.OnTransportPacketBatch([][]byte{pkt, pkt}, ep, id)
	select {
	case reply := <-replies:
		_, sender, nonce, _, role, valid, err := protocol.DecodeAndVerifyProbePacket(reply, peer, remote.cryptoMgr.VerifyControl)
		if err != nil || !valid || sender != self || role != streamFastLaneProbe || nonce != 123 {
			t.Fatal("incorrect challenge response")
		}
	case <-time.After(time.Second):
		t.Fatal("lane authentication consumed regular Ping budget")
	}
	if len(replies) != 0 {
		t.Fatal("repeated lane challenge bypassed per-socket limit")
	}
}
