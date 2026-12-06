package engine

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// Use the production mesh framing, relay queue and Ping/Pong handlers, with
// in-memory TCP links so a failed write is deterministic.
type meshProbeTCP struct{ scriptedRelayDriver }

func (*meshProbeTCP) Proto() types.TransportProto { return types.ProtoTCP }

func TestPinnedExitProbeReturnsOnBothTCPHopsAfterRelayWriteRetry(t *testing.T) {
	makeNode := func() (*Engine, *meshProbeTCP) {
		e := newRelayTestEngine(t, &scriptedRelayDriver{})
		tcp := new(meshProbeTCP)
		e.hub.Register(tcp)
		until := time.Now().Add(time.Minute)
		e.controlUntil.Store(&until)
		return e, tcp
	}
	client, clientTCP := makeNode()
	relay, relayTCP := makeNode()
	exit, exitTCP := makeNode()
	a := types.PeerNode{NodeKey: client.cryptoMgr.LocalPublicKey(), Name: "client", Online: true, MeshSourceRoute: true}
	b := types.PeerNode{NodeKey: relay.cryptoMgr.LocalPublicKey(), Name: "relay", Online: true, CanRelay: true, MeshSourceRoute: true}
	c := types.PeerNode{NodeKey: exit.cryptoMgr.LocalPublicKey(), Name: "exit", MeshSourceRoute: true}
	b.Links = []types.PeerLink{{Target: c.NodeKey, Proto: types.ProtoTCP, RTTMillis: 15}}
	install := func(e *Engine, self types.PeerNode, peers ...types.PeerNode) {
		e.netMap.Self, e.netMap.Peers = self, peers
		var keys []types.PublicKey
		for _, peer := range peers {
			e.peersByKey[peer.NodeKey] = &peerRuntime{nodeKey: peer.NodeKey, meta: peer}
			keys = append(keys, peer.NodeKey)
		}
		e.cryptoMgr.SetAuthorizedPeers(keys)
	}
	install(client, a, b, c)
	install(relay, b, a, c)
	install(exit, c, a, b)
	client.loadPeerRelayState(nil, map[string][]types.PeerRouteHop{
		c.NodeKey.String(): {{Target: b.NodeKey, Proto: types.ProtoTCP}, {Target: c.NodeKey, Proto: types.ProtoTCP}},
	})

	aTCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.1:4000"}
	bTCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.2:4000"}
	cTCP := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.3:4000"}
	cBackup := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.3:4001"}
	aUDP := types.Endpoint{Proto: types.ProtoUDP, Addr: aTCP.Addr}
	client.selector.RecordRx(b.NodeKey, bTCP, 140*time.Millisecond)
	relay.selector.RecordRx(a.NodeKey, aTCP, 140*time.Millisecond)
	relay.selector.RecordRx(c.NodeKey, cTCP, 15*time.Millisecond)
	relay.selector.RecordRx(c.NodeKey, cBackup, 30*time.Millisecond)
	exit.selector.RecordRx(b.NodeKey, bTCP, 15*time.Millisecond)
	// Both responders normally prefer UDP towards the client. UDP frames
	// are recorded, not delivered, so a missing reverse TCP directive fails.
	relay.selector.RecordRx(a.NodeKey, aUDP, time.Millisecond)
	exit.selector.RecordRx(a.NodeKey, aUDP, time.Millisecond)
	for _, e := range []*Engine{client, relay, exit} {
		e.recomputeMeshRoutes()
	}

	clientTCP.setOnSend(func(addr string, pkts [][]byte) (int, error) {
		if addr != bTCP.Addr {
			return 0, net.ErrClosed
		}
		relay.OnTransportPacketBatch(pkts, aTCP, 0)
		return len(pkts), nil
	})
	failedWrite := make(chan struct{}, 1)
	relayTCP.setOnSend(func(addr string, pkts [][]byte) (int, error) {
		switch addr {
		case cTCP.Addr:
			select {
			case failedWrite <- struct{}{}:
			default:
			}
			return 0, net.ErrClosed
		case cBackup.Addr:
			exit.OnTransportPacketBatch(pkts, bTCP, 0)
		case aTCP.Addr:
			client.OnTransportPacketBatch(pkts, bTCP, 0)
		default:
			return 0, net.ErrClosed
		}
		return len(pkts), nil
	})
	exitTCP.setOnSend(func(addr string, pkts [][]byte) (int, error) {
		if addr != bTCP.Addr {
			return 0, net.ErrClosed
		}
		relay.OnTransportPacketBatch(pkts, cBackup, 0)
		return len(pkts), nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	pong, err := client.PingPeer(ctx, c.NodeKey.String())
	select {
	case <-failedWrite:
	default:
		t.Fatal("test did not exercise the failed primary TCP write")
	}
	if err != nil || pong.Via != "peer-relay" || pong.Endpoint != "relay -> exit" {
		t.Fatalf("no authenticated reply over the pinned TCP chain after retry: %+v, %v", pong, err)
	}
}
