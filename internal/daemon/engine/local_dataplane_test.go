package engine

import (
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type blockedRelayWrite struct {
	net.Conn
	started chan struct{}
}

func (c *blockedRelayWrite) Write(p []byte) (int, error) {
	select {
	case c.started <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func TestLocalCongestionDoesNotBlockUDP(t *testing.T) {
	for _, carrier := range []string{"hy2", "center", "udp-fallback"} {
		t.Run(carrier, func(t *testing.T) {
			udp := &scriptedRelayDriver{}
			e := newRelayTestEngine(t, udp)
			slow, fast := &peerRuntime{nodeKey: mustGenKey(t)}, &peerRuntime{nodeKey: mustGenKey(t)}
			e.mu.Lock()
			e.peersByKey[slow.nodeKey] = slow
			e.peersByKey[fast.nodeKey] = fast
			e.mu.Unlock()
			until := time.Now().Add(time.Minute)
			e.controlUntil.Store(&until)
			ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:45111"}
			e.selector.RecordRx(fast.nodeKey, ep, time.Millisecond)
			started := make(chan struct{}, 1)
			var ret returnRoute
			if carrier == "hy2" {
				hd := &limitedHY2{}
				unblock := make(chan struct{})
				defer close(unblock)
				hd.setOnSend(func(string, [][]byte) (int, error) {
					select {
					case started <- struct{}{}:
					default:
					}
					<-unblock
					return 0, nil
				})
				e.hub.Register(hd)
				hep := types.Endpoint{Proto: types.ProtoHY2, Addr: "127.0.0.1:45112"}
				e.selector.RecordRx(slow.nodeKey, hep, time.Millisecond)
				ret = directReturnRoute(hep)
			} else {
				c, r := net.Pipe()
				defer r.Close()
				defer c.Close()
				e.relayCli.mu.Lock()
				e.relayCli.conn = &relayConnection{Conn: &blockedRelayWrite{c, started}, mode: centerRelayWithData}
				e.relayCli.mode.Store(centerRelayWithData)
				e.relayCli.mu.Unlock()
				if carrier == "udp-fallback" {
					bad := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:45113"}
					e.selector.RecordRx(slow.nodeKey, bad, time.Millisecond)
					udp.setOnSend(func(addr string, p [][]byte) (int, error) {
						if addr == bad.Addr {
							return 0, net.ErrClosed
						}
						return len(p), nil
					})
				}
			}
			frame := buildDummyInnerData(e.cryptoMgr.LocalPublicKey(), 1)
			frame[3] = protocol.EncodeDataFlags(true, false, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.sendDataBatch(slow, [][]byte{frame}, nil, ret)
				e.sendDataBatch(fast, [][]byte{frame}, nil, directReturnRoute(ep))
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("slow write never started")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("shared sender blocked")
			}
			if udp.count(ep.Addr) == 0 {
				t.Fatal("healthy UDP peer was starved")
			}
		})
	}
}

func TestExplicitStreamMeshMTU(t *testing.T) {
	e := &Engine{}
	pr := &peerRuntime{nodeKey: types.PublicKey{1}}
	for _, tt := range []struct {
		proto types.TransportProto
		want  int
	}{{types.ProtoAnyTLS, 1420}, {types.ProtoTCP, 1420}, {types.ProtoUDP, 1280}, {types.ProtoHY2, 1280}, {"", 1280}} {
		routes := map[types.PublicKey][]types.PeerRouteHop{pr.nodeKey: {{Target: types.PublicKey{2}, Proto: types.ProtoTCP}, {Target: pr.nodeKey, Proto: tt.proto}}}
		e.peerRoutes.Store(&routes)
		if got := e.pathMTUForDecision(pr, pathDecisionPeerMesh, types.Endpoint{}, 1420); got != tt.want {
			t.Fatalf("proto=%q got %d", tt.proto, got)
		}
	}
}
