package engine

import (
	"context"
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestDecentralizedRevocationSnapshotOverRelay(t *testing.T) {
	var nodes [3]*Engine
	var drivers [3]*scriptedRelayDriver
	var keys [3]types.PublicKey
	eps := []types.Endpoint{{Proto: types.ProtoUDP, Addr: "192.0.2.1:49000"}, {Proto: types.ProtoUDP, Addr: "192.0.2.2:49000"}, {Proto: types.ProtoUDP, Addr: "192.0.2.3:49000"}}
	for i := range nodes {
		drivers[i] = new(scriptedRelayDriver)
		nodes[i] = newRelayTestEngine(t, drivers[i])
		keys[i] = nodes[i].cryptoMgr.LocalPublicKey()
		// Independent hubs: no policy or endpoint can arrive via signaling.
		nodes[i].rendezvousFactory = newMockRendezvousHub().Factory()
		drivers[i].setOnSend(func(addr string, frames [][]byte) (int, error) {
			for j, ep := range eps {
				if addr == ep.Addr && (i-j == 1 || j-i == 1) {
					nodes[j].OnTransportPacketBatch(frames, eps[i], 0)
					return len(frames), nil
				}
			}
			return 0, net.ErrClosed
		})
	}
	now := time.Now()
	admin, err := gossip.CreateNetwork(keys[0], "owner", false, now)
	if err != nil {
		t.Fatal(err)
	}
	victim := mustGenKey(t)
	for i, k := range []types.PublicKey{keys[1], keys[2], victim} {
		inv, _, err := admin.CreateInvite(time.Minute, true, nil, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := admin.HandleJoinRequest(k, []string{"relay", "receiver", "former"}[i], inv.JoinCode, now); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := admin.CurrentAuthorization()
	latest, err := admin.RevokeMember(victim, now)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range nodes {
		env := old
		if i == 0 {
			env = latest
		}
		if err := e.stateMgr.Update(func(s *state.ConfigState) {
			s.Decentralized = &state.DecentralizedState{Enabled: true, Authorization: &env}
		}); err != nil {
			t.Fatal(err)
		}
		e.sessionMu.Lock()
		err = e.startDecentralizedSessionLocked(decentralizedStartParams{
			ownerPubKey: admin.OwnerPrivateKey().Public().(ed25519.PublicKey), rendezvousKey: admin.RendezvousKey(), initialAuth: &env,
		})
		e.sessionMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, e := range nodes {
		rt := e.decentralized.Load()
		for j, k := range keys {
			if i == j {
				continue
			}
			b := rendezvous.Beacon{Kind: rendezvous.BeaconAnnounce, SourceRoute: true, CanRelay: j == 1, PolicyVersion: rt.syncer.Digest().Version}
			if j == 1 {
				b.Links = []rendezvous.LinkHint{{Target: keys[0], Proto: types.ProtoUDP, RTT: 10}, {Target: keys[2], Proto: types.ProtoUDP, RTT: 10}}
			}
			e.handlePeerAnnounceBeacon(rt, k, b, nil, nat.KindUnknown)
			if i-j == 1 || j-i == 1 {
				e.selector.RecordRx(k, eps[j], 10*time.Millisecond)
			}
		}
		e.recomputeMeshRoutes()
	}
	receiver := nodes[2]
	if _, ok := receiver.meshRouter.LookupRelay(keys[0]); !ok {
		t.Fatal("missing relay route from announced links")
	}
	rt := receiver.decentralized.Load()
	frame := receiver.buildLocalPolicyDigestFrame(rt, keys[0])
	if err := receiver.sendPeerMeshPacket(context.Background(), keys[0], frame, 0); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 4*time.Second, "relayed signed revocation", func() bool {
		_, v, ok := rt.syncer.Current()
		return ok && v.Checkpoint.Version == 5 && !v.Contains(victim)
	})
}
