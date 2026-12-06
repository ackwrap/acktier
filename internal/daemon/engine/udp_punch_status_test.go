package engine

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestUDPPunchStatusRequiresItsOwnVerifiedProbe(t *testing.T) {
	driver := &scriptedRelayDriver{}
	local := newRelayTestEngine(t, driver)
	remote := newRelayTestEngine(t, &scriptedRelayDriver{})
	localKey, remoteKey := local.cryptoMgr.LocalPublicKey(), remote.cryptoMgr.LocalPublicKey()
	peer := types.PeerNode{NodeKey: remoteKey, Name: "peer", Online: true}
	pr := &peerRuntime{nodeKey: remoteKey, meta: peer}
	local.mu.Lock()
	local.netMap.Self = types.PeerNode{NodeKey: localKey}
	local.netMap.Peers = []types.PeerNode{peer}
	local.peersByKey[remoteKey] = pr
	local.mu.Unlock()
	local.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{remoteKey})
	remote.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{localKey})
	lease := time.Now().Add(time.Minute)
	local.controlUntil.Store(&lease)
	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:41641"}
	candidates := []types.Endpoint{ep}

	pongForProbe := func(attempt *udpPunchAttempt) []byte {
		t.Helper()
		before := len(driver.packets(ep.Addr))
		local.sendNewPeerProbe(context.Background(), pr, ep, false, attempt)
		pkts := driver.packets(ep.Addr)
		if len(pkts) != before+1 {
			t.Fatal("probe was not sent")
		}
		_, _, id, txNano, _, ok, err := protocol.DecodeAndVerifyProbePacket(
			pkts[len(pkts)-1], remoteKey, remote.cryptoMgr.VerifyControl,
		)
		if err != nil || !ok {
			t.Fatalf("outbound probe could not be verified: %v", err)
		}
		pong, err := remote.buildAuthProbe(protocol.PacketPong, localKey, id, txNano, "")
		if err != nil {
			t.Fatal(err)
		}
		return pong
	}
	checkBadge := func(want string) {
		t.Helper()
		if got := local.Status().Peers[0].UDPPunch; got != want {
			t.Fatalf("udpPunch = %q, want %q", got, want)
		}
	}

	if local.beginUDPPunch(pr, nat.KindPublic, candidates) != nil {
		t.Fatal("ordinary public UDP should not be tracked as a NAT punch")
	}
	attempt := local.beginUDPPunch(pr, nat.KindCone, candidates)
	if attempt == nil || attempt.matches(types.Endpoint{Proto: types.ProtoUDP, Addr: "[2001:db8::2]:41641"}) {
		t.Fatal("the peer's IPv4 NAT must only track IPv4 probes")
	}
	checkBadge("")
	punchPong := pongForProbe(attempt)
	checkBadge("probing")
	if again := local.beginUDPPunch(pr, nat.KindCone, candidates); again != attempt {
		t.Fatal("retry should preserve the tracked punch attempt")
	}
	if got := local.udpPunchStatus(pr, time.Now().Add(peerProbeReplyTTL+time.Second), ""); got != "unconfirmed" {
		t.Fatalf("a probe with no reply reported %q after the deadline", got)
	}
	if got := local.udpPunchStatus(pr, time.Now().Add(transport.PathActiveTTL+time.Second), ""); got != "" {
		t.Fatalf("expired unverified punch still reported %q", got)
	}

	ordinaryPong := pongForProbe(nil)
	local.handleIncomingWirePacket(ordinaryPong, ep, sourceDirect, types.PublicKey{}, 0)
	checkBadge("")
	local.handleIncomingWirePacket(punchPong, ep, sourceDirect, types.PublicKey{}, 0)
	checkBadge("")
	if local.beginUDPPunch(pr, nat.KindCone, candidates) != nil {
		t.Fatal("an already verified UDP link should not start a tracked punch")
	}

	local.selector.RecordSendFailure(remoteKey, ep)
	attempt = local.beginUDPPunch(pr, nat.KindCone, candidates)
	local.handleIncomingWirePacket(pongForProbe(attempt), ep, sourceDirect, types.PublicKey{}, 0)
	checkBadge("verified")
	if got := local.udpPunchStatus(pr, time.Now(), ""); got != "" {
		t.Fatalf("punch for an unused UDP endpoint reported %q", got)
	}
	// A verified punched UDP path keeps reporting "verified" while the endpoint remains active.
	if got := local.udpPunchStatus(pr, time.Now().Add(transport.PathActiveTTL+time.Second), ep.Addr); got != "verified" {
		t.Fatalf("active verified punch stopped reporting verified: got %q", got)
	}
	local.selector.RecordSendFailure(remoteKey, ep)
	checkBadge("")
	local.handleIncomingWirePacket(pongForProbe(nil), ep, sourceDirect, types.PublicKey{}, 0)
	checkBadge("")

	// Dynamic NAT pinhole inbound challenge during an active punch also marks verified.
	local.selector.RecordSendFailure(remoteKey, ep)
	attempt = local.beginUDPPunch(pr, nat.KindCone, candidates)
	if active := pr.activeUDPPunchFor(ep, time.Now()); active != attempt {
		t.Fatal("activeUDPPunchFor did not return matching unverified punch attempt")
	}
	local.handleIncomingWirePacket(pongForProbe(pr.activeUDPPunchFor(ep, time.Now())), ep, sourceDirect, types.PublicKey{}, 0)
	checkBadge("verified")

	local.selector.RecordSendFailure(remoteKey, ep)
	driver.setOnSend(func(string, [][]byte) (int, error) {
		return 0, errors.New("local send failed")
	})
	local.sendNewPeerProbe(context.Background(), pr, ep, false, local.beginUDPPunch(pr, nat.KindCone, candidates))
	checkBadge("")
}
