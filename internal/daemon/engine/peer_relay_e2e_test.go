//go:build linux || darwin || windows

package engine_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestPinnedPeerRelayOverridesDirectAndDoesNotFallBack(t *testing.T) {
	ctrl := startSystemExitControl(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	statePath := filepath.Join(t.TempDir(), "source.json")
	start := func(name, path string, mode types.RelayMode) (*client.Node, *tun.MemoryDevice, types.PeerNode) {
		t.Helper()
		device := tun.NewMemoryDevice(name, tun.DefaultMTU)
		node, err := client.NewNode(client.NodeConfig{
			StatePath: path, TUNMode: client.TUNCustom, CustomTUN: device, UDPListenAddr: "127.0.0.1:0",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		nm, err := node.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: name, RelayMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		return node, device, nm.Self
	}

	a, ta, source := start("pin-source", statePath, types.RelayModeOff)
	_, tb, target := start("pin-target", "", types.RelayModeOff)
	relay, _, via := start("pin-relay", "", types.RelayModeOn)
	awaitPeerPath(t, ctx, a, target.Name, "direct-udp")
	awaitPeerPath(t, ctx, a, via.Name, "direct-udp")
	awaitPeerPath(t, ctx, relay, target.Name, "direct-udp")
	if err := a.SetPeerRelay(target.Name, via.Name); err != nil {
		t.Fatal(err)
	}
	if err := a.SetPeerTransport(target.Name, types.ProtoUDP); err == nil {
		t.Fatal("a direct transport lock must not supersede a pinned relay")
	}
	saved, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Get().PeerRelays[target.NodeKey.String()]; got != via.NodeKey {
		t.Fatalf("saved relay = %v, want %v", got, via.NodeKey)
	}
	for {
		ready := false
		for _, peer := range a.Status().Peers {
			if peer.Name == target.Name && peer.ActivePath == "peer-relay" {
				if peer.PeerRelay != via.NodeKey.String() || len(peer.PathHops) != 2 ||
					peer.PathHops[0].To != via.Name || peer.PathHops[1].To != target.Name {
					t.Fatalf("unexpected pinned route: %+v", peer)
				}
				ready = true
			}
		}
		if ready {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("selected relay route did not become available")
		case <-time.After(30 * time.Millisecond):
		}
	}
	packet := func(src, dst netip.Addr, body string) []byte {
		return pktutil.BuildUDPPacket(src, dst, 34000, 38200, []byte(body))
	}
	count := relay.Status().PeerRelayedFrames
	checkPeerCarrierPacket(t, ctx, ta, tb, packet(source.IPv4, target.IPv4, "pinned"))
	for relay.Status().PeerRelayedFrames <= count {
		select {
		case <-ctx.Done():
			t.Fatal("payload bypassed the selected relay")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ta.InjectOutbound(packet(source.IPv4, target.IPv4, "must not go direct")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tb.ReceiveInbound():
		t.Fatal("pinned traffic fell back after the relay was closed")
	case <-time.After(200 * time.Millisecond):
	}
	if err := a.SetPeerRelay(target.Name, "auto"); err != nil {
		t.Fatal(err)
	}
	awaitPeerPath(t, ctx, a, target.Name, "direct-udp")
	checkPeerCarrierPacket(t, ctx, ta, tb, packet(source.IPv4, target.IPv4, "automatic again"))
}

func TestSourceRoutedPerHopProtocolsConfiguredOnOriginOnly(t *testing.T) {
	ctrl := startSystemExitControl(t)
	// This test exercises rapid multi-protocol startup plus immediate manual
	// transport lock/unlock toggles on relay-b within ~1s (< 30s slow window).
	ctrl.srv.SetNodeFlapLimit(0, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	statePath := filepath.Join(t.TempDir(), "origin-a.json")

	startNode := func(name, path string, mode types.RelayMode, hy2Addr string) (*client.Node, *tun.MemoryDevice, types.PeerNode) {
		t.Helper()
		device := tun.NewMemoryDevice(name, tun.DefaultMTU)
		node, err := client.NewNode(client.NodeConfig{
			StatePath:     path,
			TUNMode:       client.TUNCustom,
			CustomTUN:     device,
			UDPListenAddr: "127.0.0.1:0",
			TCPListenAddr: "127.0.0.1:0",
			HY2ListenAddr: hy2Addr,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		nm, err := node.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: name, RelayMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		return node, device, nm.Self
	}

	// Node A and Relay B enable UDP + TCP; Target C enables UDP + TCP (HY2 disabled on C).
	nodeA, tunA, selfA := startNode("node-a", statePath, types.RelayModeOff, "")
	relayB, _, selfB := startNode("relay-b", "", types.RelayModeOn, "127.0.0.1:0")
	_, tunC, selfC := startNode("node-c", "", types.RelayModeOff, "")

	awaitDirect := func(node *client.Node, peer string) {
		t.Helper()
		for {
			probeCtx, stop := context.WithTimeout(ctx, time.Second)
			ping, err := node.Ping(probeCtx, peer)
			stop()
			if err == nil && strings.HasPrefix(ping.Via, "direct-") {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("direct path to %s did not establish: %v", peer, err)
			case <-time.After(30 * time.Millisecond):
			}
		}
	}
	awaitDirect(nodeA, selfB.Name)
	awaitDirect(relayB, selfC.Name)
	awaitDirect(nodeA, selfC.Name)

	awaitUnavailable := func(proto types.TransportProto) {
		t.Helper()
		want := "unavailable-" + string(proto)
		for {
			for _, peer := range nodeA.Status().Peers {
				if peer.Name != selfC.Name || peer.ActivePath != want {
					continue
				}
				if len(peer.PathHops) != 0 || len(peer.PeerRelayHops) != 2 || peer.PeerRelayHops[1].Protocol != string(proto) {
					t.Fatalf("unavailable hop should preserve the pin without an active route: %+v", peer)
				}
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("source did not report %s", want)
			case <-time.After(25 * time.Millisecond):
			}
		}
	}

	// Configure on Node A ONLY: A --[UDP]--> B --[TCP]--> C (without touching Relay B's settings!).
	if err := nodeA.SetPeerRelayPath(selfC.Name, selfB.Name, []types.PeerRelayHopSpec{
		{Peer: selfB.Name, Protocol: types.ProtoUDP},
		{Peer: selfC.Name, Protocol: types.ProtoTCP},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath(A->B@udp->C@tcp): %v", err)
	}

	for {
		ready := false
		for _, peer := range nodeA.Status().Peers {
			if peer.Name == selfC.Name && peer.ActivePath == "peer-relay" && len(peer.PathHops) == 2 {
				if peer.PathHops[0].Protocol != "udp" || peer.PathHops[1].Protocol != "tcp" ||
					len(peer.PeerRelayHops) != 2 || peer.PeerRelayHops[0].Protocol != "udp" || peer.PeerRelayHops[1].Protocol != "tcp" {
					t.Fatalf("unexpected PathHops / PeerRelayHops on A: %+v", peer)
				}
				ready = peer.RTTMillis > 0
			}
		}
		if ready {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("source-routed per-hop path did not produce an automatic RTT sample")
		case <-time.After(25 * time.Millisecond):
		}
	}

	makePkt := func(body string) []byte {
		return pktutil.BuildUDPPacket(selfA.IPv4, selfC.IPv4, 35000, 39000, []byte(body))
	}

	// Send several bursts (exercising both initial GMAC/HMAC hop framing and fast circuit setup/data).
	prevRelayed := relayB.Status().PeerRelayedFrames
	for i := range 4 {
		checkPeerCarrierPacket(t, ctx, tunA, tunC, makePkt("source-routed-b-to-c-tcp-"+string(rune('0'+i))))
	}
	if relayB.Status().PeerRelayedFrames <= prevRelayed {
		t.Fatal("expected relay-b to forward source-routed packets")
	}
	// Keep the verified UDP first hop and change only B->C. C has HY2 disabled.
	if err := nodeA.SetPeerRelayPath(selfC.Name, selfB.Name, []types.PeerRelayHopSpec{
		{Peer: selfB.Name, Protocol: types.ProtoUDP},
		{Peer: selfC.Name, Protocol: types.ProtoHY2},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath(A->B@udp->C@hy2): %v", err)
	}
	awaitUnavailable(types.ProtoHY2)
	if err := tunA.InjectOutbound(makePkt("must-not-downgrade-b-to-c-from-hy2")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tunC.ReceiveInbound():
		t.Fatal("relay-b silently downgraded B->C from pinned HY2 to another transport")
	case <-time.After(220 * time.Millisecond):
	}

	// Switching both hops to TCP restores end-to-end connectivity.
	if err := nodeA.SetPeerRelayPath(selfC.Name, selfB.Name, []types.PeerRelayHopSpec{
		{Peer: selfB.Name, Protocol: types.ProtoTCP},
		{Peer: selfC.Name, Protocol: types.ProtoTCP},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath(A->B@tcp->C@tcp): %v", err)
	}
	awaitPeerPath(t, ctx, nodeA, selfC.Name, "peer-relay")
	checkPeerCarrierPacket(t, ctx, tunA, tunC, makePkt("both-hops-tcp-controlled-from-a"))

	// A transit node's own protocol lock must withdraw the now-unusable TCP
	// hop even though the TCP endpoint remains verified by direct probes.
	if err := relayB.SetPeerTransport(selfC.Name, types.ProtoUDP); err != nil {
		t.Fatal(err)
	}
	awaitUnavailable(types.ProtoTCP)
	if err := relayB.SetPeerTransport(selfC.Name, "auto"); err != nil {
		t.Fatal(err)
	}
	awaitPeerPath(t, ctx, nodeA, selfC.Name, "peer-relay")
	checkPeerCarrierPacket(t, ctx, tunA, tunC, makePkt("restored-tcp-without-reapplying-source-route"))
}

func TestPinnedPeerRelayLocksReturnTrafficAndBlocksDirectFallback(t *testing.T) {
	ctrl := startSystemExitControl(t)
	ctrl.srv.SetNodeFlapLimit(0, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	startNode := func(name string, mode types.RelayMode) (*client.Node, *tun.MemoryDevice, types.PeerNode) {
		t.Helper()
		device := tun.NewMemoryDevice(name, tun.DefaultMTU)
		node, err := client.NewNode(client.NodeConfig{
			TUNMode:       client.TUNCustom,
			CustomTUN:     device,
			UDPListenAddr: "127.0.0.1:0",
			TCPListenAddr: "127.0.0.1:0",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		nm, err := node.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: name, RelayMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		return node, device, nm.Self
	}

	origin, tunOrigin, selfOrigin := startNode("sym-origin", types.RelayModeOff)
	relay, _, selfRelay := startNode("sym-relay", types.RelayModeOn)
	target, tunTarget, selfTarget := startNode("sym-target", types.RelayModeOff)

	awaitDirect := func(node *client.Node, peer string) {
		t.Helper()
		for {
			probeCtx, stop := context.WithTimeout(ctx, time.Second)
			ping, err := node.Ping(probeCtx, peer)
			stop()
			if err == nil && (ping.Via == "direct-udp" || ping.Via == "direct-tcp") {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("expected direct path to %s, got %+v (%v)", peer, ping, err)
			case <-time.After(30 * time.Millisecond):
			}
		}
	}

	awaitDirect(origin, selfTarget.Name)
	awaitDirect(origin, selfRelay.Name)
	awaitDirect(relay, selfTarget.Name)

	if err := origin.SetPeerRelayPath(selfTarget.Name, selfRelay.Name, []types.PeerRelayHopSpec{
		{Peer: selfRelay.Name, Protocol: types.ProtoUDP},
		{Peer: selfTarget.Name, Protocol: types.ProtoTCP},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath: %v", err)
	}

	for {
		ready := false
		for _, peer := range origin.Status().Peers {
			if peer.Name == selfTarget.Name && peer.ActivePath == "peer-relay" && len(peer.PathHops) == 2 &&
				peer.PathHops[0].Protocol == "udp" && peer.PathHops[1].Protocol == "tcp" {
				ready = true
			}
		}
		if ready {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("pinned route did not become active")
		case <-time.After(25 * time.Millisecond):
		}
	}

	req := pktutil.BuildUDPPacket(selfOrigin.IPv4, selfTarget.IPv4, 41000, 42000, []byte("forward-over-pinned"))
	resp := pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 42000, 41000, []byte("return-over-pinned"))

	before := relay.Status().PeerRelayedFrames
	checkPeerCarrierPacket(t, ctx, tunOrigin, tunTarget, req)
	afterForward := relay.Status().PeerRelayedFrames
	if afterForward <= before {
		t.Fatalf("forward packet bypassed pinned relay: before=%d after=%d", before, afterForward)
	}
	checkPeerCarrierPacket(t, ctx, tunTarget, tunOrigin, resp)
	afterReturn := relay.Status().PeerRelayedFrames
	if afterReturn <= afterForward {
		t.Fatalf("return packet bypassed pinned relay: afterForward=%d afterReturn=%d", afterForward, afterReturn)
	}

	// Shut down the pinned relay: neither outbound nor return traffic may fall back to direct/center relay.
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tunTarget.InjectOutbound(pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 42000, 41000, []byte("return-must-not-fallback"))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tunOrigin.ReceiveInbound():
		t.Fatal("return traffic fell back to direct or center relay after pinned relay closed")
	case <-time.After(250 * time.Millisecond):
	}
	// Even a brand new flow initiated by target directly toward origin must be rejected while origin pins target.
	if err := tunTarget.InjectOutbound(pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 43000, 44000, []byte("unsolicited-direct-must-drop"))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tunOrigin.ReceiveInbound():
		t.Fatal("origin accepted direct inbound packet while target was pinned to relay")
	case <-time.After(250 * time.Millisecond):
	}

	// Clearing the pin back to auto must restore direct bidirectional traffic cleanly.
	if err := origin.SetPeerRelay(selfTarget.Name, "auto"); err != nil {
		t.Fatalf("SetPeerRelay(auto): %v", err)
	}
	awaitDirect(origin, selfTarget.Name)
	checkPeerCarrierPacket(t, ctx, tunOrigin, tunTarget, pktutil.BuildUDPPacket(selfOrigin.IPv4, selfTarget.IPv4, 45000, 46000, []byte("direct-again-fwd")))
	checkPeerCarrierPacket(t, ctx, tunTarget, tunOrigin, pktutil.BuildUDPPacket(selfTarget.IPv4, selfOrigin.IPv4, 46000, 45000, []byte("direct-again-rev")))
	_ = target
}
