package engine_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestManualPeerTransportDoesNotFallback(t *testing.T) {
	ctrl := startSystemExitControl(t)
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()

	start := func(name, statePath string) (*client.Node, *tun.MemoryDevice, types.PeerNode) {
		t.Helper()
		dev := tun.NewMemoryDevice(name, tun.DefaultMTU)
		cfg := client.NodeConfig{
			StatePath: statePath, TUNMode: client.TUNCustom, CustomTUN: dev,
			UDPListenAddr: "127.0.0.1:0", TCPListenAddr: "127.0.0.1:0",
			HoldPeerTransport: true,
		}
		node, err := client.NewNode(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		nm, err := node.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: name})
		if err != nil {
			t.Fatal(err)
		}
		return node, dev, nm.Self
	}
	statePath := filepath.Join(t.TempDir(), "node.json")
	legacy, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Update(func(s *state.ConfigState) { s.PeerTransport = types.ProtoUDP }); err != nil {
		t.Fatal(err)
	}
	a, ta, nodeA := start("locked-a", statePath)
	b, tb, nodeB := start("locked-b", "")
	mode := func(node *client.Node, peer types.PeerNode) string {
		for _, s := range node.Status().Peers {
			if s.NodePublicKey == peer.NodeKey.String() {
				return s.PeerTransport
			}
		}
		return ""
	}
	pin := func(node *client.Node, peer types.PeerNode, p types.TransportProto) {
		t.Helper()
		if err := node.SetPeerTransport(peer.NodeKey.String(), p); err != nil {
			t.Fatal(err)
		}
		if mode(node, peer) != string(p) {
			t.Fatalf("status did not report the selected transport: %s", p)
		}
	}
	awaitPeerPath(t, ctx, a, "locked-b", "direct-udp")
	if got := mode(a, nodeB); got != "udp" {
		t.Fatalf("existing link did not inherit the legacy pin: %q", got)
	}
	awaitPeerPath(t, ctx, b, "locked-a", "direct-udp")
	pin(b, nodeA, types.ProtoUDP)
	c, tc, nodeC := start("locked-c", "")
	awaitPeerPath(t, ctx, a, "locked-c", "direct-udp")
	if got := mode(a, nodeC); got != "first" {
		t.Fatalf("new peer inherited the legacy pin: %q", got)
	}
	pin(a, nodeC, types.ProtoUDP)
	awaitPeerPath(t, ctx, c, "locked-a", "direct-udp")
	pin(c, nodeA, types.ProtoUDP)
	packet := pktutil.BuildUDPPacket(nodeA.IPv4, nodeB.IPv4, 34700, 35800, []byte("peer transport check"))
	checkPeerCarrierPacket(t, ctx, ta, tb, packet)

	pin(a, nodeB, types.ProtoTCP)
	short, stop := context.WithTimeout(ctx, 450*time.Millisecond)
	_, err = a.Ping(short, "locked-b")
	stop()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("peer ping fell back across transport mismatch: %v", err)
	}
	awaitPeerPath(t, ctx, a, "locked-c", "direct-udp")
	checkPeerCarrierPacket(t, ctx, ta, tc, pktutil.BuildUDPPacket(nodeA.IPv4, nodeC.IPv4, 34701, 35801, []byte("other link unaffected")))
	pin(b, nodeA, types.ProtoTCP)
	awaitPeerPath(t, ctx, a, "locked-b", "direct-tcp")
	awaitPeerPath(t, ctx, b, "locked-a", "direct-tcp")
	checkPeerCarrierPacket(t, ctx, ta, tb, packet)
	checkPeerCarrierPacket(t, ctx, tb, ta, pktutil.BuildUDPPacket(nodeB.IPv4, nodeA.IPv4, 35800, 34700, []byte("TCP reply")))

	if err := a.SetPeerTransport("locked-b", types.ProtoAnyTLS); err == nil {
		t.Fatal("accepted a transport without a local listener")
	}
	reloaded, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	saved := reloaded.Get()
	if saved.PeerTransport != "" || saved.PeerTransports[nodeB.NodeKey.String()] != types.ProtoTCP ||
		saved.PeerTransports[nodeC.NodeKey.String()] != types.ProtoUDP {
		t.Fatalf("incorrect protocol pins after reload: %s, %v", saved.PeerTransport, saved.PeerTransports)
	}

	if err := a.SetPeerTransport(nodeB.NodeKey.String(), ""); err == nil {
		t.Fatal("omitting the protocol unexpectedly cleared the transport lock")
	}
	pin(a, nodeB, "auto")
	pin(b, nodeA, "auto")
	checkPeerCarrierPacket(t, ctx, ta, tb, pktutil.BuildUDPPacket(nodeA.IPv4, nodeB.IPv4, 34702, 35802, []byte("unlocked auto")))
	reloadedAuto, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloadedAuto.Get().PeerTransports[nodeB.NodeKey.String()]; got != "auto" {
		t.Fatalf("expected persisted auto override, got %q", got)
	}
}
