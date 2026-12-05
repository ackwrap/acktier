//go:build linux || darwin || windows

package engine_test

import (
	"context"
	"net/netip"
	"path/filepath"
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
