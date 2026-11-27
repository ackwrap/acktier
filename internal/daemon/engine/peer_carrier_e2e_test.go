//go:build linux || darwin || windows

package engine_test

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestPeerTransportsDirect(t *testing.T) {
	for _, proto := range types.PeerTransports() {
		t.Run(string(proto), func(t *testing.T) {
			ctrl := startSystemExitControl(t) // No center relay address advertised.
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			start := func(name string) (*client.Node, *tun.MemoryDevice, netip.Addr) {
				device := tun.NewMemoryDevice(name, tun.DefaultMTU)
				cfg := client.NodeConfig{TUNMode: client.TUNCustom, CustomTUN: device}
				const listen = "127.0.0.1:0"
				switch proto {
				case types.ProtoUDP:
					cfg.UDPListenAddr = listen
				case types.ProtoTCP:
					cfg.TCPListenAddr = listen
					cfg.DisableUDP = true
				case types.ProtoHY2:
					cfg.HY2ListenAddr = listen
				case types.ProtoAnyTLS:
					cfg.AnyTLSListenAddr = listen
					cfg.DisableUDP = true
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
				if len(nm.Self.TransportPorts) != 1 || nm.Self.TransportPorts[proto] == 0 {
					t.Fatalf("%s registered unexpected listeners: %v", name, nm.Self.TransportPorts)
				}
				return node, device, nm.Self.IPv4
			}
			a, ta, ipA := start("carrier-a")
			b, tb, ipB := start("carrier-b")
			for _, pair := range []struct {
				node *client.Node
				peer string
			}{{a, "carrier-b"}, {b, "carrier-a"}} {
				awaitPeerPath(t, ctx, pair.node, pair.peer, "direct-"+string(proto))
			}
			payload := bytes.Repeat([]byte{0x42}, tun.DefaultMTU-28) // IPv4+UDP headers leave a full-MTU frame.
			checkPeerCarrierPacket(t, ctx, ta, tb, pktutil.BuildUDPPacket(ipA, ipB, 34000, 38200, payload))
			checkPeerCarrierPacket(t, ctx, tb, ta, pktutil.BuildUDPPacket(ipB, ipA, 38200, 34000, []byte("reply")))
		})
	}
}

func TestPeerRelayAcrossHY2AndAnyTLS(t *testing.T) {
	ctrl := startSystemExitControl(t) // No center relay address advertised.
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	start := func(name string, mode types.RelayMode, hy2, anyTLS string) (*client.Node, *tun.MemoryDevice, netip.Addr) {
		t.Helper()
		device := tun.NewMemoryDevice(name, tun.DefaultMTU)
		node, err := client.NewNode(client.NodeConfig{
			TUNMode: client.TUNCustom, CustomTUN: device,
			HY2ListenAddr: hy2, AnyTLSListenAddr: anyTLS, DisableUDP: hy2 == "",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		nm, err := node.Up(ctx, client.UpOptions{
			ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: name, RelayMode: mode,
		})
		if err != nil {
			t.Fatal(err)
		}
		return node, device, nm.Self.IPv4
	}

	const listen = "127.0.0.1:0"
	a, ta, ipA := start("hy2-edge", types.RelayModeOff, listen, "")
	relay, _, _ := start("carrier-relay", types.RelayModeOn, listen, listen)
	c, tc, ipC := start("anytls-edge", types.RelayModeOff, "", listen)
	awaitPeerPath(t, ctx, a, "carrier-relay", "direct-hy2")
	awaitPeerPath(t, ctx, c, "carrier-relay", "direct-anytls")
	if got := awaitPeerPath(t, ctx, a, "anytls-edge", "peer-relay").Endpoint; got != "carrier-relay -> anytls-edge" {
		t.Fatalf("unexpected forward path: %s", got)
	}
	if got := awaitPeerPath(t, ctx, c, "hy2-edge", "peer-relay").Endpoint; got != "carrier-relay -> hy2-edge" {
		t.Fatalf("unexpected reverse path: %s", got)
	}

	payload := bytes.Repeat([]byte{0x42}, tun.DefaultMTU-28)
	checkPeerCarrierPacket(t, ctx, ta, tc, pktutil.BuildUDPPacket(ipA, ipC, 34000, 38200, payload))
	checkPeerCarrierPacket(t, ctx, tc, ta, pktutil.BuildUDPPacket(ipC, ipA, 38200, 34000, []byte("reply")))
	if a.Status().RelayConnected || c.Status().RelayConnected || relay.Status().RelayConnected {
		t.Fatal("unexpected center relay connection")
	}
	if got := relay.Status().PeerRelayedFrames; got < 2 {
		t.Fatalf("expected relay to forward in both directions, got %d frames", got)
	}
}

func awaitPeerPath(t *testing.T, ctx context.Context, node *client.Node, peer, via string) *client.PingResult {
	t.Helper()
	for {
		probeCtx, stop := context.WithTimeout(ctx, time.Second)
		ping, err := node.Ping(probeCtx, peer)
		stop()
		if err == nil && ping.Via == via {
			return ping
		}
		select {
		case <-ctx.Done():
			t.Fatalf("expected %s path to %s, got %+v (%v)", via, peer, ping, err)
		case <-time.After(30 * time.Millisecond):
		}
	}
}

func checkPeerCarrierPacket(t *testing.T, ctx context.Context, from, to *tun.MemoryDevice, want []byte) {
	t.Helper()
	if err := from.InjectOutbound(want); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-to.ReceiveInbound():
		if !bytes.Equal(got, want) {
			t.Fatalf("tunneled packet differs: got %d bytes, want %d", len(got), len(want))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for tunneled packet")
	}
}
