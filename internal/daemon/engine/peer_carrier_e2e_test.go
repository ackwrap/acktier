//go:build linux || darwin || windows

package engine_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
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
	testPeerRelayAcrossCarriers(t, types.ProtoHY2, types.ProtoAnyTLS, false)
}

func TestPeerRelayAcrossUDPAndTCP(t *testing.T) {
	testPeerRelayAcrossCarriers(t, types.ProtoUDP, types.ProtoTCP, false)
}

func TestPeerRelayAcrossLockedAnyTLSAndUDP(t *testing.T) {
	testPeerRelayAcrossCarriers(t, types.ProtoAnyTLS, types.ProtoUDP, true)
}

func testPeerRelayAcrossCarriers(t *testing.T, left, right types.TransportProto, lockHops bool) {
	t.Helper()
	ctrl := startSystemExitControl(t) // No center relay address advertised.
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	start := func(name string, mode types.RelayMode, statePath string, carriers ...types.TransportProto) (*client.Node, *tun.MemoryDevice, netip.Addr) {
		t.Helper()
		device := tun.NewMemoryDevice(name, tun.DefaultMTU)
		cfg := client.NodeConfig{
			StatePath: statePath, TUNMode: client.TUNCustom, CustomTUN: device,
			DisableUDP: true,
		}
		const listen = "127.0.0.1:0"
		for _, carrier := range carriers {
			switch carrier {
			case types.ProtoUDP:
				cfg.UDPListenAddr = listen
				cfg.DisableUDP = false
			case types.ProtoTCP:
				cfg.TCPListenAddr = listen
			case types.ProtoHY2:
				cfg.HY2ListenAddr = listen
				cfg.DisableUDP = false
			case types.ProtoAnyTLS:
				cfg.AnyTLSListenAddr = listen
			}
		}
		node, err := client.NewNode(cfg)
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

	const relayName = "carrier-relay"
	aName, cName := string(left)+"-edge", string(right)+"-edge"
	a, ta, ipA := start(aName, types.RelayModeOff, "", left)
	relay, _, _ := start(relayName, types.RelayModeOn, "", left, right)
	receiverState := filepath.Join(t.TempDir(), cName+".json")
	c, tc, ipC := start(cName, types.RelayModeOff, receiverState, right)
	awaitPeerPath(t, ctx, a, relayName, "direct-"+string(left))
	awaitPeerPath(t, ctx, c, relayName, "direct-"+string(right))
	if lockHops {
		awaitPeerPath(t, ctx, relay, aName, "direct-"+string(left))
		awaitPeerPath(t, ctx, relay, cName, "direct-"+string(right))
		for _, link := range []struct {
			node  *client.Node
			peer  string
			proto types.TransportProto
		}{{a, relayName, left}, {relay, aName, left}, {relay, cName, right}, {c, relayName, right}} {
			if err := link.node.SetPeerTransport(link.peer, link.proto); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := awaitPeerPath(t, ctx, a, cName, "peer-relay").Endpoint; got != relayName+" -> "+cName {
		t.Fatalf("unexpected forward path: %s", got)
	}
	if got := awaitPeerPath(t, ctx, c, aName, "peer-relay").Endpoint; got != relayName+" -> "+aName {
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

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	receiver, after, sameIP := start(cName, types.RelayModeOff, receiverState, right)
	if sameIP != ipC {
		t.Fatalf("receiver address changed after restart: got %s, want %s", sameIP, ipC)
	}
	awaitPeerPath(t, ctx, a, cName, "peer-relay")
	recoverCtx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	pkt := pktutil.BuildUDPPacket(ipA, ipC, 34000, 38200, []byte("after relayed restart"))
	if err := retryPeerCarrierPacket(recoverCtx, ta, after, pkt); err != nil {
		t.Fatalf("peer-relayed data did not recover: %v", err)
	}
	if receiver.Status().RelayConnected {
		t.Fatal("the restarted peer unexpectedly connected to the center relay")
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

func retryPeerCarrierPacket(ctx context.Context, from, to *tun.MemoryDevice, want []byte) error {
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
	for {
		if err := from.InjectOutbound(want); err != nil {
			return err
		}
		select {
		case got := <-to.ReceiveInbound():
			if !bytes.Equal(got, want) {
				return fmt.Errorf("tunneled packet differs: got %d bytes, want %d", len(got), len(want))
			}
			return nil
		case <-retry.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
