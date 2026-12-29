//go:build linux || darwin || windows

package engine_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestICMPSimulationLiveProbe(t *testing.T) {
	ctrl := startSystemExitControl(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	start := func(name string, routes ...netip.Prefix) (*client.Node, *tun.MemoryDevice, netip.Addr) {
		dev := tun.NewMemoryDevice(name, tun.DefaultMTU)
		n, err := client.NewNode(client.NodeConfig{TUNMode: client.TUNCustom, CustomTUN: dev, UDPListenAddr: "127.0.0.1:0"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		nm, err := n.Up(ctx, client.UpOptions{ServerURL: ctrl.url, AuthKey: ctrl.key, Hostname: name, AdvertisedRoutes: routes})
		if err != nil {
			t.Fatal(err)
		}
		if len(routes) > 0 {
			if _, err := ctrl.admin.ApproveRoutes(ctx, nm.Self.ID, routes); err != nil {
				t.Fatal(err)
			}
		}
		return n, dev, nm.Self.IPv4
	}
	b, other, remote := start("echo-b", netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("192.168.77.0/24"))
	a, dev, local := start("echo-a")
	awaitPeerPath(t, ctx, a, "echo-b", "direct-udp")
	if err := a.SetExitNode("echo-b"); err != nil {
		t.Fatal(err)
	}
	cfg := types.ICMPSimulation{Enabled: true, MinMS: 200, MaxMS: 200}
	if err := a.SetICMPSimulation(cfg); err != nil {
		t.Fatal(err)
	}
	request := func(dst netip.Addr) []byte {
		raw := pktutil.BuildUDPPacket(local, dst, 0, 0, []byte("echo"))
		raw[9], raw[20] = pktutil.ProtoICMPv4, 8
		return raw
	}
	// The gateway's own mesh IP must receive the original request. Withhold
	// its real reply beyond the configured interval and check for local fakes.
	meshPing := request(remote)
	checkPeerCarrierPacket(t, ctx, dev, other, meshPing)
	select {
	case <-dev.ReceiveInbound():
		t.Fatal("mesh ping answered without remote reply")
	case <-time.After(270 * time.Millisecond):
	}
	parsed, err := pktutil.Parse(meshPing)
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := pktutil.BuildICMPEchoReply(parsed)
	if !ok {
		t.Fatal("failed to build gateway reply")
	}
	checkPeerCarrierPacket(t, ctx, other, dev, reply)

	exitDst := netip.MustParseAddr("203.0.113.9")
	exitPing := request(exitDst)
	started := time.Now()
	if err := dev.InjectOutbound(exitPing); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-dev.ReceiveInbound():
		res, err := pktutil.Parse(pkt)
		if err != nil || !res.IsEchoReply() || res.SrcIP != exitDst || time.Since(started) < 200*time.Millisecond {
			t.Fatalf("invalid or early simulated exit echo: %v", err)
		}
	case <-other.ReceiveInbound():
		t.Fatal("exit echo reached gateway TUN")
	case <-time.After(3 * time.Second):
		t.Fatal("no simulated exit reply")
	}
	r, err := a.Ping(ctx, "echo-b")
	if err != nil || r.RTTMillis >= 200 || r.Via != "direct-udp" {
		t.Fatalf("diagnostic: %+v %v", r, err)
	}
	b.Down()
	// Even when the coordinator has not yet observed the disconnect,
	// a stale proof must expire. The full probe timeout must give no reply.
	time.Sleep(1600 * time.Millisecond)
	for _, raw := range [][]byte{meshPing, exitPing, request(netip.MustParseAddr("192.168.77.5"))} {
		if err := dev.InjectOutbound(raw); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-dev.ReceiveInbound():
		t.Fatal("disconnected node answered")
	case <-time.After(2200 * time.Millisecond):
	}
}
