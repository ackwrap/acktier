package engine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func simulationRequest(src, dst netip.Addr) []byte {
	raw := pktutil.BuildUDPPacket(src, dst, 0, 0, []byte("payload"))
	offset := 20
	if src.Is4() {
		raw[9] = pktutil.ProtoICMPv4
		raw[offset] = 8
	} else {
		offset = 40
		raw[6] = pktutil.ProtoICMPv6
		raw[offset] = 128
	}
	binary.BigEndian.PutUint16(raw[offset+4:], 111)
	binary.BigEndian.PutUint16(raw[offset+6:], 42)
	return raw
}

func TestICMPSimulationScope(t *testing.T) {
	for _, tt := range []struct {
		local, peer, subnet, remote string
		mtu                         int
	}{
		{"100.64.0.1", "100.64.0.2", "192.168.42.9", "203.0.113.10", 1280},
		{"fd00::1", "fd00::2", "fd42::7", "2001:db8::7", 4096},
	} {
		t.Run(tt.remote, func(t *testing.T) {
			st, err := state.LoadOrCreate("")
			if err != nil {
				t.Fatal(err)
			}
			dev := tun.NewMemoryDevice("icmp", tt.mtu)
			e, err := New(Options{State: st, TUN: dev})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			exp := time.Now().Add(time.Minute)
			e.controlUntil.Store(&exp)
			local, remote := netip.MustParseAddr(tt.local), netip.MustParseAddr(tt.remote)
			peerIP := netip.MustParseAddr(tt.peer)
			pr := &peerRuntime{nodeKey: types.PublicKey{2}, hasExitV4: true, hasExitV6: true}
			pr.meta.Online = true
			pr.echoHealth.confirmed = time.Now()
			pr.lastRTTMicros = 157000
			e.mu.Lock()
			if local.Is4() {
				e.netMap.Self.IPv4, pr.meta.IPv4 = local, peerIP
			} else {
				e.netMap.Self.IPv6, pr.meta.IPv6 = local, peerIP
			}
			e.peersByIP[peerIP], e.peersByKey[pr.nodeKey] = pr, pr
			e.exitNodePeer = pr
			prefix := netip.PrefixFrom(remote, remote.BitLen()-8).Masked()
			e.mu.Unlock()
			if gateway, viaExit := e.lookupPeerByDstIP(remote); gateway != pr || !viaExit {
				t.Fatal("wrong initial route")
			}
			req := simulationRequest(local, remote)
			if peer, _ := e.routeOutboundPacket(req); peer != pr {
				t.Fatal("default changed")
			}
			cfg := types.ICMPSimulation{Enabled: true, MinMS: 12, MaxMS: 20}
			if err := e.SetICMPSimulation(cfg); err != nil {
				t.Fatal(err)
			}
			if peer, _ := e.routeOutboundPacket(simulationRequest(local, peerIP)); peer != pr {
				t.Fatal("ping to the gateway's own mesh IP must take the real path")
			}
			// Private addresses must use real pings even before a subnet is
			// advertised, when the default exit is the only matching route.
			subnet := netip.MustParseAddr(tt.subnet)
			subnetPing := simulationRequest(local, subnet)
			if peer, _ := e.routeOutboundPacket(subnetPing); peer != pr {
				t.Fatal("private destination through default exit simulated")
			}
			subnetRoute := routeEntry{prefix: netip.PrefixFrom(subnet, subnet.BitLen()-8).Masked(), peer: pr}
			e.mu.Lock()
			e.routeTable = []routeEntry{subnetRoute}
			e.mu.Unlock()
			if gateway, viaExit := e.lookupPeerByDstIP(subnet); gateway != pr || viaExit {
				t.Fatal("expected the approved subnet route")
			}
			if peer, _ := e.routeOutboundPacket(subnetPing); peer != pr {
				t.Fatal("routed subnet ping intercepted")
			}
			start := time.Now()
			if err := dev.InjectOutbound(req); err != nil {
				t.Fatal(err)
			}
			select {
			case raw := <-dev.ReceiveInbound():
				res, err := pktutil.Parse(raw)
				if err != nil || !res.IsEchoReply() || res.SrcIP != remote || res.DstIP != local || !bytes.Equal(res.Payload, []byte("payload")) || res.ICMPID != 111 || res.ICMPSeq != 42 {
					t.Fatalf("bad reply: %+v %v", res, err)
				}
				if elapsed := time.Since(start); elapsed < 12*time.Millisecond || elapsed > 250*time.Millisecond {
					t.Fatal(elapsed)
				}
			case <-time.After(time.Second):
				t.Fatal("no simulated response")
			}
			if pr.lastRTTMicros != 157000 {
				t.Fatal("changed real RTT")
			}
			if peer, _ := e.routeOutboundPacket(pktutil.BuildUDPPacket(local, remote, 123, 456, nil)); peer != pr {
				t.Fatal("UDP intercepted")
			}
			if peer, _ := e.routeOutboundPacket(simulationRequest(local.Next().Next(), remote)); peer != pr {
				t.Fatal("forwarded source intercepted")
			}
			// Revoke outbound access after the packet has already been accepted.
			cfg.MinMS, cfg.MaxMS = 50, 50
			if err := e.SetICMPSimulation(cfg); err != nil {
				t.Fatal(err)
			}
			e.routeOutboundPacket(req)
			e.pktFilter.SetRules([]types.FilterRule{{Action: types.FilterDrop}})
			select {
			case <-dev.ReceiveInbound():
				t.Fatal("ACL change ignored")
			case <-time.After(80 * time.Millisecond):
			}
			e.pktFilter.Reset()
			// An approved subnet can use public addresses and the same peer
			// as the default route. Cancel a pending reply and pass subsequent
			// requests through the real subnet path.
			e.routeOutboundPacket(req)
			e.mu.Lock()
			e.routeTable = []routeEntry{subnetRoute, {prefix: prefix, peer: pr}}
			e.mu.Unlock()
			if peer, _ := e.routeOutboundPacket(req); peer != pr {
				t.Fatal("public destination on a subnet route simulated")
			}
			select {
			case <-dev.ReceiveInbound():
				t.Fatal("reply survived switch from exit to subnet")
			case <-time.After(80 * time.Millisecond):
			}
			e.mu.Lock()
			e.routeTable = []routeEntry{subnetRoute}
			e.mu.Unlock()
			e.routeOutboundPacket(req)
			e.directBypass.Store(&compiledDirectBypass{exitActive: true, prefixes: []netip.Prefix{prefix}})
			select {
			case <-dev.ReceiveInbound():
				t.Fatal("reply survived a new direct bypass")
			case <-time.After(80 * time.Millisecond):
			}
			e.directBypass.Store(nil)
			// Invalidate an already scheduled reply, then test a new offline request.
			cfg.MinMS, cfg.MaxMS = 70, 70
			if err := e.SetICMPSimulation(cfg); err != nil {
				t.Fatal(err)
			}
			if peer, _ := e.routeOutboundPacket(req); peer != nil {
				t.Fatal("echo escaped into tunnel")
			}
			pr.mu.Lock()
			pr.meta.Online = false
			pr.mu.Unlock()
			if peer, _ := e.routeOutboundPacket(req); peer != nil {
				t.Fatal("offline peer forwarded")
			}
			select {
			case <-dev.ReceiveInbound():
				t.Fatal("offline peer answered")
			case <-time.After(100 * time.Millisecond):
			}
			pr.mu.Lock()
			pr.meta.Online = true
			pr.mu.Unlock()
			e.routeOutboundPacket(req)
			cfg.Enabled = false
			if err := e.SetICMPSimulation(cfg); err != nil {
				t.Fatal(err)
			}
			if peer, _ := e.routeOutboundPacket(req); peer != pr {
				t.Fatal("real path not restored")
			}
			select {
			case <-dev.ReceiveInbound():
				t.Fatal("stale reply after disabling")
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}
