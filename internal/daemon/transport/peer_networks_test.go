package transport

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestPrivatePeerNeedsConnectedLAN(t *testing.T) {
	s := NewSelector()
	s.networks = &peerNetworks{
		self: map[netip.Addr]bool{netip.MustParseAddr("10.8.1.1"): true},
		connected: map[netip.Prefix]bool{
			netip.MustParsePrefix("10.8.0.0/16"): true,
			netip.MustParsePrefix("10.8.4.0/24"): false,
			netip.MustParsePrefix("fd24::/64"):   true,
		},
	}
	key := types.PublicKey{1}
	for addr, want := range map[string]bool{
		"192.168.3.157:443": false, "172.17.0.1:443": false, "10.8.1.1:443": false,
		"10.8.4.2:443": false, "[::ffff:10.8.1.2]:443": true,
		"[fd24::2]:443": true, "[fd25::2]:443": false, "192.0.2.1:443": true,
	} {
		for _, proto := range types.PeerTransports() {
			ep := types.Endpoint{Addr: addr, Proto: proto}
			if _, ok := s.SanitizeEndpoint(ep); ok != want {
				t.Fatalf("%+v allowed=%t", ep, ok)
			}
			if ok := s.BeginProbe(key, ep, 9, false); ok != want {
				t.Fatalf("probe %+v allowed=%t", ep, ok)
			}
		}
	}
	for _, name := range []string{"docker0", "br-abcdef012345", "veth83a", "cni0", "virbr0", "wg0", "tailscale0", "acktier0"} {
		if peerLANInterface(name, "acktier0", net.FlagUp) {
			t.Errorf("eligible virtual interface %s", name)
		}
	}
	for _, name := range []string{"eth0", "br-lan", "wlan0"} {
		if !peerLANInterface(name, "acktier0", net.FlagUp) {
			t.Errorf("excluded LAN interface %s", name)
		}
	}
}

func TestRoamingMapRetainsNewlyVerifiedEndpoint(t *testing.T) {
	s := NewSelector()
	key := types.PublicKey{1}
	old := types.Endpoint{Proto: types.ProtoUDP, Addr: "198.51.100.20:51820"}
	next := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.20:60123"}
	s.SyncCandidates(key, []types.Endpoint{old})
	s.RecordRx(key, old, time.Millisecond)
	s.SyncCandidates(key, nil)
	if ep, _, ok := s.BestEndpoint(key); !ok || ep != old {
		t.Fatalf("empty control snapshot removed live path: %+v %v", ep, ok)
	}
	s.RecordRx(key, next, time.Millisecond)
	s.SyncCandidates(key, []types.Endpoint{next})
	if ep, _, ok := s.BestEndpoint(key); !ok || ep != next {
		t.Fatalf("map discarded verified roaming endpoint: %+v %v", ep, ok)
	}
	if _, ok := s.EndpointQuality(key, old); ok {
		t.Fatal("withdrawn path retained")
	}
}

func TestPrivateRouteMustNotUseDefaultOrGateway(t *testing.T) {
	p := peerNetworks{lanInterfaces: map[int]bool{1: true}}
	ip := netip.MustParseAddr("10.8.1.4")
	lan := underlay.Route{Prefix: netip.MustParsePrefix("10.8.1.0/24"), Interface: 1}
	fallback := underlay.Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 1}
	host := underlay.Route{Prefix: netip.PrefixFrom(ip, 32), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: 1}
	for _, tc := range []struct {
		routes []underlay.Route
		want   bool
	}{
		{[]underlay.Route{fallback}, false}, {[]underlay.Route{host, lan, fallback}, false},
		{[]underlay.Route{lan, fallback}, true}, {[]underlay.Route{{Prefix: lan.Prefix, Interface: 2}}, false},
	} {
		if got := p.connectedRoute(ip, &underlay.Snapshot{Routes: tc.routes}); got != tc.want {
			t.Errorf("routes %v: %t", tc.routes, got)
		}
	}
}
