package engine

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// startRFC5389OnlySTUNServer starts a UDP server that ONLY speaks standard
// RFC 5389 STUN (ignoring AckTier native 0x07 NATProbe packets) and replies
// with a caller-specified mapped address (or the caller's actual UDP addr if
// override is invalid).
func startRFC5389OnlySTUNServer(t *testing.T, override netip.AddrPort) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake RFC 5389 STUN: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var hits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			txID, ok := protocol.DecodeSTUNBindingRequest(buf[:n])
			if !ok {
				continue // Strictly ignore non-RFC-5389 packets (including AckTier native NATProbe).
			}
			hits.Add(1)
			mapped := override
			if !mapped.IsValid() {
				if ua, ok := raddr.(*net.UDPAddr); ok {
					mapped = ua.AddrPort()
				}
			}
			if resp := protocol.EncodeSTUNBindingResponse(txID, mapped); len(resp) > 0 {
				_, _ = conn.WriteTo(resp, raddr)
			}
		}
	}()
	return conn.LocalAddr().String(), &hits
}

func newSTUNTestEngine(t *testing.T, enablePublicFallback bool, publicServers []string) (*Engine, net.PacketConn) {
	return newSTUNTestEngineOn(t, enablePublicFallback, publicServers, "udp4", "127.0.0.1:0")
}

func newSTUNTestEngineOn(t *testing.T, enablePublicFallback bool, publicServers []string, network, address string) (*Engine, net.PacketConn) {
	t.Helper()
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := net.ListenPacket(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })

	eng, err := New(Options{
		State:                    st,
		TUN:                      tun.NewMemoryDevice("acktier-stun-test", tun.DefaultMTU),
		UDPConn:                  udpConn,
		EnablePublicSTUNFallback: enablePublicFallback,
		PublicSTUNServers:        publicServers,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	eng.mu.Lock()
	eng.running = true
	eng.mu.Unlock()
	lease := time.Now().Add(time.Hour)
	eng.controlUntil.Store(&lease)
	return eng, udpConn
}

func TestStandardSTUNIPv6OnlySocketResolvesHostname(t *testing.T) {
	srv, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.LocalAddr().String())
	var host string
	for _, name := range []string{"localhost", "ip6-localhost"} {
		addrs, _ := net.DefaultResolver.LookupNetIP(t.Context(), "ip6", name)
		if len(addrs) == 1 && addrs[0] == netip.IPv6Loopback() {
			host = name
			break
		}
	}
	if host == "" {
		t.Skip("no local hostname resolves to ::1")
	}
	go relay.ServeSTUNLoop(srv)
	eng, local := newSTUNTestEngineOn(t, true, []string{net.JoinHostPort(host, port)}, "udp6", "[::1]:0")
	eng.sendSTUNProbes(context.Background(), false)
	waitForSTUNWAN(t, eng, local.LocalAddr().String(), nat.KindUnknown)
}

func TestSTUNDualStackBindingPrefersIPv4(t *testing.T) {
	stun, _ := startRFC5389OnlySTUNServer(t, netip.MustParseAddrPort("198.51.100.42:51000"))
	_, port, _ := net.SplitHostPort(stun)
	eng, _ := newSTUNTestEngineOn(t, false, nil, "udp", ":0")
	if v4, v6 := eng.hub.ListenerFamilies(types.ProtoUDP); !v4 || !v6 {
		t.Skip("requires a dual-stack socket")
	}
	addrs, err := eng.underlay.LookupNetIP(t.Context(), "ip", "localhost")
	if err != nil || !slices.Contains(addrs, netip.IPv6Loopback()) || !slices.ContainsFunc(addrs, func(ip netip.Addr) bool { return ip.Unmap().Is4() }) {
		t.Skipf("localhost is not dual-stack: %v (%v)", addrs, err)
	}
	host := net.JoinHostPort("localhost", port)
	eng.natDetector.SetSTUNServers(host, "")
	eng.sendSTUNProbes(t.Context(), false)
	waitForSTUNWAN(t, eng, "198.51.100.42:51000", nat.KindUnknown)
}

func TestSTUNBindingHostnameLookupFamilies(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		name             string
		socket4, socket6 bool
		hasA, canSend4   bool
		want             netip.Addr
		queries          []string
	}{
		{"dual-stack", true, true, true, true, v4, []string{"ip4"}},
		{"AAAA-only server", true, true, false, true, v6, []string{"ip4", "ip6"}},
		{"no IPv4 route", true, true, true, false, v6, []string{"ip4", "ip6"}},
		{"IPv6-only socket", false, true, true, false, v6, []string{"ip6"}},
		{"IPv4-only socket without A", true, false, false, true, netip.Addr{}, []string{"ip4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries []string
			lookup := func(_ context.Context, network, _ string) ([]netip.Addr, error) {
				queries = append(queries, network)
				switch network {
				case "ip6":
					return []netip.Addr{v6}, nil
				case "ip4":
					if tc.hasA {
						return []netip.Addr{v4}, nil
					}
				}
				return nil, &net.DNSError{IsNotFound: true}
			}
			var ip netip.Addr
			ok := trySTUNBinding(t.Context(), "stun.test:3478", tc.socket4, tc.socket6, lookup, func(addr netip.AddrPort) bool {
				if addr.Addr().Is4() && !tc.canSend4 {
					return false
				}
				ip = addr.Addr()
				return true
			})
			if ok != tc.want.IsValid() || ip != tc.want || !slices.Equal(queries, tc.queries) {
				t.Fatalf("selected %v via %v; want %v via %v", ip, queries, tc.want, tc.queries)
			}
		})
	}
}

func TestSTUNFailedWritesLeaveNoPendingProbes(t *testing.T) {
	eng, conn := newSTUNTestEngine(t, false, nil)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort("127.0.0.1:3478")
	target := nat.STUNTarget{Address: addr.String(), Protocol: nat.STUNProtoNative}
	if eng.sendSTUNBinding(t.Context(), target, addr, true) {
		t.Fatal("reported a successful write on a closed socket")
	}
	eng.stunMu.Lock()
	defer eng.stunMu.Unlock()
	if len(eng.pendingStandardSTUN) != 0 || len(eng.pendingSTUN) != 0 {
		t.Fatalf("failed writes left pending STUN probes: standard=%d native=%d", len(eng.pendingStandardSTUN), len(eng.pendingSTUN))
	}
}

func waitForSTUNWAN(t *testing.T, eng *Engine, wantAddr string, wantKind nat.Kind) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		kind, _, wan, _ := eng.natDetector.Snapshot()
		if wan == wantAddr && (wantKind == nat.KindUnknown || kind == wantKind) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	kind, step, wan, rttMs := eng.natDetector.Snapshot()
	t.Fatalf("timed out waiting for WAN=%q kind=%s; got kind=%s step=%d wan=%q rtt=%.1fms",
		wantAddr, wantKind, kind, step, wan, rttMs)
}

func TestEnginePublicStandardSTUNFallbackWithoutCenterSTUN(t *testing.T) {
	// Simulates a user whose Center runs behind Cloudflare Tunnel (-stun= -stun-alt=)
	// and automatically falls back to standard RFC 5389 public STUN servers.
	mapped := netip.MustParseAddrPort("198.51.100.42:51820")
	stun1, hits1 := startRFC5389OnlySTUNServer(t, mapped)
	stun2, hits2 := startRFC5389OnlySTUNServer(t, mapped)

	eng, _ := newSTUNTestEngine(t, true, []string{stun1, stun2})
	// Center advertises no STUN servers.
	eng.natDetector.SetSTUNServers("", "")
	eng.sendSTUNProbes(context.Background(), false)

	waitForSTUNWAN(t, eng, mapped.String(), nat.KindCone)
	if hits1.Load() == 0 || hits2.Load() == 0 {
		t.Fatalf("expected both RFC 5389 fallback STUN servers to be queried, got hits=(%d, %d)", hits1.Load(), hits2.Load())
	}
}

func TestEngineCenterConfiguredExternalRFC5389STUN(t *testing.T) {
	// Simulates an admin configuring third-party RFC 5389 STUN addresses directly
	// on Center, plus symmetric NAT port-step classification (+4).
	mapped1 := netip.MustParseAddrPort("203.0.113.10:40000")
	mapped2 := netip.MustParseAddrPort("203.0.113.10:40004")
	stun1, _ := startRFC5389OnlySTUNServer(t, mapped1)
	stun2, _ := startRFC5389OnlySTUNServer(t, mapped2)

	eng, _ := newSTUNTestEngine(t, false, nil)
	eng.natDetector.SetSTUNServers(stun1, stun2)
	eng.sendSTUNProbes(context.Background(), false)

	waitForSTUNWAN(t, eng, mapped1.String(), nat.KindSymmetric)
	_, step, _, _ := eng.natDetector.Snapshot()
	if step != 4 {
		t.Fatalf("expected symmetric port step +4, got %d", step)
	}
}

func TestNetCheckRefreshesPublicBindingWithinTTL(t *testing.T) {
	mapped := netip.MustParseAddrPort("198.51.100.7:42000")
	stun, hits := startRFC5389OnlySTUNServer(t, mapped)
	eng, _ := newSTUNTestEngine(t, true, []string{stun})
	d := eng.natDetector
	target := d.STUNTargets()[0]
	d.RecordSTUNProbeSent(target, time.Now().Add(-time.Minute))
	d.RecordObservation(target, netip.MustParseAddrPort(stun), netip.MustParseAddrPort("198.51.100.7:41900"), time.Millisecond, nil, 0)
	eng.sendSTUNProbes(t.Context(), false)
	rep := eng.NetCheck(t.Context())
	if hits.Load() != 1 || rep.NAT.PublicUDPAddr != mapped.String() {
		t.Fatalf("manual refresh: requests=%d WAN=%q, want one request and %q", hits.Load(), rep.NAT.PublicUDPAddr, mapped)
	}
	eng.NetCheck(t.Context())
	if got := hits.Load(); got != 1 {
		t.Fatalf("repeated NetCheck ignored minimum retry interval: %d requests", got)
	}
}

func TestEngineSelfHostedAckTierSTUNRemainsCompatible(t *testing.T) {
	// Verifies self-hosted acktier-server STUN (ServeSTUNLoop) continues working
	// via native NATProbe without breaking existing deployments.
	srvConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvConn.Close() })
	go relay.ServeSTUNLoop(srvConn)

	eng, udpConn := newSTUNTestEngine(t, false, nil)
	eng.natDetector.SetSTUNServers(srvConn.LocalAddr().String(), "")
	eng.sendSTUNProbes(context.Background(), false)

	waitForSTUNWAN(t, eng, udpConn.LocalAddr().String(), nat.KindUnknown)
	if !eng.natDetector.HasFreshNativeObservation(time.Now()) {
		t.Fatal("expected self-hosted acktier-server to establish fresh native NATProbe observation")
	}
}

func TestParseObservedPeerAddrAndZeroSTUNReflection(t *testing.T) {
	ap, ok := parseObservedPeerAddr("203.0.113.55:41641|7|1024|12")
	if !ok || ap != netip.MustParseAddrPort("203.0.113.55:41641") {
		t.Fatalf("parseObservedPeerAddr with suffix failed: ok=%v ap=%v", ok, ap)
	}
	if _, ok := parseObservedPeerAddr("not-an-addr|1|2"); ok {
		t.Fatal("expected invalid observation to be rejected")
	}

	eng, _ := newSTUNTestEngine(t, true, nil)
	// Two public peers reflecting the same mapped port -> Cone NAT without any STUN!
	eng.natDetector.RecordPeerObservation(
		netip.MustParseAddrPort("198.51.100.1:41641"),
		netip.MustParseAddrPort("203.0.113.55:41641"),
		nil, 41641,
	)
	eng.natDetector.RecordPeerObservation(
		netip.MustParseAddrPort("198.51.100.2:41641"),
		netip.MustParseAddrPort("203.0.113.55:41641"),
		nil, 41641,
	)
	kind, _, wan, _ := eng.natDetector.Snapshot()
	if kind != nat.KindCone || wan != "203.0.113.55:41641" {
		t.Fatalf("expected peer-reflected Cone NAT 203.0.113.55:41641, got kind=%s wan=%q", kind, wan)
	}
}
