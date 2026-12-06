package engine

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/pkg/protocol"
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
	eng.sendSTUNProbes(context.Background())
	waitForSTUNWAN(t, eng, local.LocalAddr().String(), nat.KindUnknown)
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
	eng.sendSTUNProbes(context.Background())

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
	eng.sendSTUNProbes(context.Background())

	waitForSTUNWAN(t, eng, mapped1.String(), nat.KindSymmetric)
	_, step, _, _ := eng.natDetector.Snapshot()
	if step != 4 {
		t.Fatalf("expected symmetric port step +4, got %d", step)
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
	eng.sendSTUNProbes(context.Background())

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
