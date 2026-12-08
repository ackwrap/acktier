package engine

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

func buildInternalDNSQuery(t *testing.T, id uint16, host string) []byte {
	t.Helper()
	fqdn := strings.TrimSuffix(host, ".") + "."
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		t.Fatalf("NewName(%q): %v", fqdn, err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func buildInternalDNSReplyA(query []byte, ip netip.Addr, ttl uint32) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		Authoritative:      true,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{
		Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl,
	}, dnsmessage.AResource{A: ip.As4()})
	return b.Finish()
}

// TestRestartWithBypassOptionsPreservesExitNoFallback verifies [P1] #1:
// starting a daemon with startup bypass overrides or updating bypass rules while
// stopped (!running) MUST NOT tear down an armed ExitNoFallback host guard when
// an exit session is pending auto-resume, while explicitly disarming ExitNoFallback
// or clearing the exit node ("none") while stopped DOES clear the kill-switch.
func TestRestartWithBypassOptionsPreservesExitNoFallback(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ServerURL = "https://center.example:8443"
		c.ExitNode = "exit-gw"
		c.BlockDirectBypass = true
		c.ExitNoFallback = true
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate startup bypass flags applied before Engine.New (via client.NewNode InitialExitOptions).
	reloaded, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyInitialExitOptionsToState(reloaded, ExitNodeOptions{
		KeepTarget:    true,
		Bypass:        []string{"1.2.4.8"},
		BypassDomains: []string{"*.baidu.com"},
		BypassDNS:     []string{"223.5.5.5"},
	}); err != nil {
		t.Fatalf("ApplyInitialExitOptionsToState: %v", err)
	}

	sysDev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-restart", tun.DefaultMTU)}
	eng, err := New(Options{State: reloaded, TUN: sysDev})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	eng.systemDNS = &failingSystemDNS{}

	// Also call ApplyExitNodeOptions directly while !running (e.g. LocalAPI update before autoUpLoop connects).
	if err := eng.ApplyExitNodeOptions(ExitNodeOptions{
		KeepTarget:    true,
		BypassDomains: []string{"baidu.com", "bilibili.com"},
	}); err != nil {
		t.Fatalf("ApplyExitNodeOptions while !running: %v", err)
	}

	sysDev.mu.Lock()
	planCount := len(sysDev.plans)
	clearCalls := sysDev.clearCalls
	sysDev.mu.Unlock()
	if planCount != 0 || clearCalls != 0 {
		t.Fatalf("expected ZERO system network clears while armed session awaits resume, got plans=%d clearCalls=%d",
			planCount, clearCalls)
	}

	status := eng.Status()
	if status.ExitNode != "exit-gw" || !status.BlockDirectBypass || !status.ExitNoFallback {
		t.Fatalf("expected strict guards preserved in Status, got %+v", status)
	}
	if !slices.Equal(status.ExitBypassDomains, []string{"baidu.com", "bilibili.com"}) {
		t.Fatalf("expected updated bypass domains, got %v", status.ExitBypassDomains)
	}

	// Case A: Explicitly disarming ExitNoFallback while !running MUST clear the host kill-switch.
	no := false
	if err := eng.ApplyExitNodeOptions(ExitNodeOptions{
		KeepTarget:     true,
		ExitNoFallback: &no,
	}); err != nil {
		t.Fatalf("disarm ExitNoFallback while !running: %v", err)
	}
	sysDev.mu.Lock()
	afterDisarmClears := sysDev.clearCalls
	afterDisarmPlans := append([]tun.RoutePlan(nil), sysDev.plans...)
	sysDev.mu.Unlock()
	if afterDisarmClears != 1 || len(afterDisarmPlans) != 1 || afterDisarmPlans[0].Exit || afterDisarmPlans[0].PreserveKillSwitch {
		t.Fatalf("expected disarm while !running to clear system network, got clears=%d plans=%+v",
			afterDisarmClears, afterDisarmPlans)
	}
	_ = eng.Close()

	// Case B: Explicitly clearing Target="none" while !running MUST also clear the host kill-switch.
	if err := reloaded.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ServerURL = "https://center.example:8443"
		c.ExitNode = "exit-gw"
		c.BlockDirectBypass = true
		c.ExitNoFallback = true
	}); err != nil {
		t.Fatal(err)
	}
	sysDev2 := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-restart2", tun.DefaultMTU)}
	eng2, err := New(Options{State: reloaded, TUN: sysDev2})
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()
	eng2.systemDNS = &failingSystemDNS{}

	if err := eng2.ApplyExitNodeOptions(ExitNodeOptions{Target: "none"}); err != nil {
		t.Fatalf("ApplyExitNodeOptions(none) while !running: %v", err)
	}
	sysDev2.mu.Lock()
	clearNoneCalls := sysDev2.clearCalls
	clearNonePlans := append([]tun.RoutePlan(nil), sysDev2.plans...)
	sysDev2.mu.Unlock()
	if clearNoneCalls != 1 || len(clearNonePlans) != 1 || clearNonePlans[0].Exit || clearNonePlans[0].PreserveKillSwitch {
		t.Fatalf("expected Target=none while !running to clear system network, got clears=%d plans=%+v",
			clearNoneCalls, clearNonePlans)
	}
}

// TestInFlightDirectDNSReplyAfterRuleRemovalDoesNotRestoreBypass verifies [P1] #2:
// an in-flight direct-bypass DNS query started before a domain rule is removed writes
// only to the retired generation's IP cache and never restores direct bypass on the
// active generation; traffic to that IP routes toward the Exit Node instead of directBypassGw.
func TestInFlightDirectDNSReplyAfterRuleRemovalDoesNotRestoreBypass(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ExitNode = "exit-gw"
		c.ExitBypassDomains = []string{"revoked.example.com"}
	}); err != nil {
		t.Fatal(err)
	}

	revokedIP := netip.MustParseAddr("198.51.100.88")
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	var directTCPDials atomic.Int32

	memTUN := tun.NewMemoryDevice("acktier-inflight", tun.DefaultMTU)
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	peerUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peerUDP.Close()

	eng, err := New(Options{
		State:   st,
		TUN:     memTUN,
		UDPConn: udpConn,
		DirectBypassDNSQuery: func(_ context.Context, query []byte) ([]byte, error) {
			startOnce.Do(func() { close(started) })
			<-release
			return buildInternalDNSReplyA(query, revokedIP, 300)
		},
		GatewayTCPDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			directTCPDials.Add(1)
			return nil, net.ErrClosed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	var exitKey types.PublicKey
	exitKey[0] = 0x42
	nm := testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{})
	nm.Peers[0].Endpoints = []types.Endpoint{{Addr: peerUDP.LocalAddr().String(), Proto: types.ProtoUDP}}

	eng.sessionMu.Lock()
	eng.mu.Lock()
	eng.running = true
	eng.mu.Unlock()
	eng.selector.SetAllowLoopback(true)
	if err := eng.applyNetMap(nm, true); err != nil {
		eng.sessionMu.Unlock()
		t.Fatalf("applyNetMap: %v", err)
	}
	eng.sessionMu.Unlock()

	// Seed a verified direct endpoint on exit-gw so outbound exit traffic dispatches over UDP to peerUDP.
	eng.selector.RecordRx(exitKey, types.Endpoint{Addr: peerUDP.LocalAddr().String(), Proto: types.ProtoUDP}, time.Millisecond)

	queryDone := make(chan error, 1)
	go func() {
		_, qErr := eng.resolveMagicDNS(context.Background(), buildInternalDNSQuery(t, 0x1234, "revoked.example.com"))
		queryDone <- qErr
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for direct-bypass DNS query to enter flight")
	}

	// Delete the domain rule while the DNS query is still in flight.
	if err := eng.ApplyExitNodeOptions(ExitNodeOptions{
		KeepTarget:    true,
		BypassDomains: []string{},
	}); err != nil {
		t.Fatalf("ApplyExitNodeOptions clear domains: %v", err)
	}

	close(release)
	if qErr := <-queryDone; qErr != nil {
		t.Fatalf("in-flight DNS query returned unexpected error: %v", qErr)
	}

	if eng.shouldDirectBypassExitIP(revokedIP) {
		t.Fatalf("revoked domain IP %s was cached into active generation after rule deletion", revokedIP)
	}

	// Send an outbound TCP SYN to 198.51.100.88:80 from Self.IPv4 and verify it dispatches
	// toward exit-gw (peerUDP receives handshake/encrypted traffic), NOT directBypassGw!
	syn := make([]byte, 40)
	syn[0] = 0x45
	syn[2], syn[3] = 0, 40
	syn[8] = 64
	syn[9] = pktutil.ProtoTCP
	s4, d4 := nm.Self.IPv4.As4(), revokedIP.As4()
	copy(syn[12:16], s4[:])
	copy(syn[16:20], d4[:])
	syn[20], syn[21] = byte(45678>>8), byte(45678&0xff)
	syn[22], syn[23] = 0, 80
	syn[32] = 5 << 4
	syn[33] = 0x02 // SYN
	syn[34], syn[35] = 0xff, 0xff

	_ = peerUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := memTUN.InjectOutbound(syn); err != nil {
		t.Fatalf("InjectOutbound SYN: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, readErr := peerUDP.ReadFrom(buf)
	if readErr != nil || n == 0 {
		t.Fatalf("expected TCP packet to %s:80 to route toward exit-gw over peer transport, err=%v", revokedIP, readErr)
	}
	if got := directTCPDials.Load(); got != 0 {
		t.Fatalf("expected 0 directBypassGw TCP dials for revoked IP, got %d", got)
	}
}

type hookSystemTUN struct {
	*recordingSystemTUN
	onSync func(tun.RoutePlan)
}

func (h *hookSystemTUN) SyncNetwork(plan tun.RoutePlan) error {
	err := h.recordingSystemTUN.SyncNetwork(plan)
	if h.onSync != nil {
		h.onSync(plan)
	}
	return err
}

// TestRoutePlanPropagatesStrictUnderlayRefresh verifies [P2] #5 (Engine side):
// when strict exit protection (BlockDirectBypass / ExitNoFallback) is active on
// macOS (or syncStrictUnderlayOnBypassIPForTest=true), learning a new direct-bypass
// domain IP synchronously refreshes system network RoutePlan.UnderlayPeers BEFORE
// resolveMagicDNS returns the DNS answer to the client.
func TestRoutePlanPropagatesStrictUnderlayRefresh(t *testing.T) {
	st, err := state.LoadOrCreate(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(c *state.ConfigState) {
		c.WantRunning = true
		c.ExitNode = "exit-gw"
		c.BlockDirectBypass = true
		c.ExitBypassDomains = []string{"custom.example"}
		c.ExitBypassDNS = []string{"9.9.9.9"}
	}); err != nil {
		t.Fatal(err)
	}

	learnedIP := netip.MustParseAddr("198.51.100.99")
	var mu sync.Mutex
	var events []string

	baseDev := &recordingSystemTUN{MemoryDevice: tun.NewMemoryDevice("acktier-strict-pf", tun.DefaultMTU)}
	sysDev := &hookSystemTUN{
		recordingSystemTUN: baseDev,
		onSync: func(plan tun.RoutePlan) {
			if slices.Contains(plan.UnderlayPeers, learnedIP) {
				mu.Lock()
				events = append(events, "underlay_synced")
				mu.Unlock()
			}
		},
	}

	eng, err := New(Options{
		State: st,
		TUN:   sysDev,
		DirectBypassDNSQuery: func(_ context.Context, query []byte) ([]byte, error) {
			mu.Lock()
			events = append(events, "dns_replied")
			mu.Unlock()
			return buildInternalDNSReplyA(query, learnedIP, 180)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	eng.systemDNS = &failingSystemDNS{}
	eng.syncStrictUnderlayOnBypassIPForTest = true
	// Clear unmanagedUnderlay set by DirectBypassDNSQuery/custom hooks? Note: DirectBypassDNSQuery
	// does NOT set unmanagedUnderlay, so system exit capture works with AckTier-managed underlay!
	eng.underlay.SetDiscoverFunc(func(context.Context, string) (*underlay.Snapshot, error) {
		return &underlay.Snapshot{
			Routes: []underlay.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Interface: 2}},
			DNS:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
		}, nil
	})
	if _, err := eng.underlay.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	eng.sessionMu.Lock()
	eng.mu.Lock()
	eng.running = true
	eng.mu.Unlock()
	if err := eng.applyNetMap(testExitNetMap(st.Get().NodeKey.Public(), types.Overlay{}), true); err != nil {
		eng.sessionMu.Unlock()
		t.Fatalf("applyNetMap: %v", err)
	}
	eng.sessionMu.Unlock()

	initPlan := lastRecordedPlan(t, baseDev)
	if !initPlan.BlockDirectBypass || !slices.Contains(initPlan.UnderlayPeers, netip.MustParseAddr("9.9.9.9")) {
		t.Fatalf("expected initial plan to have BlockDirectBypass and ExitBypassDNS in UnderlayPeers, got %+v", initPlan)
	}

	if _, err := eng.resolveMagicDNS(context.Background(), buildInternalDNSQuery(t, 0x55aa, "api.custom.example")); err != nil {
		t.Fatalf("resolveMagicDNS: %v", err)
	}
	mu.Lock()
	events = append(events, "resolve_returned")
	gotOrder := slices.Clone(events)
	mu.Unlock()

	wantOrder := []string{"dns_replied", "underlay_synced", "resolve_returned"}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("strict underlay refresh ordering = %v, want %v (must update pf UnderlayPeers BEFORE returning DNS reply)",
			gotOrder, wantOrder)
	}
	finalPlan := lastRecordedPlan(t, baseDev)
	if !slices.Contains(finalPlan.UnderlayPeers, learnedIP) {
		t.Fatalf("final RoutePlan.UnderlayPeers %v missing learned IP %s", finalPlan.UnderlayPeers, learnedIP)
	}
}
