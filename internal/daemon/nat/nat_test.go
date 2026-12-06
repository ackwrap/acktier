package nat_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestNATDetectorClassificationAndPortPrediction(t *testing.T) {
	localIPs := []netip.Addr{netip.MustParseAddr("192.168.1.50")}

	// 1. Cone NAT: same external port across primary and alt STUN servers
	primary := netip.MustParseAddrPort("203.0.113.1:3478")
	alternate := netip.MustParseAddrPort("203.0.113.1:3479")
	dCone := nat.NewDetector()
	dCone.SetSTUNServers(primary.String(), alternate.String())
	targets := dCone.STUNTargets()
	dCone.RecordObservation(targets[0], primary, netip.MustParseAddrPort("198.51.100.77:54321"), 12*time.Millisecond, localIPs, 51820)
	if got := dCone.Report(); got.Type != "unconfirmed" || got.Mapping != types.NATMappingSingleEndpoint {
		t.Fatalf("one reply cannot establish a NAT type: %+v", got)
	}
	dCone.RecordObservation(targets[1], alternate, netip.MustParseAddrPort("198.51.100.77:54321"), 11*time.Millisecond, localIPs, 51820)
	kind, step, pub, _ := dCone.Snapshot()
	if kind != nat.KindCone || step != 0 || pub != "198.51.100.77:54321" {
		t.Fatalf("expected Cone NAT, got kind=%s step=%d pub=%s", kind, step, pub)
	}

	// 2. Symmetric NAT: port increments by +2 on alt STUN server
	dSym := nat.NewDetector()
	dSym.SetSTUNServers(primary.String(), alternate.String())
	targets = dSym.STUNTargets()
	dSym.RecordObservation(targets[0], primary, netip.MustParseAddrPort("198.51.100.88:41000"), 15*time.Millisecond, localIPs, 51820)
	dSym.RecordObservation(targets[1], alternate, netip.MustParseAddrPort("198.51.100.88:41002"), 15*time.Millisecond, localIPs, 51820)
	kindSym, stepSym, _, _ := dSym.Snapshot()
	if kindSym != nat.KindSymmetric || stepSym != 2 {
		t.Fatalf("expected Symmetric NAT with step=+2, got kind=%s step=%d", kindSym, stepSym)
	}

	// Verify adjacent port prediction includes 41002, 41004, 41006...
	punchTargets := nat.BuildUDPPunchTargets([]types.Endpoint{
		{Proto: types.ProtoUDP, Addr: "198.51.100.88:41000"},
	}, kindSym, stepSym)
	if len(punchTargets) < 5 {
		t.Fatalf("expected predicted ports for Symmetric NAT, got %v", punchTargets)
	}
	found41004 := false
	for _, addr := range punchTargets {
		if addr == "198.51.100.88:41004" {
			found41004 = true
		}
	}
	if !found41004 {
		t.Fatalf("expected predicted port 198.51.100.88:41004 in %v", punchTargets)
	}

	// 3. Open Public IP: observed STUN IP matches local interface IP
	dPub := nat.NewDetector()
	dPub.SetSTUNServers(primary.String(), alternate.String())
	stale := dPub.STUNTargets()[0]
	dPub.ResetObservations()
	dPub.RecordObservation(stale, primary, netip.MustParseAddrPort("192.168.1.50:51820"), 2*time.Millisecond, localIPs, 51820)
	if _, _, endpoint, _ := dPub.Snapshot(); endpoint != "" {
		t.Fatalf("pre-roam reply restored a stale endpoint: %s", endpoint)
	}
	dPub.RecordObservation(dPub.STUNTargets()[0], primary, netip.MustParseAddrPort("192.168.1.50:51820"), 2*time.Millisecond, localIPs, 51820)
	kindPub, _, _, _ := dPub.Snapshot()
	if kindPub != nat.KindPublic {
		t.Fatalf("expected open-public, got %s", kindPub)
	}
}

func TestDetectorSelfHostedFailoverAndRecovery(t *testing.T) {
	localIPs := []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	selfPrimary := "203.0.113.1:3478"
	selfAlt := "203.0.113.1:3479"
	customPublic := []string{
		"stun.alpha.example:3478",
		"stun.beta.example:3478",
		"stun.gamma.example:3478",
	}

	// Default detector has public fallback disabled.
	dDefault := nat.NewDetector()
	if targets := dDefault.STUNTargets(); targets[0].Address != "" || targets[1].Address != "" {
		t.Fatalf("expected empty targets when fallback disabled, got %+v", targets)
	}
	if dDefault.ShouldProbePublicSTUN(time.Now()) {
		t.Fatal("expected ShouldProbePublicSTUN=false when disabled")
	}

	d := nat.NewDetector()
	d.SetSTUNServers(selfPrimary, selfAlt)
	d.SetPublicSTUNFallback(true, []byte("failover-node"), customPublic)

	now := time.Now()
	targets := d.ShouldProbeTargets(now)
	if targets[0].Address != selfPrimary || targets[0].Protocol != nat.STUNProtoNative || targets[0].Public {
		t.Fatalf("expected native self-hosted primary target, got %+v", targets[0])
	}
	if targets[1].Address != selfAlt || targets[1].Protocol != nat.STUNProtoNative || targets[1].Public {
		t.Fatalf("expected native self-hosted alt target, got %+v", targets[1])
	}

	// 2 consecutive misses keep self-hosted active.
	for i := range 2 {
		sendAt := now.Add(time.Duration(i*15) * time.Second)
		d.RecordSTUNProbeSent(targets[0], sendAt)
		d.RecordSTUNProbeSent(targets[1], sendAt)
		d.RecordSTUNProbeTimeout(targets[0], sendAt, sendAt.Add(5*time.Second))
		standard := targets[0]
		standard.Protocol = nat.STUNProtoRFC5389
		d.RecordSTUNProbeTimeout(standard, sendAt, sendAt.Add(5*time.Second))
		d.RecordSTUNProbeTimeout(targets[1], sendAt, sendAt.Add(5*time.Second))
		stillSelf := d.STUNTargets()
		if stillSelf[0].Address != selfPrimary || stillSelf[0].Public {
			t.Fatalf("expected self-hosted to remain active after %d misses, got %+v", i+1, stillSelf)
		}
	}

	// 3rd consecutive miss fails over seamlessly to the public RFC 5389 pool.
	miss3At := now.Add(30 * time.Second)
	d.RecordSTUNProbeSent(targets[0], miss3At)
	d.RecordSTUNProbeTimeout(targets[0], miss3At, miss3At.Add(5*time.Second))

	pubTargets := d.STUNTargets()
	if !pubTargets[0].Public || pubTargets[0].Protocol != nat.STUNProtoRFC5389 || pubTargets[0].Address == "" {
		t.Fatalf("expected public RFC5389 primary after 3 misses, got %+v", pubTargets[0])
	}
	if !pubTargets[1].Public || pubTargets[1].Protocol != nat.STUNProtoRFC5389 || pubTargets[1].Address == "" {
		t.Fatalf("expected public RFC5389 alt after 3 misses, got %+v", pubTargets[1])
	}

	// ShouldProbeTargets returns public targets before 2m recovery interval.
	probeAt := miss3At.Add(15 * time.Second)
	scheduled := d.ShouldProbeTargets(probeAt)
	if !scheduled[0].Public || scheduled[0].Protocol != nat.STUNProtoRFC5389 {
		t.Fatalf("expected public targets from ShouldProbeTargets, got %+v", scheduled)
	}
	d.RecordSTUNProbeSent(scheduled[0], probeAt)
	d.RecordSTUNProbeSent(scheduled[1], probeAt)

	// Public STUN replies populate WAN mapping and classify Cone NAT.
	d.RecordObservation(scheduled[0], netip.MustParseAddrPort("198.51.100.10:3478"), netip.MustParseAddrPort("198.51.100.77:54321"), 20*time.Millisecond, localIPs, 51820)
	d.RecordObservation(scheduled[1], netip.MustParseAddrPort("198.51.100.20:3478"), netip.MustParseAddrPort("198.51.100.77:54321"), 22*time.Millisecond, localIPs, 51820)
	kind, _, pub, _ := d.Snapshot()
	if kind != nat.KindCone || pub != "198.51.100.77:54321" {
		t.Fatalf("expected Cone NAT from public pool, got kind=%s pub=%s", kind, pub)
	}

	// Within 2m recovery interval, fresh public observation suppresses further probes.
	if quiet := d.ShouldProbeTargets(miss3At.Add(90 * time.Second)); quiet[0].Address != "" || quiet[1].Address != "" {
		t.Fatalf("expected quiet window while public observation is fresh, got %+v", quiet)
	}

	// At +2m since last self-hosted probe, ShouldProbeTargets schedules a self-hosted recovery probe.
	recoveryAt := miss3At.Add(2 * time.Minute)
	recoveryTargets := d.ShouldProbeTargets(recoveryAt)
	if recoveryTargets[0].Address != selfPrimary || recoveryTargets[0].Public || recoveryTargets[0].Protocol != nat.STUNProtoNative {
		t.Fatalf("expected self-hosted recovery probe at +2m, got %+v", recoveryTargets)
	}

	// Self-hosted replies -> detector recovers cleanly back to self-hosted STUN.
	d.RecordSTUNProbeSent(recoveryTargets[0], recoveryAt)
	d.RecordObservation(recoveryTargets[0], netip.MustParseAddrPort(selfPrimary), netip.MustParseAddrPort("198.51.100.77:54321"), 8*time.Millisecond, localIPs, 51820)
	recovered := d.STUNTargets()
	if recovered[0].Address != selfPrimary || recovered[0].Public || recovered[0].Protocol != nat.STUNProtoNative {
		t.Fatalf("expected recovery back to self-hosted STUN, got %+v", recovered)
	}
}

func TestDetectorPublicSTUNPoliteCadence(t *testing.T) {
	localIPs := []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	d := nat.NewDetector()
	d.SetPublicSTUNFallback(true, []byte("polite-node"), nil)

	// Cold start with no self-hosted STUN immediately permits public STUN probing.
	now := time.Now()
	if !d.ShouldProbePublicSTUN(now) {
		t.Fatal("expected cold-start ShouldProbePublicSTUN=true")
	}
	targets := d.ShouldProbeTargets(now)
	if !targets[0].Public || targets[0].Protocol != nat.STUNProtoRFC5389 || targets[0].Address == "" {
		t.Fatalf("expected public targets on cold start, got %+v", targets)
	}

	// Immediately after sending a probe, min retry (15s) suppresses spam.
	d.RecordSTUNProbeSent(targets[0], now)
	if d.ShouldProbePublicSTUN(now.Add(10 * time.Second)) {
		t.Fatal("expected min retry 15s to suppress probe at +10s")
	}
	if suppressed := d.ShouldProbeTargets(now.Add(10 * time.Second)); suppressed[0].Address != "" {
		t.Fatalf("expected empty targets at +10s, got %+v", suppressed)
	}
	if !d.ShouldProbePublicSTUN(now.Add(15 * time.Second)) {
		t.Fatal("expected retry allowed at +15s when still no observation")
	}

	// Once a valid observation is recorded, steady-state TTL (5m + [0, 90s]) holds.
	d.RecordObservation(targets[0], netip.MustParseAddrPort("198.51.100.10:3478"), netip.MustParseAddrPort("198.51.100.99:55000"), 18*time.Millisecond, localIPs, 51820)
	if d.ShouldProbePublicSTUN(now.Add(4 * time.Minute)) {
		t.Fatal("expected public STUN probe suppressed at +4m (< 5m TTL)")
	}
	if quiet := d.ShouldProbeTargets(now.Add(4 * time.Minute)); quiet[0].Address != "" {
		t.Fatalf("expected empty targets at +4m, got %+v", quiet)
	}
	if !d.ShouldProbePublicSTUN(now.Add(7 * time.Minute)) {
		t.Fatal("expected public STUN probe allowed at +7m (> 5m + 90s max jitter)")
	}

	// ResetObservations (network change) immediately allows probing again.
	d.RecordSTUNProbeSent(targets[0], now.Add(7*time.Minute))
	d.ResetObservations()
	if !d.ShouldProbePublicSTUN(now.Add(7*time.Minute + time.Second)) {
		t.Fatal("expected ResetObservations to immediately allow cold-start probe")
	}

	// Active self-hosted STUN is always probed without 5m public throttling.
	dSelf := nat.NewDetector()
	dSelf.SetSTUNServers("203.0.113.1:3478", "203.0.113.1:3479")
	dSelf.SetPublicSTUNFallback(true, []byte("polite-node"), nil)
	st := dSelf.ShouldProbeTargets(now)
	dSelf.RecordObservation(st[0], netip.MustParseAddrPort("203.0.113.1:3478"), netip.MustParseAddrPort("198.51.100.99:55000"), 5*time.Millisecond, localIPs, 51820)
	if next := dSelf.ShouldProbeTargets(now.Add(15 * time.Second)); next[0].Address != "203.0.113.1:3478" || next[0].Public {
		t.Fatalf("expected active self-hosted STUN to remain probeable at +15s, got %+v", next)
	}
}

func TestDetectorPeerReflectedObservation(t *testing.T) {
	localIPs := []netip.Addr{netip.MustParseAddr("192.168.1.50")}
	d := nat.NewDetector()
	d.SetPublicSTUNFallback(true, []byte("peer-node"), nil)

	// Reject non-public peer sources (LAN, loopback, link-local, CGNAT, ULA, multicast, zero port).
	badPeers := []netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:51820"),
		netip.MustParseAddrPort("[::1]:51820"),
		netip.MustParseAddrPort("192.168.1.10:51820"),
		netip.MustParseAddrPort("10.0.0.5:51820"),
		netip.MustParseAddrPort("172.16.5.4:51820"),
		netip.MustParseAddrPort("100.64.0.10:51820"),
		netip.MustParseAddrPort("169.254.1.2:51820"),
		netip.MustParseAddrPort("[fe80::1]:51820"),
		netip.MustParseAddrPort("[fd00::1]:51820"),
		netip.MustParseAddrPort("224.0.0.1:51820"),
		netip.MustParseAddrPort("203.0.113.10:0"),
	}
	for _, peer := range badPeers {
		d.RecordPeerObservation(peer, netip.MustParseAddrPort("198.51.100.77:54321"), localIPs, 51820)
	}
	// Reject non-public observedLocal when not on a local interface.
	d.RecordPeerObservation(netip.MustParseAddrPort("203.0.113.10:51820"), netip.MustParseAddrPort("10.20.30.40:54321"), localIPs, 51820)
	if kind, _, pub, _ := d.Snapshot(); kind != nat.KindUnknown || pub != "" {
		t.Fatalf("expected invalid/private peer observations ignored, got kind=%s pub=%s", kind, pub)
	}

	// Two distinct public peers reporting identical mapped endpoint -> KindCone.
	d.RecordPeerObservation(netip.MustParseAddrPort("203.0.113.10:51820"), netip.MustParseAddrPort("198.51.100.77:54321"), localIPs, 51820)
	d.RecordPeerObservation(netip.MustParseAddrPort("203.0.113.20:51820"), netip.MustParseAddrPort("198.51.100.77:54321"), localIPs, 51820)
	kind, step, pub, _ := d.Snapshot()
	if kind != nat.KindCone || step != 0 || pub != "198.51.100.77:54321" {
		t.Fatalf("expected Cone NAT from two public peers, got kind=%s step=%d pub=%s", kind, step, pub)
	}

	// Fresh peer reflection suppresses unnecessary public STUN probes.
	now := time.Now()
	if d.ShouldProbePublicSTUN(now) {
		t.Fatal("expected fresh peer observation to suppress public STUN probe")
	}
	if targets := d.ShouldProbeTargets(now); targets[0].Address != "" {
		t.Fatalf("expected no public STUN targets when peer observation is fresh, got %+v", targets)
	}

	// Two distinct public peers reporting different ports -> KindSymmetric + PortStep.
	dSym := nat.NewDetector()
	dSym.RecordPeerObservation(netip.MustParseAddrPort("203.0.113.10:51820"), netip.MustParseAddrPort("198.51.100.88:42000"), localIPs, 51820)
	dSym.RecordPeerObservation(netip.MustParseAddrPort("203.0.113.20:51820"), netip.MustParseAddrPort("198.51.100.88:42003"), localIPs, 51820)
	kindSym, stepSym, _, _ := dSym.Snapshot()
	if kindSym != nat.KindSymmetric || stepSym != 3 {
		t.Fatalf("expected Symmetric NAT with step=+3 from public peers, got kind=%s step=%d", kindSym, stepSym)
	}

	// Peer reflection must not clobber a fresher native STUN primary observation.
	dNative := nat.NewDetector()
	dNative.SetSTUNServers("203.0.113.1:3478", "203.0.113.1:3479")
	nt := dNative.STUNTargets()
	dNative.RecordObservation(nt[0], netip.MustParseAddrPort("203.0.113.1:3478"), netip.MustParseAddrPort("198.51.100.55:50000"), 5*time.Millisecond, localIPs, 51820)
	dNative.RecordPeerObservation(netip.MustParseAddrPort("203.0.113.99:51820"), netip.MustParseAddrPort("198.51.100.55:50004"), localIPs, 51820)
	_, _, nativePub, _ := dNative.Snapshot()
	if nativePub != "198.51.100.55:50000" {
		t.Fatalf("expected fresh native STUN primary preserved, got %s", nativePub)
	}
}

func TestDetectorPublicPoolChangeRejectsLateReplies(t *testing.T) {
	d := nat.NewDetector()
	d.SetPublicSTUNFallback(true, nil, []string{"first:3478", "second:3478"})
	now := time.Now()
	alt := d.ShouldProbeTargets(now)[1]
	server := netip.MustParseAddrPort("203.0.113.1:3478")
	mapped := netip.MustParseAddrPort("198.51.100.1:40000")
	d.RecordObservation(alt, server, mapped, time.Millisecond, nil, 0)
	if _, _, wan, _ := d.Snapshot(); wan != mapped.String() {
		t.Fatalf("alternate-only WAN missing: %q", wan)
	}
	if s := d.FullSummary("", ""); s.PublicUDPAddr != mapped.String() || s.AltPublicUDPAddr != "" {
		t.Fatalf("incorrect alternate-only summary: %+v", s)
	}
	if d.ShouldProbePublicSTUN(now.Add(time.Minute)) {
		t.Fatal("a fresh alternate mapping did not suppress repeated probes")
	}
	d.SetPublicSTUNFallback(true, nil, []string{"replacement:3478"})
	d.RecordObservation(alt, server, mapped, time.Millisecond, nil, 0)
	target := d.ShouldProbeTargets(now)[0]
	if _, _, wan, _ := d.Snapshot(); wan != "" || target.Address != "replacement:3478" {
		t.Fatalf("replacement inherited old mapping or old throttle: %q, %+v", wan, target)
	}
	d.SetPublicSTUNFallback(false, nil, nil)
	d.RecordObservation(target, server, mapped, time.Millisecond, nil, 0)
	if _, _, wan, _ := d.Snapshot(); wan != "" || d.ShouldProbePublicSTUN(now) {
		t.Fatal("disabled public STUN still provided a mapping or target")
	}
}

func TestDetectorNetworkChangeClearsProbeHealth(t *testing.T) {
	d := nat.NewDetector()
	d.SetSTUNServers("center:3478", "")
	d.SetPublicSTUNFallback(true, nil, []string{"public:3478"})
	now := time.Now()
	center := d.ShouldProbeTargets(now)[0]
	d.RecordObservation(center, netip.MustParseAddrPort("203.0.113.1:3478"), netip.MustParseAddrPort("198.51.100.1:40000"), time.Millisecond, nil, 0)
	for i := 1; i <= 3; i++ {
		sent := now.Add(time.Duration(i) * 10 * time.Second)
		d.RecordSTUNProbeSent(center, sent)
		d.RecordSTUNProbeTimeout(center, sent, sent.Add(5*time.Second))
	}
	pub := d.ShouldProbeTargets(now.Add(time.Minute))[0]
	if !pub.Public {
		t.Fatal("the previous center mapping suppressed public failover")
	}
	for range 2 {
		d.RecordSTUNProbeTimeout(pub, now, now)
	}
	if got := d.STUNTargets(); got[0].Address != "" {
		t.Fatalf("single cooled-down server still selected: %+v", got)
	}
	d.ResetObservations()
	if d.HasFreshNativeObservation(time.Now()) || d.STUNTargets()[0].Public {
		t.Fatal("new network inherited the old network's center health")
	}
	center = d.STUNTargets()[0]
	for range 3 {
		d.RecordSTUNProbeTimeout(center, now, now)
	}
	if got := d.STUNTargets()[0]; got.Address != "public:3478" {
		t.Fatalf("new network inherited old public cooldown: %+v", got)
	}
}
