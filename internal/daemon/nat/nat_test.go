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
