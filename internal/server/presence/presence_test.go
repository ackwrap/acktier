package presence

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func makeTestKey(seed uint64) types.PublicKey {
	var k types.PublicKey
	binary.BigEndian.PutUint64(k[0:8], seed)
	binary.BigEndian.PutUint64(k[8:16], seed*0x9e3779b97f4a7c15)
	binary.BigEndian.PutUint64(k[16:24], ^seed)
	binary.BigEndian.PutUint64(k[24:32], seed^0x55aa55aa55aa55aa)
	return k
}

func TestNormalizeTenantID(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", DefaultTenantID},
		{"   \t\n ", DefaultTenantID},
		{"default", DefaultTenantID},
		{"tenant-a", "tenant-a"},
		{"  acme  ", "acme"},
	}
	for _, tc := range cases {
		if got := NormalizeTenantID(tc.in); got != tc.want {
			t.Fatalf("NormalizeTenantID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOnlineOfflineTransitions(t *testing.T) {
	s := New()
	k := makeTestKey(1)
	t1 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(15 * time.Second)
	t3 := t1.Add(30 * time.Second)
	t4 := t1.Add(45 * time.Second)

	// Offline on unknown key is a no-op and does not insert a phantom record.
	if changed := s.SetOffline("tenant-a", k, t1); changed {
		t.Fatalf("SetOffline on missing node returned changed=true")
	}
	if _, ok := s.Get("tenant-a", k); ok {
		t.Fatalf("SetOffline on missing node created an entry")
	}

	// First SetOnline transitions absent -> online.
	if changed := s.SetOnline("tenant-a", k, t1, "/api/v1/node/map/stream", ""); !changed {
		t.Fatalf("first SetOnline returned changed=false")
	}
	if got := s.OnlineCount("tenant-a"); got != 1 {
		t.Fatalf("OnlineCount = %d, want 1", got)
	}
	if got := s.TotalOnline(); got != 1 {
		t.Fatalf("TotalOnline = %d, want 1", got)
	}

	// Repeated SetOnline with identical path/relay reports changed=false but updates LastSeen.
	if changed := s.SetOnline("tenant-a", k, t2, "/api/v1/node/map/stream", ""); changed {
		t.Fatalf("identical SetOnline returned changed=true")
	}
	p, ok := s.Get("tenant-a", k)
	if !ok || !p.Online || !p.LastSeen.Equal(t2) {
		t.Fatalf("unexpected presence after repeat SetOnline: ok=%v p=%+v", ok, p)
	}
	if got := s.OnlineCount("tenant-a"); got != 1 || s.TotalOnline() != 1 {
		t.Fatalf("counters drifted on repeat SetOnline: tenant=%d total=%d", got, s.TotalOnline())
	}

	// Changing relay hint reports changed=true without double-counting online nodes.
	if changed := s.SetOnline("tenant-a", k, t3, "/api/v1/node/map/stream", "relay-hk"); !changed {
		t.Fatalf("SetOnline with changed relay returned changed=false")
	}
	p, _ = s.Get("tenant-a", k)
	if p.ControlViaRelay != "relay-hk" || !p.LastSeen.Equal(t3) {
		t.Fatalf("relay hint not updated: %+v", p)
	}
	if got := s.OnlineCount("tenant-a"); got != 1 || s.TotalOnline() != 1 {
		t.Fatalf("counters drifted on relay change: tenant=%d total=%d", got, s.TotalOnline())
	}

	// Populate endpoints before going offline to ensure they are preserved.
	s.Update("tenant-a", k, func(np *NodePresence) bool {
		np.Endpoints = []types.Endpoint{{Proto: types.ProtoUDP, Addr: "1.2.3.4:51820"}}
		return true
	})

	// Transition online -> offline clears live control path/relay and decrements counters.
	if changed := s.SetOffline("tenant-a", k, t4); !changed {
		t.Fatalf("SetOffline on online node returned changed=false")
	}
	p, ok = s.Get("tenant-a", k)
	if !ok {
		t.Fatalf("entry missing after SetOffline")
	}
	if p.Online || p.ControlMapPath != "" || p.ControlViaRelay != "" || !p.LastSeen.Equal(t4) {
		t.Fatalf("unexpected state after SetOffline: %+v", p)
	}
	if len(p.Endpoints) != 1 || p.Endpoints[0].Addr != "1.2.3.4:51820" {
		t.Fatalf("expected endpoints preserved across SetOffline, got %+v", p.Endpoints)
	}
	if got := s.OnlineCount("tenant-a"); got != 0 || s.TotalOnline() != 0 {
		t.Fatalf("expected 0 online after SetOffline, got tenant=%d total=%d", got, s.TotalOnline())
	}

	// Repeated SetOffline is a no-op.
	if changed := s.SetOffline("tenant-a", k, t4.Add(time.Second)); changed {
		t.Fatalf("repeat SetOffline returned changed=true")
	}

	// Delete online node decrements counters cleanly.
	s.SetOnline("tenant-a", k, t4.Add(2*time.Second), "/stream", "")
	if s.OnlineCount("tenant-a") != 1 || s.TotalOnline() != 1 {
		t.Fatalf("expected 1 online before Delete")
	}
	s.Delete("tenant-a", k)
	if _, ok := s.Get("tenant-a", k); ok {
		t.Fatalf("entry still present after Delete")
	}
	if s.OnlineCount("tenant-a") != 0 || s.TotalOnline() != 0 {
		t.Fatalf("expected 0 online after Delete, got tenant=%d total=%d", s.OnlineCount("tenant-a"), s.TotalOnline())
	}
}

func TestUpdateAndDeepCopySafety(t *testing.T) {
	s := New()
	k := makeTestKey(2)
	target := makeTestKey(99)

	// Update returning false on absent key should not insert an entry.
	_, changed := s.Update("t1", k, func(p *NodePresence) bool {
		p.Online = true
		p.Endpoints = []types.Endpoint{{Proto: types.ProtoUDP, Addr: "10.0.0.1:1234"}}
		return false
	})
	if changed {
		t.Fatalf("expected changed=false")
	}
	if _, ok := s.Get("t1", k); ok {
		t.Fatalf("aborted Update inserted entry")
	}
	if s.OnlineCount("t1") != 0 || s.TotalOnline() != 0 {
		t.Fatalf("aborted Update modified counters")
	}

	// Input slices/maps mutated by caller after Update must not affect stored state.
	inEndpoints := []types.Endpoint{{Proto: types.ProtoUDP, Addr: "203.0.113.1:41641"}}
	inProtos := []types.TransportProto{types.ProtoUDP, types.ProtoHY2}
	inLinks := []types.PeerLink{{Target: target, RTTMillis: 12.5, Proto: types.ProtoUDP, Protos: inProtos}}
	inPorts := types.TransportPorts{types.ProtoUDP: 41641, types.ProtoTCP: 443}

	snap, changed := s.Update("t1", k, func(p *NodePresence) bool {
		p.Online = true
		p.Endpoints = inEndpoints
		p.Links = inLinks
		p.TransportPorts = inPorts
		p.CanRelay = true
		return true
	})
	if !changed {
		t.Fatalf("expected changed=true")
	}
	if s.OnlineCount("t1") != 1 || s.TotalOnline() != 1 {
		t.Fatalf("Update online transition did not update counters")
	}

	// Mutate caller inputs AND returned snapshot.
	inEndpoints[0].Addr = "mutated-input"
	inProtos[0] = types.ProtoTCP
	inLinks[0].RTTMillis = 999.0
	inPorts[types.ProtoUDP] = 1
	inPorts[types.ProtoAnyTLS] = 8443

	snap.Endpoints[0].Addr = "mutated-snap"
	snap.Links[0].Protos[1] = types.ProtoAnyTLS
	snap.Links[0].RTTMillis = 888.0
	snap.TransportPorts[types.ProtoTCP] = 2

	// Aborted Update mutating existing slice in callback must not corrupt store.
	_, changed = s.Update("t1", k, func(p *NodePresence) bool {
		p.Endpoints[0].Addr = "mutated-aborted"
		p.Links[0].Protos[0] = types.ProtoAnyTLS
		p.TransportPorts[types.ProtoUDP] = 9999
		return false
	})
	if changed {
		t.Fatalf("expected changed=false on aborted update")
	}

	// Verify stored state is pristine.
	got, ok := s.Get("t1", k)
	if !ok {
		t.Fatalf("missing entry")
	}
	if got.Endpoints[0].Addr != "203.0.113.1:41641" {
		t.Fatalf("stored Endpoints mutated: %+v", got.Endpoints)
	}
	if got.Links[0].RTTMillis != 12.5 || len(got.Links[0].Protos) != 2 || got.Links[0].Protos[0] != types.ProtoUDP || got.Links[0].Protos[1] != types.ProtoHY2 {
		t.Fatalf("stored Links mutated: %+v", got.Links)
	}
	if len(got.TransportPorts) != 2 || got.TransportPorts[types.ProtoUDP] != 41641 || got.TransportPorts[types.ProtoTCP] != 443 {
		t.Fatalf("stored TransportPorts mutated: %+v", got.TransportPorts)
	}

	// Mutate Get result and verify SnapshotTenant still returns pristine data.
	got.Endpoints[0].Addr = "mutated-get"
	got.TransportPorts[types.ProtoUDP] = 777
	all := s.SnapshotTenant("t1")
	if all[k].Endpoints[0].Addr != "203.0.113.1:41641" || all[k].TransportPorts[types.ProtoUDP] != 41641 {
		t.Fatalf("Get mutation leaked into store: %+v", all[k])
	}

	// Verify empty non-nil Links slice vs nil Links slice semantics are preserved.
	s.Update("t1", k, func(p *NodePresence) bool {
		p.Links = []types.PeerLink{}
		p.Online = false
		return true
	})
	got, _ = s.Get("t1", k)
	if got.Links == nil || len(got.Links) != 0 {
		t.Fatalf("expected non-nil empty Links slice preserved, got %#v", got.Links)
	}
	if s.OnlineCount("t1") != 0 || s.TotalOnline() != 0 {
		t.Fatalf("Update online->offline did not decrement counters")
	}
}

func TestApplyToPeer(t *testing.T) {
	s := New()
	k := makeTestKey(3)
	durableLastSeen := time.Date(2026, 4, 1, 8, 0, 0, 0, time.UTC)
	liveLastSeen := time.Date(2026, 5, 1, 12, 30, 0, 0, time.UTC)

	// Nil peer must not panic.
	s.ApplyToPeer("t1", nil)

	// Missing presence record forces Online=false and clears live stream fields, preserving durable fields.
	peer := types.PeerNode{
		ID:              42,
		Name:            "edge-01",
		NodeKey:         k,
		IPv4:            netip.MustParseAddr("100.64.0.10"),
		Online:          true,
		ControlMapPath:  "/stale",
		ControlViaRelay: "stale-relay",
		LastSeen:        durableLastSeen,
	}
	s.ApplyToPeer("t1", &peer)
	if peer.Online || peer.ControlMapPath != "" || peer.ControlViaRelay != "" {
		t.Fatalf("expected missing presence to clear live state, got %+v", peer)
	}
	if peer.ID != 42 || peer.Name != "edge-01" || !peer.LastSeen.Equal(durableLastSeen) {
		t.Fatalf("durable fields were unexpectedly modified: %+v", peer)
	}

	// Populate full ephemeral presence and overlay onto peer.
	target := makeTestKey(77)
	s.Update("t1", k, func(p *NodePresence) bool {
		p.Online = true
		p.LastSeen = liveLastSeen
		p.Endpoints = []types.Endpoint{{Proto: types.ProtoHY2, Addr: "198.51.100.5:8443"}}
		p.Links = []types.PeerLink{{Target: target, RTTMillis: 24.0, Protos: []types.TransportProto{types.ProtoHY2}}}
		p.NAT = types.ClassifyNAT(types.NATMappingIndependent, types.NATFilteringPortRestricted)
		p.ControlMapPath = "/api/v1/node/map/stream"
		p.ControlViaRelay = "relay-sg"
		p.TransportPorts = types.TransportPorts{types.ProtoHY2: 8443}
		p.CanRelay = true
		p.MeshSourceRoute = true
		p.PreferredRelayID = "relay-sg"
		return true
	})

	s.ApplyToPeer("t1", &peer)
	if !peer.Online || !peer.LastSeen.Equal(liveLastSeen) ||
		len(peer.Endpoints) != 1 || peer.Endpoints[0].Addr != "198.51.100.5:8443" ||
		len(peer.Links) != 1 || peer.Links[0].Target != target ||
		peer.NAT.Type != "port-restricted-cone" ||
		peer.ControlMapPath != "/api/v1/node/map/stream" ||
		peer.ControlViaRelay != "relay-sg" ||
		peer.TransportPorts[types.ProtoHY2] != 8443 ||
		!peer.CanRelay || !peer.MeshSourceRoute || peer.PreferredRelayID != "relay-sg" {
		t.Fatalf("ApplyToPeer did not overlay all fields: %+v", peer)
	}

	// Mutating applied peer slices/maps must not mutate the store.
	peer.Endpoints[0].Addr = "tampered"
	peer.Links[0].Protos[0] = types.ProtoTCP
	peer.TransportPorts[types.ProtoHY2] = 1
	stored, _ := s.Get("t1", k)
	if stored.Endpoints[0].Addr != "198.51.100.5:8443" ||
		stored.Links[0].Protos[0] != types.ProtoHY2 ||
		stored.TransportPorts[types.ProtoHY2] != 8443 {
		t.Fatalf("mutation of applied peer leaked into store: %+v", stored)
	}
}

func TestCrossTenantIsolation(t *testing.T) {
	s := New()
	sharedKey := makeTestKey(42)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	s.SetOnline("tenant-a", sharedKey, now, "/a", "relay-a")
	s.Update("tenant-a", sharedKey, func(p *NodePresence) bool {
		p.Endpoints = []types.Endpoint{{Proto: types.ProtoUDP, Addr: "10.1.0.1:5000"}}
		p.CanRelay = true
		return true
	})

	s.SetOnline("tenant-b", sharedKey, now.Add(time.Minute), "/b", "relay-b")
	s.Update("tenant-b", sharedKey, func(p *NodePresence) bool {
		p.Endpoints = []types.Endpoint{{Proto: types.ProtoTCP, Addr: "10.2.0.1:6000"}}
		p.CanRelay = false
		return true
	})

	// Empty tenant ID normalizes to "default" and stays isolated from tenant-a and tenant-b.
	s.SetOnline("", sharedKey, now.Add(2*time.Minute), "/default", "")

	if s.OnlineCount("tenant-a") != 1 || s.OnlineCount("tenant-b") != 1 || s.OnlineCount("default") != 1 || s.TotalOnline() != 3 {
		t.Fatalf("unexpected online counts: a=%d b=%d default=%d total=%d",
			s.OnlineCount("tenant-a"), s.OnlineCount("tenant-b"), s.OnlineCount("default"), s.TotalOnline())
	}

	pa, okA := s.Get("tenant-a", sharedKey)
	pb, okB := s.Get("tenant-b", sharedKey)
	pd, okD := s.Get("default", sharedKey)
	if !okA || !okB || !okD {
		t.Fatalf("missing tenant entries: a=%v b=%v d=%v", okA, okB, okD)
	}
	if pa.ControlViaRelay != "relay-a" || pa.Endpoints[0].Addr != "10.1.0.1:5000" || !pa.CanRelay {
		t.Fatalf("tenant-a leaked or corrupted: %+v", pa)
	}
	if pb.ControlViaRelay != "relay-b" || pb.Endpoints[0].Addr != "10.2.0.1:6000" || pb.CanRelay {
		t.Fatalf("tenant-b leaked or corrupted: %+v", pb)
	}
	if pd.ControlMapPath != "/default" {
		t.Fatalf("default tenant corrupted: %+v", pd)
	}

	// Taking tenant-a offline must not affect tenant-b or default.
	s.SetOffline("tenant-a", sharedKey, now.Add(3*time.Minute))
	if s.OnlineCount("tenant-a") != 0 || s.OnlineCount("tenant-b") != 1 || s.OnlineCount("") != 1 || s.TotalOnline() != 2 {
		t.Fatalf("offline in tenant-a affected other tenants")
	}

	// ApplyToPeer for tenant-a must not leak tenant-b's state.
	peerA := types.PeerNode{NodeKey: sharedKey}
	peerB := types.PeerNode{NodeKey: sharedKey}
	s.ApplyToPeer("tenant-a", &peerA)
	s.ApplyToPeer("tenant-b", &peerB)
	if peerA.Online || !peerB.Online || peerB.ControlViaRelay != "relay-b" {
		t.Fatalf("cross-tenant ApplyToPeer leak: peerA=%+v peerB=%+v", peerA, peerB)
	}
}

func TestDeleteTenant(t *testing.T) {
	s := New()
	now := time.Now().UTC()

	for i := 0; i < 64; i++ {
		k := makeTestKey(uint64(i + 1))
		s.SetOnline("tenant-x", k, now, "/stream", "")
		if i%2 == 0 {
			s.SetOffline("tenant-x", k, now.Add(time.Second))
		}
		s.SetOnline("tenant-y", k, now, "/stream", "")
	}

	if got := s.OnlineCount("tenant-x"); got != 32 {
		t.Fatalf("tenant-x OnlineCount = %d, want 32", got)
	}
	if got := s.OnlineCount("tenant-y"); got != 64 {
		t.Fatalf("tenant-y OnlineCount = %d, want 64", got)
	}
	if got := s.TotalOnline(); got != 96 {
		t.Fatalf("TotalOnline = %d, want 96", got)
	}

	s.DeleteTenant("tenant-x")
	if got := s.OnlineCount("tenant-x"); got != 0 {
		t.Fatalf("tenant-x OnlineCount after delete = %d, want 0", got)
	}
	if snap := s.SnapshotTenant("tenant-x"); len(snap) != 0 {
		t.Fatalf("tenant-x SnapshotTenant after delete has %d entries, want 0", len(snap))
	}
	if got := s.OnlineCount("tenant-y"); got != 64 {
		t.Fatalf("tenant-y OnlineCount damaged by tenant-x delete = %d, want 64", got)
	}
	if got := s.TotalOnline(); got != 64 {
		t.Fatalf("TotalOnline after delete = %d, want 64", got)
	}
	if snap := s.SnapshotTenant("tenant-y"); len(snap) != 64 {
		t.Fatalf("tenant-y SnapshotTenant len = %d, want 64", len(snap))
	}
}

func TestConcurrentStress(t *testing.T) {
	const (
		numTenants      = 20
		nodesPerTenant  = 50
		opsPerWorker    = 40
	)

	s := New()
	tenants := make([]string, numTenants)
	for i := range tenants {
		tenants[i] = fmt.Sprintf("tenant-%02d", i)
	}
	keys := make([]types.PublicKey, nodesPerTenant)
	for j := range keys {
		keys[j] = makeTestKey(uint64(j + 1))
	}

	var wg sync.WaitGroup

	// 20 tenants x 50 nodes concurrent heartbeat / online / offline / read workers.
	for ti := 0; ti < numTenants; ti++ {
		tid := tenants[ti]
		for ni := 0; ni < nodesPerTenant; ni++ {
			k := keys[ni]
			peerTarget := keys[(ni+1)%nodesPerTenant]
			wg.Add(1)
			go func(tenantID string, nodeKey, targetKey types.PublicKey, seed int) {
				defer wg.Done()
				now := time.Now().UTC()
				for op := 0; op < opsPerWorker; op++ {
					switch op % 5 {
					case 0:
						s.SetOnline(tenantID, nodeKey, now.Add(time.Duration(op)*time.Millisecond), "/stream", "relay-1")
					case 1, 2:
						snap, _ := s.Update(tenantID, nodeKey, func(p *NodePresence) bool {
							p.Online = true
							p.LastSeen = now.Add(time.Duration(op) * time.Millisecond)
							p.Endpoints = []types.Endpoint{
								{Proto: types.ProtoUDP, Addr: fmt.Sprintf("198.51.100.%d:%d", (seed%250)+1, 40000+op)},
							}
							p.Links = []types.PeerLink{
								{Target: targetKey, RTTMillis: float64(op + 1), Protos: []types.TransportProto{types.ProtoUDP}},
							}
							p.TransportPorts = types.TransportPorts{types.ProtoUDP: uint16(40000 + op)}
							p.CanRelay = op%2 == 0
							return true
						})
						// Mutate returned snapshot to ensure zero data races with concurrent readers.
						if len(snap.Endpoints) > 0 {
							snap.Endpoints[0].Addr = "mutated"
						}
						if len(snap.Links) > 0 && len(snap.Links[0].Protos) > 0 {
							snap.Links[0].Protos[0] = types.ProtoTCP
						}
						if snap.TransportPorts != nil {
							snap.TransportPorts[types.ProtoTCP] = 123
						}
					case 3:
						peer := types.PeerNode{NodeKey: nodeKey}
						s.ApplyToPeer(tenantID, &peer)
						if len(peer.Endpoints) > 0 {
							peer.Endpoints[0].Addr = "mutated-peer"
						}
					case 4:
						s.SetOffline(tenantID, nodeKey, now.Add(time.Duration(op)*time.Millisecond))
					}
				}
			}(tid, k, peerTarget, ti*nodesPerTenant+ni)
		}
	}

	// Concurrent snapshot/count readers + DeleteTenant on rotating tenants.
	stopReaders := make(chan struct{})
	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func(id int) {
			defer readerWG.Done()
			for i := 0; ; i++ {
				select {
				case <-stopReaders:
					return
				default:
				}
				tid := tenants[(id+i)%numTenants]
				snap := s.SnapshotTenant(tid)
				for _, p := range snap {
					if len(p.Endpoints) > 0 {
						p.Endpoints[0].Addr = "reader-mutated"
					}
				}
				_ = s.OnlineCount(tid)
				_ = s.TotalOnline()
				if i%17 == 0 {
					s.DeleteTenant(tenants[(id+i)%4])
				}
			}
		}(r)
	}

	wg.Wait()
	close(stopReaders)
	readerWG.Wait()

	// Verify exact counter invariants across all tenants once quiescent.
	sumOnline := 0
	for _, tid := range tenants {
		snap := s.SnapshotTenant(tid)
		actualOnline := 0
		for _, p := range snap {
			if p.Online {
				actualOnline++
			}
		}
		if got := s.OnlineCount(tid); got != actualOnline {
			t.Fatalf("tenant %s OnlineCount=%d, want %d from snapshot", tid, got, actualOnline)
		}
		sumOnline += actualOnline
	}
	if got := s.TotalOnline(); got != sumOnline {
		t.Fatalf("TotalOnline=%d, want sum=%d", got, sumOnline)
	}
}

func BenchmarkConcurrentHeartbeats(b *testing.B) {
	const (
		numTenants     = 20
		nodesPerTenant = 50
		totalNodes     = numTenants * nodesPerTenant
	)

	s := New()
	type nodeRef struct {
		tenant string
		key    types.PublicKey
		target types.PublicKey
	}
	refs := make([]nodeRef, 0, totalNodes)
	now := time.Now().UTC()

	for ti := 0; ti < numTenants; ti++ {
		tid := fmt.Sprintf("tenant-%02d", ti)
		for ni := 0; ni < nodesPerTenant; ni++ {
			k := makeTestKey(uint64(ti*nodesPerTenant + ni + 1))
			target := makeTestKey(uint64(ti*nodesPerTenant + ((ni + 1) % nodesPerTenant) + 1))
			s.SetOnline(tid, k, now, "/api/v1/node/map/stream", "")
			refs = append(refs, nodeRef{tenant: tid, key: k, target: target})
		}
	}

	var counter atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()

	b.RunParallel(func(pb *testing.PB) {
		endpoints := []types.Endpoint{
			{Proto: types.ProtoUDP, Addr: "198.51.100.10:41641"},
			{Proto: types.ProtoHY2, Addr: "198.51.100.10:8443"},
		}
		ports := types.TransportPorts{
			types.ProtoUDP: 41641,
			types.ProtoHY2: 8443,
		}
		for pb.Next() {
			idx := counter.Add(1) % uint64(len(refs))
			ref := refs[idx]
			links := []types.PeerLink{
				{Target: ref.target, RTTMillis: 14.2, Proto: types.ProtoUDP},
			}
			_, _ = s.Update(ref.tenant, ref.key, func(p *NodePresence) bool {
				p.Online = true
				p.LastSeen = now
				p.Endpoints = endpoints
				p.Links = links
				p.TransportPorts = ports
				p.UpdatedAt = now
				return true
			})
		}
	})
}
