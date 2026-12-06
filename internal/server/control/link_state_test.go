package control

import (
	"encoding/json"
	"testing"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestHeartbeatNoticesProtocolChangesAndLinkWithdrawal(t *testing.T) {
	link := types.PeerLink{
		Target: types.PublicKey{1}, Proto: types.ProtoUDP, RTTMillis: 10,
		Protos: []types.TransportProto{types.ProtoUDP, types.ProtoTCP},
	}
	previous := []types.PeerLink{link}
	if !linksEquivalent(previous, nil) {
		t.Fatal("legacy heartbeat without links must leave the previous report alone")
	}
	if linksEquivalent(previous, []types.PeerLink{}) {
		t.Fatal("an empty report must withdraw the last link")
	}
	if linksEquivalent(nil, []types.PeerLink{}) {
		t.Fatal("the first empty report must replace the unknown state")
	}
	link.RTTMillis++
	if !linksEquivalent(previous, []types.PeerLink{link}) {
		t.Fatal("a small RTT change should not churn the topology")
	}
	link.Proto = types.ProtoTCP
	if linksEquivalent(previous, []types.PeerLink{link}) {
		t.Fatal("a change to the selected protocol must be broadcast at similar cost")
	}
	link.Proto, link.Protos = types.ProtoUDP, []types.TransportProto{types.ProtoUDP}
	if linksEquivalent(previous, []types.PeerLink{link}) {
		t.Fatal("a change to available protocols must be broadcast at similar cost")
	}
}

func TestLinkTrimKeepsKnownEmptyReportsOnTheWire(t *testing.T) {
	first, second := types.PublicKey{1}, types.PublicKey{2}
	peers := []types.PeerNode{
		{NodeKey: first, Online: true, Links: []types.PeerLink{{Target: second, RTTMillis: 10}}},
		{NodeKey: second, Online: true},
	}
	empty := []types.PeerNode{peers[0], peers[1]}
	empty[0].Links = []types.PeerLink{}
	smallest, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}

	trimmed := trimPeersToBudget(peers, len(smallest))
	wire, err := json.Marshal(trimmed)
	if err != nil || len(wire) > len(smallest) {
		t.Fatalf("trimmed peers exceed budget: %d > %d, err=%v", len(wire), len(smallest), err)
	}
	var received []types.PeerNode
	if err := json.Unmarshal(wire, &received); err != nil {
		t.Fatal(err)
	}
	if len(received) != 2 || received[0].Links == nil || len(received[0].Links) != 0 || received[1].Links != nil {
		t.Fatalf("lost known-empty/unreported distinction through trim and JSON: %s", wire)
	}
}

func TestRestoreLinksChecksBothDirectionsSeparately(t *testing.T) {
	first, second := types.PublicKey{1}, types.PublicKey{2}
	full := []types.PeerNode{
		{NodeKey: first, Online: true, Links: []types.PeerLink{{Target: second, RTTMillis: 10}}},
		{NodeKey: second, Online: true, Links: []types.PeerLink{{Target: first, RTTMillis: 10}}},
	}
	trimmed := []types.PeerNode{full[0], full[1]}
	trimmed[0].Links = []types.PeerLink{}
	wire, err := json.Marshal(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	indices := map[types.PublicKey]int{first: 0, second: 1}
	restored := restoreReachableLinksWithinBudget(full, trimmed, indices, len(wire), 4096)
	if links := restored[0].Links; len(links) != 1 || links[0].Target != second {
		t.Fatalf("reverse link hid the missing outbound direction: %+v", restored)
	}
}

func TestReportedMapPathRequiresExplicitEvidence(t *testing.T) {
	for _, tc := range []struct{ path, relay, wantPath, wantRelay string }{
		{"relay", " cn2rak ", "relay", "cn2rak"},
		{"direct", "old-relay", "direct", ""},
		{"disconnected", "old-relay", "disconnected", ""},
		{"", "legacy-dial", "", ""},
		{"relay", "", "", ""},
		{"unexpected", "cn2rak", "", ""},
	} {
		path, relay := reportedMapPath(tc.path, tc.relay)
		if path != tc.wantPath || relay != tc.wantRelay {
			t.Errorf("reportedMapPath(%q, %q) = (%q, %q), want (%q, %q)", tc.path, tc.relay, path, relay, tc.wantPath, tc.wantRelay)
		}
	}
}
