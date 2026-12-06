package control

import (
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
