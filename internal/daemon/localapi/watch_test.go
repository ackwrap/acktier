package localapi

import (
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/engine"
)

func TestWatchFingerprintTracksMembershipAndCenter(t *testing.T) {
	before := engine.StatusResponse{
		State:             "Running",
		NetworkAuthorized: true,
		Revision:          5,
		ServerURL:         "https://center.example",
		RelayConnected:    true,
		CenterRelayRTTMs:  18,
		Peers:             []engine.PeerStatus{{ID: 2, Online: true}},
	}
	mesh := engine.MeshStatusReport{}
	fingerprint := snapshotFingerprint(before, mesh)

	tests := []struct {
		name   string
		change func(*engine.StatusResponse)
	}{
		{"authorization", func(status *engine.StatusResponse) { status.NetworkAuthorized = false }},
		{"policy update", func(status *engine.StatusResponse) { status.Revision++ }},
		{"center", func(status *engine.StatusResponse) { status.ServerURL = "https://other.example" }},
		{"relay mode", func(status *engine.StatusResponse) { status.CenterRelaySignalingOnly = true }},
		{"relay RTT", func(status *engine.StatusResponse) { status.CenterRelayRTTMs = 21 }},
		{"self exit node", func(status *engine.StatusResponse) { status.SelfIsExitNode = true }},
		{"exit conflict cleared", func(status *engine.StatusResponse) { status.ExitConflictCleared = "exit-gw" }},
		{"exit conflict pending", func(status *engine.StatusResponse) { status.ExitConflictPending = "exit-gw" }},
		{"peer offline", func(status *engine.StatusResponse) {
			status.Peers = []engine.PeerStatus{{ID: 2, Online: false}}
		}},
		{"UDP punch status", func(status *engine.StatusResponse) {
			status.Peers = []engine.PeerStatus{{ID: 2, Online: true, UDPPunch: "probing"}}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			after := before
			tc.change(&after)
			if snapshotFingerprint(after, mesh) == fingerprint {
				t.Fatal("status change would not trigger a watch snapshot")
			}
		})
	}
}
