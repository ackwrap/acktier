package engine

import (
	"encoding/json"
	"testing"
)

func TestPeerStatusJSONProbeLoss(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rate        float64
		measured    bool
		wantPresent bool
	}{
		{name: "no sample"},
		{name: "measured zero", measured: true, wantPresent: true},
		{name: "nonzero from existing callers", rate: .25, wantPresent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := PeerStatus{Name: "peer", LossRate: tc.rate, LossMeasured: tc.measured}
			data, err := json.Marshal(before)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if _, present := fields["lossRate"]; present != tc.wantPresent {
				t.Fatalf("lossRate presence = %t, want %t: %s", present, tc.wantPresent, data)
			}
			var after PeerStatus
			if err := json.Unmarshal(data, &after); err != nil {
				t.Fatal(err)
			}
			if after.Name != before.Name || after.LossRate != tc.rate || after.LossMeasured != tc.wantPresent {
				t.Fatalf("unexpected decoded status: %+v", after)
			}
		})
	}
}
