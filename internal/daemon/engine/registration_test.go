package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/enrollmentproof"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestKeylessChallengeURL(t *testing.T) {
	tests := []struct {
		name           string
		server         string
		ownerNetworkID string
		want           string
	}{
		{
			name:           "includes ownerNetworkId query parameter",
			server:         "https://center.example.com",
			ownerNetworkID: "abc123def456",
			want:           "https://center.example.com" + enrollmentproof.ChallengePath + "?ownerNetworkId=abc123def456",
		},
		{
			name:           "escapes special characters and trims whitespace",
			server:         "https://center.example.com:8443",
			ownerNetworkID: " net+id/1=2 ",
			want:           "https://center.example.com:8443" + enrollmentproof.ChallengePath + "?ownerNetworkId=net%2Bid%2F1%3D2",
		},
		{
			name:           "omits query parameter when ownerNetworkId is empty",
			server:         "https://center.example.com",
			ownerNetworkID: "",
			want:           "https://center.example.com" + enrollmentproof.ChallengePath,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := keylessChallengeURL(tc.server, tc.ownerNetworkID)
			if err != nil {
				t.Fatalf("keylessChallengeURL error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("keylessChallengeURL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPrepareKeylessProofIncludesOwnerNetworkIDQuery(t *testing.T) {
	serverPriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	machinePriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate machine key: %v", err)
	}
	nodePriv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate node key: %v", err)
	}

	const wantNetID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const wantChallenge = "challenge-token-v1"

	var gotPath string
	var gotQueryNetID string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQueryNetID = r.URL.Query().Get("ownerNetworkId")
		if r.Method != http.MethodGet || r.URL.Path != enrollmentproof.ChallengePath {
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(types.KeylessJoinChallenge{
			Challenge:      wantChallenge,
			ServerKey:      serverPriv.Public(),
			OwnerNetworkID: wantNetID,
		})
	}))
	defer ts.Close()

	eng := &Engine{httpClient: ts.Client()}
	req := types.RegisterRequest{
		MachineKey:     machinePriv.Public(),
		NodeKey:        nodePriv.Public(),
		Hostname:       "keyless-node",
		OwnerNetworkID: wantNetID,
	}
	cur := state.ConfigState{
		MachineKey: machinePriv,
		NodeKey:    nodePriv,
	}

	if err := eng.prepareKeylessProof(context.Background(), ts.URL, &req, cur); err != nil {
		t.Fatalf("prepareKeylessProof failed: %v", err)
	}
	if gotPath != enrollmentproof.ChallengePath {
		t.Fatalf("challenge path = %q, want %q", gotPath, enrollmentproof.ChallengePath)
	}
	if gotQueryNetID != wantNetID {
		t.Fatalf("query ownerNetworkId = %q, want %q", gotQueryNetID, wantNetID)
	}
	if req.KeylessProof == nil || req.KeylessProof.Challenge != wantChallenge {
		t.Fatalf("unexpected keyless proof: %+v", req.KeylessProof)
	}

	machineSecret, err := serverPriv.SharedSecret(req.MachineKey)
	if err != nil {
		t.Fatalf("server machine shared secret: %v", err)
	}
	nodeSecret, err := serverPriv.SharedSecret(req.NodeKey)
	if err != nil {
		t.Fatalf("server node shared secret: %v", err)
	}
	wantMAC, err := enrollmentproof.MAC(req, machineSecret, nodeSecret)
	if err != nil {
		t.Fatalf("recompute MAC: %v", err)
	}
	if !bytes.Equal(req.KeylessProof.MAC, wantMAC) {
		t.Fatalf("keyless proof MAC mismatch")
	}
}
