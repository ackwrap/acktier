package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestDecentralizedPolicyRejectsInvalidDraftsBeforeCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	admin, _ := newDecentralizedTestEngine(t, path, "admin", newMockRendezvousHub())
	defer admin.Close()
	start := func() *DecentralizedPolicySnapshot {
		t.Helper()
		if _, err := admin.InitDecentralized(t.Context(), DecentralizedInitRequest{}); err != nil {
			t.Fatal(err)
		}
		snap, err := admin.DecentralizedPolicy()
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	previous, base := start(), start()
	if previous.NetworkID == base.NetworkID || previous.Version != base.Version {
		t.Fatal("expected two distinct networks at the same version")
	}
	original := admin.stateMgr.Get().Decentralized.Authorization
	if _, err := admin.PublishDecentralizedPolicy(previous.Policy, previous.NetworkID, previous.Version); !errors.Is(err, ErrDecentralizedPolicyConflict) {
		t.Fatalf("publish to a different network: %v", err)
	}
	if _, err := admin.PublishDecentralizedPolicy(base.Policy, base.NetworkID, 0); !errors.Is(err, ErrDecentralizedPolicyConflict) {
		t.Fatalf("missing base version: %v", err)
	}
	for _, suffix := range []string{"\n{}", " invalid"} {
		raw := append(bytes.Clone(base.Policy), suffix...)
		if _, err := admin.PublishDecentralizedPolicy(raw, base.NetworkID, base.Version); err == nil {
			t.Fatalf("accepted trailing %q", suffix)
		}
	}

	// The compiled snapshot fits owner.Sign, but not the base64 JSON envelope
	// that peers must reassemble. Reject it before replacing the active policy.
	var doc owner.Policy
	if err := json.Unmarshal(base.Policy, &doc); err != nil {
		t.Fatal(err)
	}
	for range 1800 {
		doc.ACL.ACLs = append(doc.ACL.ACLs, types.ACLGrantEntry{
			Action: "accept", Proto: "tcp", Src: []string{"*"}, Dst: []string{"*:443"},
		})
	}
	large, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.PublishDecentralizedPolicy(large, base.NetworkID, base.Version); !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("expected gossip size rejection, got %v", err)
	}
	current, err := admin.DecentralizedPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if current.Version != base.Version || !bytes.Equal(current.Policy, base.Policy) || admin.DecentralizedStatus().PolicyVersion != base.Version {
		t.Fatal("rejected draft changed the active policy")
	}
	disk, err := state.LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := disk.Get().Decentralized
	if !bytes.Equal(saved.Authorization.Payload, original.Payload) || len(saved.Policy.ACL.ACLs) != 0 {
		t.Fatal("rejected draft was persisted")
	}
}
