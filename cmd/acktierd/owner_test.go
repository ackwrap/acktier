package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLocalTrustedNodeSigningWorkflow(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "owner")
	if err := trustednode.Prepare(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, trustFile)
	initial, err := owner.LoadTrust(path)
	if err != nil {
		t.Fatal(err)
	}
	dns4, dns6 := initial.Overlay.DNSAddrs()
	if initial.Overlay.IPv4Pool != types.DefaultPrivateIPv4Pool || initial.Overlay.IPv4LastSubnet != types.DefaultPrivateIPv4LastSubnet ||
		initial.Overlay.IPv6Pool.Bits() != 64 ||
		initial.Overlay.IPv6Pool.Addr().As16()[0] != 0xfd || dns4 != netip.MustParseAddr("10.77.77.53") ||
		!initial.Overlay.IPv6Pool.Contains(dns6) || dns6.As16()[15] != 0x53 {
		t.Fatalf("unexpected new network pools: %+v", initial.Overlay)
	}
	savedPolicy := filepath.Join(dir, trustednode.PolicyFile)
	var fresh owner.Policy
	if err := owner.ReadJSON(savedPolicy, owner.MaxPayload, &fresh); err != nil || !fresh.AutoIPv6 {
		t.Fatalf("new signer IPv6 allocation: enabled=%v err=%v", fresh.AutoIPv6, err)
	}
	// A repeat preparation must preserve a policy with the legacy field omitted.
	if err := os.WriteFile(savedPolicy, []byte(`{"members":[],"acl":{"acls":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := trustednode.Prepare(dir); err != nil {
		t.Fatal(err)
	}
	var saved owner.Policy
	if err := owner.ReadJSON(savedPolicy, owner.MaxPayload, &saved); err != nil || saved.AutoIPv6 {
		t.Fatalf("existing signer IPv6 allocation: enabled=%v err=%v", saved.AutoIPv6, err)
	}
	signer, pin, err := trustednode.LoadSigner(dir)
	if err != nil || pin != initial {
		t.Fatalf("pairing retry changed the local pin: %+v (%v)", pin, err)
	}
	policy := filepath.Join(tmp, "policy.json")
	if err := os.WriteFile(policy, []byte(`{"members":[],"acl":{"acls":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for want := uint64(1); want <= 2; want++ {
		signer, _, err = trustednode.IssuePolicy(dir, signer, pin, policy, nil, time.Hour)
		if err != nil || signer.LastVersion != want {
			t.Fatalf("signing version: got %d, want %d (%v)", signer.LastVersion, want, err)
		}
		var signed types.OwnerAuthorization
		if err := owner.ReadJSON(filepath.Join(dir, publicationFile), owner.MaxEnvelope, &signed); err != nil {
			t.Fatal(err)
		}
		v, err := owner.Verify(initial, signed)
		if err != nil || v.Snapshot.Version != want || v.Snapshot.Overlay != initial.Overlay || len(v.Snapshot.PacketFilter) != 1 ||
			v.Snapshot.PacketFilter[0].Action != types.FilterDrop {
			t.Fatalf("empty policy did not issue a deny-by-default authorization: %+v (%v)", v, err)
		}
	}
	inspected, err := trustednode.Inspect(dir)
	if err != nil || !inspected.Paired || inspected.ExpiresAt == "" || inspected.TrustJSON == "" {
		t.Fatalf("expected inspected status with lease expiry and trust json: %+v (%v)", inspected, err)
	}
	if err := os.Remove(savedPolicy); err != nil {
		t.Fatal(err)
	}
	if err := trustednode.Prepare(dir); err == nil {
		t.Fatal("prepared a new policy for an existing signed network")
	}
	if _, err := os.Stat(savedPolicy); !os.IsNotExist(err) {
		t.Fatalf("missing published policy was recreated: %v", err)
	}
}
