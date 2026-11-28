package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLocalOwnerSigningWorkflow(t *testing.T) {
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "owner")
	if err := initOwner(dir, types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet); err != nil {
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
		initial.Overlay.IPv6Pool.Addr().As16()[7] != 0x77 || dns4 != netip.MustParseAddr("10.77.77.53") ||
		!initial.Overlay.IPv6Pool.Contains(dns6) || dns6.As16()[15] != 0x53 {
		t.Fatalf("unexpected new network pools: %+v", initial.Overlay)
	}
	if err := initOwner(dir, types.DefaultPrivateIPv4Pool, types.DefaultPrivateIPv4LastSubnet); err == nil {
		t.Fatal("initialization could overwrite the selected owner")
	}
	policy := filepath.Join(tmp, "policy.json")
	if err := os.WriteFile(policy, []byte(`{"members":[],"acl":{"acls":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for want := uint64(1); want <= 2; want++ {
		if got, err := signOwner(dir, policy, time.Hour); err != nil || got != want {
			t.Fatalf("signing version: got %d, want %d (%v)", got, want, err)
		}
		current, err := owner.LoadTrust(path)
		if err != nil || current.PublicKey != initial.PublicKey || current.MinimumVersion != want || current.Overlay != initial.Overlay {
			t.Fatalf("trust export does not match the release: %+v (%v)", current, err)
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
}
