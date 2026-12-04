package store

import (
	"crypto/ed25519"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestOwnerPublicationAndPinSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "center.sqlite")
	st := openTestSQLite(t, path)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	if err := st.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	makePublication := func(v uint64) types.OwnerAuthorization {
		t.Helper()
		env, err := owner.Sign(owner.Snapshot{
			Version: v, ExpiresAt: now.Add(time.Hour), PacketFilter: []types.FilterRule{owner.DenyAll()},
		}, key, now)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	if _, _, err := st.PublishOwner(makePublication(2), now); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestSQLite(t, path)
	if got, ok := reopened.OwnerTrust(); !ok || got != trust {
		t.Fatalf("owner pin not persisted: %+v", got)
	}
	if _, v, _ := reopened.OwnerTopology(); v == nil || v.Checkpoint.Version != 2 {
		t.Fatal("verified authorization not restored")
	}
	if _, _, err := reopened.PublishOwner(makePublication(1), now); !errors.Is(err, owner.ErrRollback) {
		t.Fatalf("server accepted old authorization after restart: %v", err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfigureOwner(owner.NewTrust(other, 1)); err == nil {
		t.Fatal("server allowed replacement of pinned owner")
	}
	if err := reopened.ConfigureOwner(owner.NewTrust(pub, 3)); err != nil {
		t.Fatal(err)
	}
	if _, v, _ := reopened.OwnerTopology(); v != nil {
		t.Fatal("locally raised floor did not retire older publication")
	}
}

func TestManagedOwnerInitialPublicationFailureKeepsSetupPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "center.sqlite")
	st := openTestSQLite(t, path)
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	policy := owner.Policy{}
	now := time.Now()
	snapshot, err := policy.Snapshot(1, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	env, err := owner.Sign(snapshot, signer, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PrepareManagedOwner(trust); err != nil {
		t.Fatal(err)
	}
	if _, err := st.sqlite.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_initial_publication BEFORE INSERT ON publications BEGIN SELECT RAISE(ABORT,'test storage failure'); END`); err != nil {
		t.Fatal(err)
	}
	draft := Draft{Name: "initial", Policy: policy}
	if _, err := st.CompleteManagedOwner(trust, env, draft, now); err == nil {
		t.Fatal("simulated publication failure succeeded")
	}
	if _, pinned := st.OwnerTrust(); pinned || len(st.ListDrafts()) != 0 {
		t.Fatal("failed publication left an in-memory pin or draft")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTestSQLite(t, path)
	if pending, mode := st.OwnerSetup(); mode != OwnerManagedPending || pending != trust || len(st.ListDrafts()) != 0 {
		t.Fatal("failed publication left a partial database commit")
	}
	if v, err := st.CompleteManagedOwner(trust, env, draft, now); err != nil || v != 1 {
		t.Fatalf("finish pending initialization: v%d, %v", v, err)
	}
}

func TestManagedRemovalRollsBackCoordinationAndPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "center.sqlite")
	st := openTestSQLite(t, path)
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	if err := st.PrepareManagedOwner(trust); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	key := types.PublicKey{42}
	ip := netip.MustParseAddr("100.64.0.2")
	active := owner.Policy{Members: []owner.Member{{ID: 1, NodeKey: key, Name: "member", IPv4: ip}}}
	sign := func(pol owner.Policy, version uint64) types.OwnerAuthorization {
		t.Helper()
		snap, err := pol.Snapshot(version, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		env, err := owner.Sign(snap, signer, now)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	if _, err := st.CompleteManagedOwner(trust, sign(active, 1), Draft{Name: "initial", Policy: active}, now); err != nil {
		t.Fatal(err)
	}
	join, err := st.CreatePreAuthKey("request", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	node, _, err := st.RegisterNode(types.RegisterRequest{MachineKey: types.PublicKey{1}, NodeKey: key, AuthKey: join.Key}, "",
		func() (netip.Addr, netip.Addr, error) { return ip, netip.Addr{}, nil }, func(netip.Addr) {})
	if err != nil {
		t.Fatal(err)
	}
	_, verified, _ := st.OwnerTopology()
	base := verified.Checkpoint
	replacement := owner.Policy{}
	signedRemoval := sign(replacement, 2)
	audit := AuditEntry{Actor: "admin", Action: "member.revoke_remove", Target: key.String(), Result: "success"}
	if _, err := st.sqlite.conn.ExecContext(t.Context(), `CREATE TEMP TRIGGER fail_removal_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test storage failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PublishManagedRemoval(signedRemoval, replacement, base, key, now, audit); err == nil {
		t.Fatal("removal succeeded without its audit row")
	}
	assertUnchanged := func(st *FileStore) {
		t.Helper()
		_, current, records := st.OwnerTopology()
		_, stillAuthenticated := st.AuthenticateNode(key, node.NodeToken)
		if current.Checkpoint != base || !current.Contains(key) || len(records) != 1 ||
			records[0].Node.KeyRevoked || !stillAuthenticated || st.data.RetiredKeys[key.String()] {
			t.Fatal("failed removal changed the authorization, node, or retired key")
		}
	}
	assertUnchanged(st)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTestSQLite(t, path)
	assertUnchanged(st)
	if _, _, err := st.PublishManagedRemoval(signedRemoval, replacement, base, key, now, audit); err != nil {
		t.Fatal(err)
	}
	_, current, records := st.OwnerTopology()
	if current.Contains(key) || len(records) != 1 || !records[0].Node.KeyRevoked || !st.data.RetiredKeys[key.String()] {
		t.Fatal("successful removal did not commit both changes")
	}
}

func TestOwnerRestoresWithdrawalsFromLegacyPublicationHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private", "center.sqlite")
	st := openTestSQLite(t, path)
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	if err := st.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	node, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	snap := owner.Snapshot{
		Version: 1, ExpiresAt: now.Add(time.Hour),
		PacketFilter: []types.FilterRule{owner.DenyAll()},
		Members: []owner.Member{
			{ID: 1, Name: "prev-approved", NodeKey: node.Public(), IPv4: netip.MustParseAddr("100.64.0.2")},
		},
	}
	publish := func() {
		t.Helper()
		env, err := owner.Sign(snap, signer, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.PublishOwner(env, now); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	snap.Version = 2
	snap.Members = nil
	publish()
	// Simulate an on-disk owner record written before the grant index existed.
	st.data.Owner.MemberGrantEnd = nil
	if err := st.saveLocked(stateChange{owner: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestSQLite(t, path)
	withdrawal := reopened.OwnerWithdrawal(node.Public(), now)
	if withdrawal == nil {
		t.Fatal("legacy history did not restore withdrawal eligibility")
	}
	v, err := owner.Verify(trust, *withdrawal)
	if err != nil || v.Checkpoint.Version != 2 || v.Contains(node.Public()) {
		t.Fatalf("unexpected restored withdrawal: %+v, %v", v, err)
	}
	if reopened.OwnerWithdrawal(node.Public(), now.Add(time.Hour)) != nil {
		t.Fatal("withdrawal delivery retained beyond the previous grant's expiry")
	}
}
