package gossip

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func mustNodeKey(t *testing.T) types.PublicKey {
	t.Helper()
	priv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return priv.Public()
}

func TestCreateNetworkAndLoadAdmin(t *testing.T) {
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	adminKey := mustNodeKey(t)

	admin, err := CreateNetwork(adminKey, "Admin-Host.local", true, now)
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	env, verified := admin.CurrentAuthorization()
	if verified == nil {
		t.Fatal("expected non-nil verified snapshot")
	}
	if verified.Checkpoint.Version != 1 {
		t.Fatalf("version = %d, want 1", verified.Checkpoint.Version)
	}
	if len(verified.Snapshot.Members) != 1 {
		t.Fatalf("members = %d, want 1", len(verified.Snapshot.Members))
	}
	m := verified.Snapshot.Members[0]
	if m.ID != 1 || m.NodeKey != adminKey || m.Name != "admin-host" {
		t.Fatalf("unexpected admin member: %+v", m)
	}
	if !m.IPv4.Is4() || !m.IPv6.Is6() {
		t.Fatalf("expected IPv4 and IPv6 allocated for admin, got v4=%v v6=%v", m.IPv4, m.IPv6)
	}
	if !verified.Snapshot.ExpiresAt.Equal(now.Add(DefaultPolicyTTL)) {
		t.Fatalf("expiresAt = %v, want %v", verified.Snapshot.ExpiresAt, now.Add(DefaultPolicyTTL))
	}

	if _, err := owner.Verify(admin.Trust(), env); err != nil {
		t.Fatalf("owner.Verify failed: %v", err)
	}

	loaded, err := LoadAdmin(admin.OwnerPrivateKey(), admin.RendezvousKey(), admin.Policy(), env)
	if err != nil {
		t.Fatalf("LoadAdmin: %v", err)
	}
	if loaded.Trust().NetworkID() != admin.Trust().NetworkID() {
		t.Fatalf("loaded networkId = %s, want %s", loaded.Trust().NetworkID(), admin.Trust().NetworkID())
	}

	// Verify autoIPv6=false allocates IPv4 only.
	noV6Admin, err := CreateNetwork(mustNodeKey(t), "ipv4only", false, now)
	if err != nil {
		t.Fatalf("CreateNetwork(autoIPv6=false): %v", err)
	}
	_, v := noV6Admin.CurrentAuthorization()
	if v.Snapshot.Members[0].IPv6.IsValid() {
		t.Fatalf("expected no IPv6 when autoIPv6=false, got %v", v.Snapshot.Members[0].IPv6)
	}
}

func TestEncodeDecodeInvite(t *testing.T) {
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	admin, err := CreateNetwork(mustNodeKey(t), "owner", true, now)
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	inv, uri, err := admin.CreateInvite(
		30*time.Minute,
		false,
		[]string{"[2001:db8::1]:41641", "203.0.113.10:41641"},
		[]string{"wss://relay.example.net/signal"},
		now,
	)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if !strings.HasPrefix(uri, InviteSchemePrefix) {
		t.Fatalf("uri %q missing prefix %q", uri, InviteSchemePrefix)
	}
	if len(inv.JoinCode) < 16 || len(inv.JoinCode) > 32 {
		t.Fatalf("join code length = %d, want 16..32", len(inv.JoinCode))
	}

	decoded, err := DecodeInvite("  "+uri+"\n", now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("DecodeInvite: %v", err)
	}
	if decoded.Version != 1 ||
		!bytes.Equal(decoded.OwnerPubKey, inv.OwnerPubKey) ||
		!bytes.Equal(decoded.RendezvousKey, inv.RendezvousKey) ||
		decoded.JoinCode != inv.JoinCode ||
		decoded.AdminNodeKey != inv.AdminNodeKey ||
		decoded.ExpiresAt != inv.ExpiresAt ||
		len(decoded.AdminHints) != 2 ||
		len(decoded.Relays) != 1 {
		t.Fatalf("decoded invite mismatch:\ngot:  %+v\nwant: %+v", decoded, inv)
	}

	// Expiry rejection (at and after ExpiresAt).
	if _, err := DecodeInvite(uri, now.Add(30*time.Minute)); err == nil {
		t.Fatal("expected DecodeInvite to reject expired invite at boundary")
	}
	if _, err := DecodeInvite(uri, now.Add(31*time.Minute)); err == nil {
		t.Fatal("expected DecodeInvite to reject expired invite")
	}

	// Tamper / bad prefix / bad base64 rejection.
	if _, err := DecodeInvite("https://example.com/invite", now); err == nil {
		t.Fatal("expected bad prefix rejection")
	}
	tampered := uri[:len(uri)-2] + "!!"
	if _, err := DecodeInvite(tampered, now); err == nil {
		t.Fatal("expected tampered base64 rejection")
	}

	// Invalid field validation on EncodeInvite.
	bad := inv
	bad.OwnerPubKey = []byte("short")
	if _, err := EncodeInvite(bad); err == nil {
		t.Fatal("expected EncodeInvite to reject short owner key")
	}
}

func TestExportImportRecovery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rv := make([]byte, RendezvousKeySize)
	if _, err := rand.Read(rv); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	passphrase := "correct-horse-battery-staple"
	blob, err := ExportRecovery(priv, rv, passphrase)
	if err != nil {
		t.Fatalf("ExportRecovery: %v", err)
	}

	gotPriv, gotRV, err := ImportRecovery(blob, passphrase)
	if err != nil {
		t.Fatalf("ImportRecovery: %v", err)
	}
	if !bytes.Equal(gotPriv, priv) || !bytes.Equal(gotPriv.Public().(ed25519.PublicKey), pub) {
		t.Fatal("recovered owner private key mismatch")
	}
	if !bytes.Equal(gotRV, rv) {
		t.Fatal("recovered rendezvous key mismatch")
	}

	// Wrong passphrase must fail cleanly.
	if _, _, err := ImportRecovery(blob, "wrong-passphrase"); err == nil {
		t.Fatal("expected ImportRecovery to fail on wrong passphrase")
	}

	// Tampering with ciphertext or authenticated metadata (NetworkID) must fail.
	var bundle RecoveryBundle
	if err := json.Unmarshal(blob, &bundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	bundle.Ciphertext[0] ^= 0xff
	tamperedBlob, _ := json.Marshal(bundle)
	if _, _, err := ImportRecovery(tamperedBlob, passphrase); err == nil {
		t.Fatal("expected ImportRecovery to fail on tampered ciphertext")
	}

	if err := json.Unmarshal(blob, &bundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	bundle.NetworkID = strings.Repeat("0", 64)
	tamperedAAD, _ := json.Marshal(bundle)
	if _, _, err := ImportRecovery(tamperedAAD, passphrase); err == nil {
		t.Fatal("expected ImportRecovery to fail on tampered networkId AAD")
	}

	// Verify secfile-backed recovery file round-trip.
	path := filepath.Join(t.TempDir(), "recovery.json")
	if err := WriteRecoveryFile(path, priv, rv, passphrase); err != nil {
		t.Fatalf("WriteRecoveryFile: %v", err)
	}
	filePriv, fileRV, err := ReadRecoveryFile(path, passphrase)
	if err != nil {
		t.Fatalf("ReadRecoveryFile: %v", err)
	}
	if !bytes.Equal(filePriv, priv) || !bytes.Equal(fileRV, rv) {
		t.Fatal("file recovery round-trip mismatch")
	}
}

func TestJoinApprovalAutoApproveAndRevoke(t *testing.T) {
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	adminKey := mustNodeKey(t)
	peerManual := mustNodeKey(t)
	peerAuto := mustNodeKey(t)
	peerIntruder := mustNodeKey(t)

	admin, err := CreateNetwork(adminKey, "admin", true, now)
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	// 1. Manual approval flow -> v2.
	manualInv, _, err := admin.CreateInvite(time.Hour, false, nil, nil, now)
	if err != nil {
		t.Fatalf("CreateInvite(manual): %v", err)
	}
	approved, _, err := admin.HandleJoinRequest(peerManual, "laptop", manualInv.JoinCode, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("HandleJoinRequest(manual): %v", err)
	}
	if approved {
		t.Fatal("expected manual invite to queue pending request rather than auto-approve")
	}
	pending := admin.PendingJoins()
	if len(pending) != 1 || pending[0].NodeKey != peerManual || pending[0].Hostname != "laptop" {
		t.Fatalf("unexpected pending joins: %+v", pending)
	}

	envV2, err := admin.ApprovePending(peerManual, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("ApprovePending: %v", err)
	}
	if len(admin.PendingJoins()) != 0 {
		t.Fatal("expected pending queue to be empty after approval")
	}
	v2, err := owner.Verify(admin.Trust(), envV2)
	if err != nil {
		t.Fatalf("Verify v2: %v", err)
	}
	if v2.Checkpoint.Version != 2 || len(v2.Snapshot.Members) != 2 {
		t.Fatalf("v2 version=%d members=%d, want 2, 2", v2.Checkpoint.Version, len(v2.Snapshot.Members))
	}

	// Reusing the manual join code by a different node must be rejected.
	if _, _, err := admin.HandleJoinRequest(peerIntruder, "intruder", manualInv.JoinCode, now.Add(3*time.Minute)); err == nil {
		t.Fatal("expected already-used join code to be rejected for another node")
	}

	// 2. Auto-approve flow -> v3.
	autoInv, _, err := admin.CreateInvite(time.Hour, true, nil, nil, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("CreateInvite(auto): %v", err)
	}
	approved, envV3, err := admin.HandleJoinRequest(peerAuto, "phone", autoInv.JoinCode, now.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("HandleJoinRequest(auto): %v", err)
	}
	if !approved {
		t.Fatal("expected auto-approve invite to approve immediately")
	}
	v3, err := owner.Verify(admin.Trust(), envV3)
	if err != nil {
		t.Fatalf("Verify v3: %v", err)
	}
	if v3.Checkpoint.Version != 3 || len(v3.Snapshot.Members) != 3 {
		t.Fatalf("v3 version=%d members=%d, want 3, 3", v3.Checkpoint.Version, len(v3.Snapshot.Members))
	}

	// Distinct IPv4 and IPv6 allocations across all 3 members.
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	for _, m := range v3.Snapshot.Members {
		if seenV4[m.IPv4.String()] {
			t.Fatalf("duplicate IPv4 allocated: %v", m.IPv4)
		}
		seenV4[m.IPv4.String()] = true
		if !m.IPv6.Is6() || seenV6[m.IPv6.String()] {
			t.Fatalf("invalid or duplicate IPv6 allocated: %v", m.IPv6)
		}
		seenV6[m.IPv6.String()] = true
	}

	// Idempotent retry by the same auto-approved node with its own code succeeds.
	approvedRetry, retryEnv, err := admin.HandleJoinRequest(peerAuto, "phone", autoInv.JoinCode, now.Add(5*time.Minute))
	if err != nil || !approvedRetry {
		t.Fatalf("expected idempotent retry for same node to succeed, got approved=%v err=%v", approvedRetry, err)
	}
	if !bytes.Equal(retryEnv.Payload, envV3.Payload) {
		t.Fatal("expected idempotent retry to return current authorization")
	}

	// 3. RevokeMember -> v4.
	envV4, err := admin.RevokeMember(peerManual, now.Add(6*time.Minute))
	if err != nil {
		t.Fatalf("RevokeMember: %v", err)
	}
	v4, err := owner.Verify(admin.Trust(), envV4)
	if err != nil {
		t.Fatalf("Verify v4: %v", err)
	}
	if v4.Checkpoint.Version != 4 || len(v4.Snapshot.Members) != 2 {
		t.Fatalf("v4 version=%d members=%d, want 4, 2", v4.Checkpoint.Version, len(v4.Snapshot.Members))
	}

	// Sync v4 and verify BuildNetMap rejects revoked member while succeeding for remaining members.
	syncer := NewPolicySyncer(admin.Trust())
	updated, _, err := syncer.Apply(envV4, now.Add(7*time.Minute))
	if err != nil || !updated {
		t.Fatalf("PolicySyncer.Apply(v4): updated=%v err=%v", updated, err)
	}

	if _, err := syncer.BuildNetMap(peerManual, nil, nil); err == nil {
		t.Fatal("expected BuildNetMap to fail for revoked member")
	}

	endpoints := map[types.PublicKey][]types.Endpoint{
		adminKey: {{Proto: types.ProtoUDP, Addr: "198.51.100.1:41641"}},
		peerAuto: {{Proto: types.ProtoUDP, Addr: "198.51.100.2:41641", IsLAN: true}},
	}
	online := map[types.PublicKey]bool{
		adminKey: true,
		peerAuto: true,
	}
	nm, err := syncer.BuildNetMap(peerAuto, endpoints, online)
	if err != nil {
		t.Fatalf("BuildNetMap(peerAuto): %v", err)
	}
	if nm.Revision != 4 {
		t.Fatalf("NetMap.Revision = %d, want 4", nm.Revision)
	}
	if nm.Self.NodeKey != peerAuto || !nm.Self.Online || len(nm.Self.Endpoints) != 1 {
		t.Fatalf("unexpected NetMap.Self: %+v", nm.Self)
	}
	if len(nm.Peers) != 1 || nm.Peers[0].NodeKey != adminKey || !nm.Peers[0].Online || len(nm.Peers[0].Endpoints) != 1 {
		t.Fatalf("unexpected NetMap.Peers: %+v", nm.Peers)
	}
	if nm.OwnerAuthorization == nil || !bytes.Equal(nm.OwnerAuthorization.Signature, envV4.Signature) {
		t.Fatal("NetMap missing signed OwnerAuthorization envelope")
	}
	if nm.OwnerNetworkID != admin.Trust().NetworkID() {
		t.Fatalf("NetMap.OwnerNetworkID = %q, want %q", nm.OwnerNetworkID, admin.Trust().NetworkID())
	}
	if len(nm.PacketFilter) == 0 || !nm.DNS.EnableMagicDNS || nm.Overlay != v4.Snapshot.Overlay {
		t.Fatalf("NetMap policy fields incomplete: filter=%d dns=%+v overlay=%+v", len(nm.PacketFilter), nm.DNS, nm.Overlay)
	}
}

func TestPolicySyncerAntiRollbackAndForgery(t *testing.T) {
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	admin, err := CreateNetwork(mustNodeKey(t), "admin", true, now)
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	envV1, _ := admin.CurrentAuthorization()

	inv, _, err := admin.CreateInvite(time.Hour, true, nil, nil, now)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	_, envV2, err := admin.HandleJoinRequest(mustNodeKey(t), "peer-b", inv.JoinCode, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("HandleJoinRequest: %v", err)
	}

	syncer := NewPolicySyncer(admin.Trust())
	if d := syncer.Digest(); d.Version != 0 || d.Digest != "" {
		t.Fatalf("initial digest = %+v, want zero", d)
	}
	if _, _, ok := syncer.Current(); ok {
		t.Fatal("expected Current() ok=false before any Apply")
	}

	// Accept v1.
	updated, v1, err := syncer.Apply(envV1, now.Add(2*time.Minute))
	if err != nil || !updated || v1.Checkpoint.Version != 1 {
		t.Fatalf("Apply(v1): updated=%v err=%v", updated, err)
	}

	// Upgrade v1 -> v2.
	updated, v2, err := syncer.Apply(envV2, now.Add(2*time.Minute))
	if err != nil || !updated || v2.Checkpoint.Version != 2 {
		t.Fatalf("Apply(v2): updated=%v err=%v", updated, err)
	}
	if d := syncer.Digest(); d.Version != 2 || d.Digest != v2.Checkpoint.Digest {
		t.Fatalf("digest after v2 = %+v, want v2/%s", d, v2.Checkpoint.Digest)
	}

	// Duplicate v2 is ignored cleanly (updated=false, err=nil).
	updated, dupV2, err := syncer.Apply(envV2, now.Add(3*time.Minute))
	if err != nil || updated || dupV2.Checkpoint.Version != 2 {
		t.Fatalf("Apply(dup v2): updated=%v err=%v", updated, err)
	}

	// Rollback to v1 must fail with owner.ErrRollback.
	updated, _, err = syncer.Apply(envV1, now.Add(3*time.Minute))
	if !errors.Is(err, owner.ErrRollback) || updated {
		t.Fatalf("Apply(rollback v1): updated=%v err=%v, want ErrRollback", updated, err)
	}

	// Equivocation: another v2 with different payload signed by the same owner key must fail.
	pol := admin.Policy()
	pol.DNS.MagicDNSSuffix = "alt.internal"
	altSnap, err := pol.Snapshot(2, now.Add(DefaultPolicyTTL))
	if err != nil {
		t.Fatalf("Snapshot(alt v2): %v", err)
	}
	altV2, err := owner.Sign(altSnap, admin.OwnerPrivateKey(), now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("Sign(alt v2): %v", err)
	}
	if _, _, err := syncer.Apply(altV2, now.Add(3*time.Minute)); !errors.Is(err, owner.ErrRollback) {
		t.Fatalf("Apply(equivocating v2): err=%v, want ErrRollback", err)
	}

	// Forged signature from a different Ed25519 key must be rejected.
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(attacker): %v", err)
	}
	forgedSnap, err := admin.Policy().Snapshot(3, now.Add(DefaultPolicyTTL))
	if err != nil {
		t.Fatalf("Snapshot(v3): %v", err)
	}
	forgedEnv, err := owner.Sign(forgedSnap, attackerPriv, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("Sign(forged): %v", err)
	}
	if _, _, err := syncer.Apply(forgedEnv, now.Add(3*time.Minute)); err == nil {
		t.Fatal("expected PolicySyncer.Apply to reject forged signature from different key")
	}

	// Expired snapshot must be rejected even if authentically signed.
	if _, _, err := syncer.Apply(envV2, now.Add(DefaultPolicyTTL+time.Hour)); err == nil {
		t.Fatal("expected PolicySyncer.Apply to reject expired authorization")
	}

	// Active policy must remain v2 after all rejected attempts.
	curEnv, curVer, ok := syncer.Current()
	if !ok || curVer.Checkpoint.Version != 2 || !bytes.Equal(curEnv.Signature, envV2.Signature) {
		t.Fatalf("expected active policy to remain v2, got ok=%v ver=%v", ok, curVer)
	}
}

func TestRecoverAdminPreservesOrCreatesPolicyAndSupersedesV1(t *testing.T) {
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	origAdminKey := mustNodeKey(t)
	newAdminKey := mustNodeKey(t)

	orig, err := CreateNetwork(origAdminKey, "orig-admin", true, now)
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	blob, err := ExportRecovery(orig.OwnerPrivateKey(), orig.RendezvousKey(), "recover-pass")
	if err != nil {
		t.Fatalf("ExportRecovery: %v", err)
	}
	priv, rvKey, err := ImportRecovery(blob, "recover-pass")
	if err != nil {
		t.Fatalf("ImportRecovery: %v", err)
	}

	// 1. Fresh recovery without existing policy supersedes v1 with v2.
	fresh, err := RecoverAdmin(priv, rvKey, newAdminKey, "fresh-admin", true, nil, 0, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("RecoverAdmin(fresh): %v", err)
	}
	freshEnv, freshVer := fresh.CurrentAuthorization()
	if freshVer.Checkpoint.Version != 2 {
		t.Fatalf("fresh recovered version = %d, want 2", freshVer.Checkpoint.Version)
	}
	if !freshVer.Contains(newAdminKey) {
		t.Fatal("fresh recovered policy missing new admin node")
	}

	// Verify an existing peer with v1 accepts freshEnv v2.
	syncer := NewPolicySyncer(orig.Trust())
	v1Env, _ := orig.CurrentAuthorization()
	if _, _, err := syncer.Apply(v1Env, now); err != nil {
		t.Fatalf("Apply(v1): %v", err)
	}
	if applied, _, err := syncer.Apply(freshEnv, now.Add(2*time.Minute)); err != nil || !applied {
		t.Fatalf("Apply(recovered v2): applied=%v err=%v", applied, err)
	}

	// 2. Recovery preserving existing policy keeps original members, adds new admin, and honors minVersion.
	origPol := orig.Policy()
	preserved, err := RecoverAdmin(priv, rvKey, newAdminKey, "promoted-admin", true, &origPol, 5, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("RecoverAdmin(preserved): %v", err)
	}
	_, presVer := preserved.CurrentAuthorization()
	if presVer.Checkpoint.Version != 5 {
		t.Fatalf("preserved recovered version = %d, want 5", presVer.Checkpoint.Version)
	}
	if !presVer.Contains(origAdminKey) || !presVer.Contains(newAdminKey) {
		t.Fatalf("preserved policy missing expected members: %+v", presVer.Snapshot.Members)
	}
}

func TestUpdatePolicyRequiresAdmission(t *testing.T) {
	now := time.Now().UTC()
	self, peer := mustNodeKey(t), mustNodeKey(t)
	admin, err := CreateNetwork(self, "admin", true, now)
	if err != nil {
		t.Fatal(err)
	}
	inv, _, err := admin.CreateInvite(time.Minute, false, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if approved, _, err := admin.HandleJoinRequest(peer, "laptop", inv.JoinCode, now); err != nil || approved {
		t.Fatalf("queue join: approved=%v err=%v", approved, err)
	}
	// Supply a valid member record, but without committing its approval.
	draft := admin.Fork()
	if _, err := draft.ApprovePending(peer, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := admin.UpdatePolicy(draft.Policy(), self, now); err == nil {
		t.Fatal("accepted an unapproved member through a policy edit")
	}
	_, verified := admin.CurrentAuthorization()
	if verified.Contains(peer) || verified.Checkpoint.Version != 1 || !admin.SamePending(peer, "laptop", inv.JoinCode) || admin.Admissions().Codes[inv.JoinCode].Used {
		t.Fatal("rejected edit changed membership or consumed an admission")
	}
	if _, err := admin.ApprovePending(peer, now); err != nil {
		t.Fatal(err)
	}
	admissions := admin.Admissions()
	if len(admissions.Pending) != 0 || !admissions.Codes[inv.JoinCode].Used || admissions.UsedBy[inv.JoinCode] != peer {
		t.Fatal("approval did not resolve the pending request and consume its invite")
	}
}

func TestUpdatePolicySignsACLAndProtectsAdmin(t *testing.T) {
	now := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	adminKey := mustNodeKey(t)
	peerKey := mustNodeKey(t)

	admin, err := CreateNetwork(adminKey, "admin-phone", true, now)
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	inv, _, err := admin.CreateInvite(5*time.Minute, true, nil, nil, now)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if approved, _, err := admin.HandleJoinRequest(peerKey, "peer-laptop", inv.JoinCode, now); err != nil || !approved {
		t.Fatalf("HandleJoinRequest: approved=%v err=%v", approved, err)
	}

	// Reject removing the active admin node.
	withoutAdmin := admin.Policy()
	withoutAdmin.Members = withoutAdmin.Members[1:]
	if _, _, err := admin.UpdatePolicy(withoutAdmin, adminKey, now.Add(time.Minute)); err == nil {
		t.Fatal("expected error when removing active admin from decentralized policy")
	}

	// Sign an updated ACL policy and remove peerKey in one atomic update.
	updated := admin.Policy()
	updated.Members = updated.Members[:1]
	updated.ACL.ACLs = []types.ACLGrantEntry{
		{Action: "accept", Src: []string{"*"}, Dst: []string{"*:443"}},
	}
	env, removed, err := admin.UpdatePolicy(updated, adminKey, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	if len(removed) != 1 || removed[0] != peerKey {
		t.Fatalf("removed = %v, want [%v]", removed, peerKey)
	}

	syncer := NewPolicySyncer(admin.Trust())
	applied, ver, err := syncer.Apply(env, now.Add(2*time.Minute))
	if err != nil || !applied {
		t.Fatalf("syncer.Apply: applied=%v err=%v", applied, err)
	}
	if ver.Checkpoint.Version != 3 {
		t.Fatalf("version = %d, want 3", ver.Checkpoint.Version)
	}
	if !ver.Contains(adminKey) || ver.Contains(peerKey) {
		t.Fatalf("unexpected members after UpdatePolicy: %+v", ver.Snapshot.Members)
	}
}
