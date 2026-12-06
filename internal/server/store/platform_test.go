package store

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestPlatformStoreMemory(t *testing.T) {
	ctx := t.Context()
	ps, err := OpenPlatformStore(ctx, PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	if ps.Driver() != "memory" {
		t.Fatalf("expected memory driver, got %q", ps.Driver())
	}
	runPlatformContractSuite(t, ps, nil)
}

func TestPlatformStoreSQLiteWAL(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "private", "platform.sqlite")
	openFn := func() *PlatformStore {
		ps, err := OpenPlatformStore(ctx, PlatformConfig{DSN: dbPath})
		if err != nil {
			t.Fatalf("open sqlite platform store: %v", err)
		}
		return ps
	}
	ps := openFn()
	t.Cleanup(func() { _ = ps.Close() })
	if ps.Driver() != "sqlite" {
		t.Fatalf("expected sqlite driver, got %q", ps.Driver())
	}
	// Verify WAL journal mode is active on SQLite.
	var journalMode string
	if err := ps.writeDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected WAL journal mode, got %q", journalMode)
	}
	runPlatformContractSuite(t, ps, openFn)
}

func TestPostgresPlatformContract(t *testing.T) {
	dsn := os.Getenv("ACKTIER_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ACKTIER_TEST_PG_DSN not set; skipping live PostgreSQL contract suite")
	}
	ctx := t.Context()
	openFn := func() *PlatformStore {
		ps, err := OpenPlatformStore(ctx, PlatformConfig{Driver: "postgres", DSN: dsn})
		if err != nil {
			t.Fatalf("open postgres platform store: %v", err)
		}
		return ps
	}
	ps := openFn()
	if ps.Driver() != "postgres" {
		t.Fatalf("expected postgres driver, got %q", ps.Driver())
	}
	runPlatformContractSuite(t, ps, openFn)

	// Cross-instance LISTEN/NOTIFY reload test on live PostgreSQL.
	psA := openFn()
	defer psA.Close()
	psB := openFn()
	defer psB.Close()

	slug := "pgsync-" + randomHex(4)
	rec, err := psA.CreateTenant(ctx, CreateTenantRequest{Slug: slug, Name: "PG Sync"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = psA.DeleteTenant(ctx, rec.ID) }()

	stA, err := psA.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := psB.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}

	notified := make(chan string, 4)
	unsub := psB.SubscribeTenantChanges(func(tid, kind string) {
		if tid == rec.ID {
			notified <- kind
		}
	})
	defer unsub()

	// Wait briefly for psB's LISTEN loop to attach.
	time.Sleep(300 * time.Millisecond)

	pak, err := stA.CreatePreAuthKey("cross-instance", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-notified:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for PG LISTEN/NOTIFY event on peer instance")
	}
	keys := stB.ListPreAuthKeys()
	if len(keys) != 1 || keys[0].ID != pak.ID {
		t.Fatalf("peer instance did not reload tenant after PG NOTIFY: %+v", keys)
	}
}

func runPlatformContractSuite(t *testing.T, ps *PlatformStore, reopen func() *PlatformStore) {
	t.Helper()
	ctx := t.Context()
	suffix := randomHex(4)

	// 1. Default tenant exists and invalid/reserved slugs are rejected.
	if def := ps.DefaultTenant(); def == nil || def.TenantID() != DefaultTenantID {
		t.Fatalf("missing default tenant: %v", def)
	}
	for _, bad := range []string{"", "UPPER", "-lead", "trail-", "a_b", "admin", "api", "system"} {
		if _, err := ps.CreateTenant(ctx, CreateTenantRequest{Slug: bad, Name: "Bad"}); !errors.Is(err, ErrInvalidTenantSlug) {
			t.Fatalf("slug %q expected ErrInvalidTenantSlug, got %v", bad, err)
		}
	}

	// 2. Create Tenant A & Tenant B and verify resolution + duplicate slug rejection.
	var eventsMu sync.Mutex
	var events []string
	unsub := ps.SubscribeTenantChanges(func(tid, kind string) {
		eventsMu.Lock()
		events = append(events, tid+":"+kind)
		eventsMu.Unlock()
	})
	defer unsub()

	slugA := "acme-" + suffix
	slugB := "beta-" + suffix
	tenantA, err := ps.CreateTenant(ctx, CreateTenantRequest{Slug: slugA, Name: "Acme Corp", MaxNodes: 50, MaxRelayMbps: 100})
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := ps.CreateTenant(ctx, CreateTenantRequest{Slug: slugB, Name: "Beta Labs"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.CreateTenant(ctx, CreateTenantRequest{Slug: slugA, Name: "Dup"}); !errors.Is(err, ErrTenantExists) {
		t.Fatalf("duplicate slug expected ErrTenantExists, got %v", err)
	}
	gotA, err := ps.ResolveTenantBySlug(ctx, slugA)
	if err != nil || gotA.ID != tenantA.ID || gotA.MaxNodes != 50 {
		t.Fatalf("ResolveTenantBySlug(%s): %+v, %v", slugA, gotA, err)
	}

	stA, err := ps.Tenant(tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := ps.Tenant(tenantB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stA.TenantID() != tenantA.ID || stB.TenantID() != tenantB.ID {
		t.Fatalf("unexpected TenantID: %q / %q", stA.TenantID(), stB.TenantID())
	}

	// 3. Cross-tenant isolation: IDENTICAL MachineKey, NodeKey, Hostname/Name, Draft, Inventory across A & B.
	sharedMK := types.PublicKey{1, 2, 3, 4}
	sharedNK := types.PublicKey{5, 6, 7, 8}
	pakA, err := stA.CreatePreAuthKey("shared-label", true, false, []string{"tag:a"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pakB, err := stB.CreatePreAuthKey("shared-label", true, false, []string{"tag:b"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	poolA := ipam.NewAllocator(ipam.DefaultIPv4Prefix, ipam.DefaultIPv6Prefix)
	poolB := ipam.NewAllocator(ipam.DefaultIPv4Prefix, ipam.DefaultIPv6Prefix)
	nodeA, _, err := stA.RegisterNode(types.RegisterRequest{
		MachineKey: sharedMK, NodeKey: sharedNK, Hostname: "edge-box", AuthKey: pakA.Key,
	}, "", poolA.Allocate, poolA.Release)
	if err != nil {
		t.Fatalf("register in tenant A: %v", err)
	}
	nodeB, _, err := stB.RegisterNode(types.RegisterRequest{
		MachineKey: sharedMK, NodeKey: sharedNK, Hostname: "edge-box", AuthKey: pakB.Key,
	}, "", poolB.Allocate, poolB.Release)
	if err != nil {
		t.Fatalf("register identical keys/name in tenant B: %v", err)
	}
	if nodeA.Node.Name != "edge-box" || nodeB.Node.Name != "edge-box" {
		t.Fatalf("expected independent identical names, got %q and %q", nodeA.Node.Name, nodeB.Node.Name)
	}
	// Token from Tenant A must NOT authenticate against Tenant B!
	if _, ok := stB.AuthenticateNode(sharedNK, nodeA.NodeToken); ok {
		t.Fatal("tenant A node token authenticated against tenant B")
	}
	if got, ok := stA.AuthenticateNode(sharedNK, nodeA.NodeToken); !ok || got.Node.ID != nodeA.Node.ID {
		t.Fatal("tenant A O(1) AuthenticateNode failed")
	}
	if got, ok := stB.AuthenticateNode(sharedNK, nodeB.NodeToken); !ok || got.Node.ID != nodeB.Node.ID {
		t.Fatal("tenant B O(1) AuthenticateNode failed")
	}
	if err := stA.SetInventory(Inventory{NodeKey: sharedNK, Note: "inv-A"}); err != nil {
		t.Fatal(err)
	}
	if err := stB.SetInventory(Inventory{NodeKey: sharedNK, Note: "inv-B"}); err != nil {
		t.Fatal(err)
	}
	if inv, ok := stA.Inventory(sharedNK); !ok || inv.Note != "inv-A" {
		t.Fatalf("tenant A inventory mismatch: %+v", inv)
	}
	if inv, ok := stB.Inventory(sharedNK); !ok || inv.Note != "inv-B" {
		t.Fatalf("tenant B inventory mismatch: %+v", inv)
	}

	// Verify O(1) index stays accurate after RekeyNode and DeleteNode.
	newKeyA := types.PublicKey{9, 9, 9, 9}
	rekeyedA, _, err := stA.RekeyNode(nodeA.Node.ID, types.PublicKey{}, newKeyA)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stA.AuthenticateNode(sharedNK, rekeyedA.NodeToken); ok {
		t.Fatal("old key still indexed after RekeyNode")
	}
	if _, ok := stA.AuthenticateNode(newKeyA, rekeyedA.NodeToken); !ok {
		t.Fatal("new key not indexed after RekeyNode")
	}
	// Tenant B's sharedNK must still authenticate untouched!
	if _, ok := stB.AuthenticateNode(sharedNK, nodeB.NodeToken); !ok {
		t.Fatal("tenant A rekey affected tenant B node")
	}

	// 4. Audit pruning strictly per-tenant.
	if err := stB.AppendAudit(AuditEntry{Actor: "admin", Action: "beta.keep", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	for i := range maxAuditEntries + 15 {
		if err := stA.AppendAudit(AuditEntry{Actor: "admin", Action: fmt.Sprintf("acme.evt.%d", i), Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := stA.Audit(); len(got) != maxAuditEntries {
		t.Fatalf("tenant A audit len = %d, want %d", len(got), maxAuditEntries)
	}
	if got := stB.Audit(); len(got) != 1 || got[0].Action != "beta.keep" {
		t.Fatalf("tenant A audit flood affected tenant B audit: %+v", got)
	}

	// 5. ResolveTenantByNetworkID + EncryptedSignerKey persistence.
	pubA, signerA, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trustA := owner.NewTrust(pubA, 1)
	if err := stA.PrepareManagedOwner(trustA); err != nil {
		t.Fatal(err)
	}
	sealedKey := []byte("sealed-aes-gcm-ciphertext-v1-acme")
	if err := stA.SetEncryptedSignerKey(sealedKey); err != nil {
		t.Fatal(err)
	}
	if got := stA.EncryptedSignerKey(); !bytes.Equal(got, sealedKey) {
		t.Fatalf("EncryptedSignerKey mismatch: %q", got)
	}
	now := time.Now().UTC()
	polA := owner.Policy{}
	snapA, err := polA.Snapshot(1, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	envA, err := owner.Sign(snapA, signerA, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stA.CompleteManagedOwner(trustA, envA, Draft{Name: "init", Policy: polA}, now); err != nil {
		t.Fatal(err)
	}
	if got := stA.EncryptedSignerKey(); !bytes.Equal(got, sealedKey) {
		t.Fatalf("CompleteManagedOwner lost EncryptedSignerKey: %q", got)
	}
	resolvedByNet, err := ps.ResolveTenantByNetworkID(ctx, trustA.NetworkID())
	if err != nil || resolvedByNet.ID != tenantA.ID {
		t.Fatalf("ResolveTenantByNetworkID: %+v, %v", resolvedByNet, err)
	}

	// 6. ResolveTenantByPairingHash.
	pairHash := hashCredential("pair-secret-" + suffix)
	if err := stB.BeginTrustedNodePairing(pairHash, now.Add(15*time.Minute), AuditEntry{Actor: "admin", Action: "pair.begin", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	resolvedByPair, err := ps.ResolveTenantByPairingHash(ctx, pairHash, now)
	if err != nil || resolvedByPair.ID != tenantB.ID {
		t.Fatalf("ResolveTenantByPairingHash: %+v, %v", resolvedByPair, err)
	}
	if _, err := ps.ResolveTenantByPairingHash(ctx, pairHash, now.Add(time.Hour)); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("expired pairing hash expected ErrTenantNotFound, got %v", err)
	}

	// 7. UpdateTenant + platform CFTunnel + microsecond-safe UpdatedAt CAS.
	updA, err := ps.UpdateTenant(ctx, tenantA.ID, func(tr *TenantRecord) error {
		tr.Name = "Acme Updated"
		tr.MaxNodes = 200
		tr.MaxRelayMbps = 500
		return nil
	})
	if err != nil || updA.Name != "Acme Updated" || updA.MaxNodes != 200 || updA.Revision <= tenantA.Revision {
		t.Fatalf("UpdateTenant: %+v, %v", updA, err)
	}
	if err := ps.SaveCFTunnel(CFTunnelConfig{Mode: "named", Token: "cf-tok-1", PublicHost: "center.example.com", AutoDownload: true}); err != nil {
		t.Fatal(err)
	}
	cf1, ok := ps.CFTunnel()
	if !ok || cf1.Mode != "named" || cf1.Revision != 1 {
		t.Fatalf("platform CFTunnel: %+v, ok=%v", cf1, ok)
	}
	if err := ps.SaveCFTunnel(CFTunnelConfig{Mode: "quick", AutoDownload: false}); err != nil {
		t.Fatal(err)
	}
	cf2, _ := ps.CFTunnel()
	if cf2.Revision != 2 || cf2.UpdatedAt.Sub(cf1.UpdatedAt) < time.Microsecond || !cf2.UpdatedAt.Truncate(time.Microsecond).Equal(cf2.UpdatedAt) {
		t.Fatalf("platform CFTunnel microsecond monotonicity failed: %v -> %v (rev %d)", cf1.UpdatedAt, cf2.UpdatedAt, cf2.Revision)
	}

	// Microsecond-safe Draft & AdminPassword CAS back-to-back.
	draft, err := stA.SaveDraft(Draft{Name: "cas-draft", BaseVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	prevAt := draft.UpdatedAt
	for i := range 5 {
		draft.Note = fmt.Sprintf("rev-%d", i)
		nextDraft, err := stA.UpdateDraft(draft)
		if err != nil {
			t.Fatalf("UpdateDraft %d: %v", i, err)
		}
		if nextDraft.UpdatedAt.Sub(prevAt) < time.Microsecond || !nextDraft.UpdatedAt.Truncate(time.Microsecond).Equal(nextDraft.UpdatedAt) {
			t.Fatalf("draft UpdatedAt not microsecond monotonic: %v -> %v", prevAt, nextDraft.UpdatedAt)
		}
		if _, err := stA.UpdateDraft(draft); !errors.Is(err, ErrDraftChanged) {
			t.Fatalf("stale draft CAS expected ErrDraftChanged, got %v", err)
		}
		prevAt = nextDraft.UpdatedAt
		draft = nextDraft
	}

	// 8. Concurrent single-use PreAuthKey race.
	singleKey, err := stA.CreatePreAuthKey("single-race", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := types.RegisterRequest{
				MachineKey: types.PublicKey{byte(50 + idx), 1},
				NodeKey:    types.PublicKey{byte(70 + idx), 1},
				AuthKey:    singleKey.Key,
			}
			_, _, rerr := stA.RegisterNode(req, "", poolA.Allocate, poolA.Release)
			if rerr == nil {
				admitted.Add(1)
			} else if !errors.Is(rerr, ErrInvalidAuthKey) {
				t.Errorf("unexpected concurrent register error: %v", rerr)
			}
		}(i)
	}
	wg.Wait()
	if admitted.Load() != 1 {
		t.Fatalf("single-use key race admitted %d nodes, want 1", admitted.Load())
	}

	// 9. RBAC Users CRUD, PasswordGen bump, tenant binding, disabled rejection, bootstrap super_admin.
	adminName := "super-" + suffix
	tenantAdminName := "alice-" + suffix
	pass1 := "strong-password-one!"
	pass2 := "strong-password-two!"
	uSuper, err := ps.CreateUser(ctx, adminName, pass1, RoleSuperAdmin, nil)
	if err != nil || uSuper.Role != RoleSuperAdmin || uSuper.PasswordGen != 1 {
		t.Fatalf("CreateUser super: %+v, %v", uSuper, err)
	}
	uTenant, err := ps.CreateUser(ctx, tenantAdminName, pass1, RoleTenantAdmin, []string{tenantA.ID, tenantB.ID})
	if err != nil || len(uTenant.TenantIDs) != 2 {
		t.Fatalf("CreateUser tenant_admin: %+v, %v", uTenant, err)
	}
	if _, err := ps.CreateUser(ctx, strings.ToUpper(tenantAdminName), pass1, RoleTenantAdmin, []string{tenantA.ID}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("case-insensitive duplicate username expected ErrUserExists, got %v", err)
	}
	if _, err := ps.CreateUser(ctx, "weak-"+suffix, "short", RoleTenantAdmin, nil); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password expected ErrWeakPassword, got %v", err)
	}
	if _, err := ps.CreateUser(ctx, "badrole-"+suffix, pass1, "root", nil); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("bad role expected ErrInvalidRole, got %v", err)
	}
	if _, err := ps.CreateUser(ctx, "badt-"+suffix, pass1, RoleTenantAdmin, []string{"nonexistent"}); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("nonexistent tenant expected ErrTenantNotFound, got %v", err)
	}
	if gotU, err := ps.AuthenticateUser(ctx, strings.ToUpper(tenantAdminName), pass1); err != nil || gotU.ID != uTenant.ID {
		t.Fatalf("AuthenticateUser: %+v, %v", gotU, err)
	}
	if _, err := ps.AuthenticateUser(ctx, tenantAdminName, "wrong-password-123"); !errors.Is(err, ErrUserAuth) {
		t.Fatalf("wrong password expected ErrUserAuth, got %v", err)
	}
	rotatedU, err := ps.SetUserPassword(ctx, uTenant.ID, pass2)
	if err != nil || rotatedU.PasswordGen != 2 {
		t.Fatalf("SetUserPassword: %+v, %v", rotatedU, err)
	}
	if _, err := ps.AuthenticateUser(ctx, tenantAdminName, pass1); !errors.Is(err, ErrUserAuth) {
		t.Fatalf("old password still accepted: %v", err)
	}
	if _, err := ps.AuthenticateUser(ctx, tenantAdminName, pass2); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
	disabled := true
	boundOnlyA := []string{tenantA.ID}
	updU, err := ps.UpdateUser(ctx, uTenant.ID, UpdateUserRequest{TenantIDs: &boundOnlyA, Disabled: &disabled})
	if err != nil || !updU.Disabled || !slices.Equal(updU.TenantIDs, boundOnlyA) {
		t.Fatalf("UpdateUser: %+v, %v", updU, err)
	}
	if _, err := ps.AuthenticateUser(ctx, tenantAdminName, pass2); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled user expected ErrUserDisabled, got %v", err)
	}

	// 10. Reload & Reopen persistence verification (for SQLite & Postgres).
	if err := stA.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := stA.EncryptedSignerKey(); !bytes.Equal(got, sealedKey) {
		t.Fatalf("Reload lost EncryptedSignerKey: %q", got)
	}
	if _, ok := stA.AuthenticateNode(newKeyA, rekeyedA.NodeToken); !ok {
		t.Fatal("Reload lost node index or node credentials")
	}

	if reopen != nil {
		if err := ps.Close(); err != nil {
			t.Fatal(err)
		}
		ps = reopen()
		defer ps.Close()

		if cfAfter, ok := ps.CFTunnel(); !ok || cfAfter.Mode != "quick" || cfAfter.Revision != 2 {
			t.Fatalf("platform CFTunnel lost across reopen: %+v, ok=%v", cfAfter, ok)
		}
		if resNet, err := ps.ResolveTenantByNetworkID(ctx, trustA.NetworkID()); err != nil || resNet.ID != tenantA.ID {
			t.Fatalf("ResolveTenantByNetworkID across reopen: %+v, %v", resNet, err)
		}
		stA2, err := ps.Tenant(tenantA.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := stA2.EncryptedSignerKey(); !bytes.Equal(got, sealedKey) {
			t.Fatalf("EncryptedSignerKey lost across reopen: %q", got)
		}
		if gotAudit := stA2.Audit(); len(gotAudit) != maxAuditEntries {
			t.Fatalf("tenant A audit len across reopen = %d, want %d", len(gotAudit), maxAuditEntries)
		}
		if gotU, err := ps.GetUserByUsername(ctx, tenantAdminName); err != nil || !gotU.Disabled || gotU.PasswordGen != 2 || !slices.Equal(gotU.TenantIDs, boundOnlyA) {
			t.Fatalf("user state lost across reopen: %+v, %v", gotU, err)
		}
	}

	// 11. DeleteTenant cascade cleanup & default tenant protection.
	if err := ps.DeleteTenant(ctx, DefaultTenantID); !errors.Is(err, ErrCannotDeleteTenant) {
		t.Fatalf("deleting default tenant expected ErrCannotDeleteTenant, got %v", err)
	}
	if err := ps.DeleteTenant(ctx, tenantB.ID); err != nil {
		t.Fatalf("DeleteTenant B: %v", err)
	}
	if _, err := ps.GetTenant(ctx, tenantB.ID); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("deleted tenant still found: %v", err)
	}
	if _, err := ps.Tenant(tenantB.ID); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("deleted tenant FileStore still accessible: %v", err)
	}
	if err := ps.DeleteTenant(ctx, tenantA.ID); err != nil {
		t.Fatalf("DeleteTenant A: %v", err)
	}
	// User bound to tenant A should have empty TenantIDs after cascade delete.
	afterDelU, err := ps.GetUser(ctx, uTenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterDelU.TenantIDs) != 0 {
		t.Fatalf("expected user tenant bindings cascade-deleted, got %+v", afterDelU.TenantIDs)
	}
	if err := ps.DeleteUser(ctx, uTenant.ID); err != nil {
		t.Fatal(err)
	}
	if err := ps.DeleteUser(ctx, uSuper.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.GetUser(ctx, uSuper.ID); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("deleted user still found: %v", err)
	}
	eventsMu.Lock()
	if len(events) == 0 {
		eventsMu.Unlock()
		t.Fatal("expected SubscribeTenantChanges to receive events")
	}
	eventsMu.Unlock()
}

func TestSQLiteLegacyV0AutoMigration(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "private", "legacy.sqlite")

	// Build a rich legacy v0 SQLite database via NewFileStore.
	legacy, err := NewFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, ownerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, ctlKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	if err := legacy.ConfigureOwner(trust); err != nil {
		t.Fatal(err)
	}
	const adminPass = "legacy-center-password!"
	if err := legacy.SetAdminPassword(adminPass); err != nil {
		t.Fatal(err)
	}
	ctlTrust, err := owner.NewControllerTrust(trust, ctlKey, "ops-ctl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.EnableControllerDelegation(ctlTrust); err != nil {
		t.Fatal(err)
	}
	if err := legacy.SaveCFTunnel(CFTunnelConfig{Mode: "named", Token: "legacy-cf-tok", PublicHost: "legacy.example.com", AutoDownload: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	env1 := authorizedEnvelope(t, ownerKey, 1, now)
	env2 := authorizedEnvelope(t, ownerKey, 2, now)
	if _, _, err := legacy.PublishOwner(env1, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := legacy.PublishOwner(env2, now); err != nil {
		t.Fatal(err)
	}
	draft, err := legacy.SaveDraft(Draft{Name: "legacy-draft", BaseVersion: 2})
	if err != nil {
		t.Fatal(err)
	}
	usedKey, err := legacy.CreatePreAuthKey("used", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	revokedKey, err := legacy.CreatePreAuthKey("revoked", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.RevokePreAuthKey(revokedKey.ID); err != nil {
		t.Fatal(err)
	}
	pool := ipam.NewAllocator(ipam.DefaultIPv4Prefix, ipam.DefaultIPv6Prefix)
	mk := types.PublicKey{21}
	nk1 := types.PublicKey{22}
	nk2 := types.PublicKey{23}
	node, _, err := legacy.RegisterNode(types.RegisterRequest{MachineKey: mk, NodeKey: nk1, Hostname: "legacy-host", AuthKey: usedKey.Key}, "", pool.Allocate, pool.Release)
	if err != nil {
		t.Fatal(err)
	}
	rekeyed, _, err := legacy.RekeyNode(node.Node.ID, types.PublicKey{}, nk2)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.SetInventory(Inventory{NodeKey: nk2, Note: "legacy-inv", Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}); err != nil {
		t.Fatal(err)
	}
	if err := legacy.AppendAudit(AuditEntry{Actor: "admin", Action: "legacy.marker", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	legacyHash := *legacy.data.AdminPassword
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	// Open the exact same legacy SQLite file via OpenPlatformStore -> automatic lossless v0->v1 migration!
	ps, err := OpenPlatformStore(ctx, PlatformConfig{DSN: dbPath})
	if err != nil {
		t.Fatalf("OpenPlatformStore on legacy v0 DB failed: %v", err)
	}
	defer ps.Close()

	// Verify NetworkID index was populated during migration.
	resolved, err := ps.ResolveTenantByNetworkID(ctx, trust.NetworkID())
	if err != nil || resolved.ID != DefaultTenantID {
		t.Fatalf("ResolveTenantByNetworkID after v0 migration: %+v, %v", resolved, err)
	}
	// Verify platform CFTunnel migrated.
	if cf, ok := ps.CFTunnel(); !ok || cf.Mode != "named" || cf.Token != "legacy-cf-tok" || cf.PublicHost != "legacy.example.com" {
		t.Fatalf("platform CFTunnel after v0 migration: %+v, ok=%v", cf, ok)
	}
	// Verify default tenant contents byte-for-byte.
	def := ps.DefaultTenant()
	if def == nil {
		t.Fatal("default tenant nil after migration")
	}
	if gotTrust, ok := def.OwnerTrust(); !ok || gotTrust != trust {
		t.Fatalf("owner trust mismatch: %+v", gotTrust)
	}
	if !def.VerifyAdminPassword(adminPass) {
		t.Fatal("legacy admin password lost after migration")
	}
	if def.ControllerDelegation().PublicKey != ctlTrust.PublicKey {
		t.Fatal("controller delegation lost after migration")
	}
	pubs := def.Publications()
	if len(pubs) != 2 || pubs[0].Version != 2 ||
		!bytes.Equal(pubs[0].Envelope.Payload, env2.Payload) ||
		!bytes.Equal(pubs[0].Envelope.Signature, env2.Signature) ||
		!bytes.Equal(pubs[1].Envelope.Payload, env1.Payload) ||
		!bytes.Equal(pubs[1].Envelope.Signature, env1.Signature) {
		t.Fatalf("signed publication bytes altered or lost during migration: %+v", pubs)
	}
	if gotNode, ok := def.AuthenticateNode(nk2, rekeyed.NodeToken); !ok || gotNode.Node.ID != node.Node.ID || gotNode.Node.Name != "legacy-host" {
		t.Fatalf("node auth failed after migration: %+v, ok=%v", gotNode, ok)
	}
	// Retired key nk1 must still be rejected.
	reusableKey, err := def.CreatePreAuthKey("post-mig", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := def.RegisterNode(types.RegisterRequest{MachineKey: types.PublicKey{99}, NodeKey: nk1, AuthKey: reusableKey.Key}, "", pool.Allocate, pool.Release); !errors.Is(err, ErrKeyConflict) {
		t.Fatalf("retired key from v0 was not preserved: %v", err)
	}
	// NextNodeID must have been preserved (> node.Node.ID).
	postNode, _, err := def.RegisterNode(types.RegisterRequest{MachineKey: types.PublicKey{100}, NodeKey: types.PublicKey{101}, AuthKey: reusableKey.Key}, "", pool.Allocate, pool.Release)
	if err != nil || postNode.Node.ID != node.Node.ID+1 {
		t.Fatalf("NextNodeID lost after migration: got %d, want %d (err=%v)", postNode.Node.ID, node.Node.ID+1, err)
	}
	if d, err := def.GetDraft(draft.ID); err != nil || d.Name != "legacy-draft" {
		t.Fatalf("draft lost after migration: %+v, %v", d, err)
	}
	if inv, ok := def.Inventory(nk2); !ok || inv.Note != "legacy-inv" {
		t.Fatalf("inventory lost after migration: %+v", inv)
	}
	audit := def.Audit()
	foundMarker := false
	for _, e := range audit {
		if e.Action == "legacy.marker" {
			foundMarker = true
			break
		}
	}
	if !foundMarker {
		t.Fatalf("legacy audit entries lost after migration: %+v", audit)
	}
	// Bootstrap super_admin from legacy hash (idempotent).
	if err := ps.EnsureBootstrapSuperAdmin(ctx, "admin", &legacyHash); err != nil {
		t.Fatal(err)
	}
	if err := ps.EnsureBootstrapSuperAdmin(ctx, "admin", &legacyHash); err != nil {
		t.Fatal(err)
	}
	if u, err := ps.AuthenticateUser(ctx, "admin", adminPass); err != nil || u.Role != RoleSuperAdmin {
		t.Fatalf("bootstrap super_admin auth failed: %+v, %v", u, err)
	}
}

func TestPostgresDialectRebindAndMigrations(t *testing.T) {
	pg := postgresDialect{}
	if pg.Name() != "postgres" {
		t.Fatalf("unexpected dialect name %q", pg.Name())
	}
	cases := []struct {
		in, want string
	}{
		{"SELECT 1", "SELECT 1"},
		{"SELECT * FROM tenants WHERE id = ? AND status = ?", "SELECT * FROM tenants WHERE id = $1 AND status = $2"},
		{"SELECT '?' AS literal, 'it''s ?' AS escaped FROM t WHERE a = ? AND b = ?", "SELECT '?' AS literal, 'it''s ?' AS escaped FROM t WHERE a = $1 AND b = $2"},
	}
	for _, tc := range cases {
		if got := pg.Rebind(tc.in); got != tc.want {
			t.Errorf("Rebind(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	requiredTables := []string{
		"schema_migrations",
		"tenants",
		"users",
		"user_tenants",
		"platform_settings",
		"tenant_settings",
		"tenant_nodes",
		"tenant_pre_auth_keys",
		"tenant_retired_keys",
		"tenant_drafts",
		"tenant_inventory",
		"tenant_publications",
		"tenant_audit",
	}
	for _, d := range []Dialect{sqliteDialect{}, postgresDialect{}} {
		sqlText, err := d.MigrationSQL(1)
		if err != nil {
			t.Fatalf("%s MigrationSQL(1): %v", d.Name(), err)
		}
		for _, tbl := range requiredTables {
			if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+tbl) {
				t.Errorf("%s migration missing table %s", d.Name(), tbl)
			}
		}
	}

	if tid, kind := parsePGNotifyPayload("t_1234:owner"); tid != "t_1234" || kind != "owner" {
		t.Fatalf("parsePGNotifyPayload: %q, %q", tid, kind)
	}
	if tid, kind := parsePGNotifyPayload("default"); tid != "default" || kind != "update" {
		t.Fatalf("parsePGNotifyPayload without kind: %q, %q", tid, kind)
	}
}
