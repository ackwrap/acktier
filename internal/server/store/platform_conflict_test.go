package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/internal/server/vault"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestStaleTenantRegistrationCannotOverwriteNode(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		checkStaleRegistration(t, PlatformConfig{DSN: filepath.Join(t.TempDir(), "db", "tenants.sqlite")})
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		dsn := os.Getenv("ACKTIER_TEST_PG_DSN")
		if dsn == "" {
			t.Skip("ACKTIER_TEST_PG_DSN not set")
		}
		checkStaleRegistration(t, PlatformConfig{Driver: "postgres", DSN: dsn})
	})
}

func checkStaleRegistration(t *testing.T, cfg PlatformConfig) {
	t.Helper()
	open := func() *PlatformStore {
		ps, err := OpenPlatformStore(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ps.Close() })
		return ps
	}
	a := open()
	rec, err := a.CreateTenant(t.Context(), CreateTenantRequest{Slug: "race-" + randomHex(5), MaxNodes: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.DeleteTenant(t.Context(), rec.ID) }()
	first, err := a.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := first.CreatePreAuthKey("enroll", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b := open()
	if b.listenStop != nil {
		b.listenStop()
		<-b.listenDone
	}
	second, err := b.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	register := func(st *FileStore, id byte) (StoredNode, error) {
		// A cold process has no allocator history from other writers.
		pool := ipam.NewAllocator(ipam.DefaultIPv4Prefix, ipam.DefaultIPv6Prefix)
		sn, _, err := st.RegisterNode(types.RegisterRequest{MachineKey: types.PublicKey{id}, NodeKey: types.PublicKey{id, 1}, AuthKey: key.Key}, "", pool.Allocate, pool.Release)
		return sn, err
	}
	node, err := register(first, 1)
	if err != nil {
		t.Fatal(err)
	}
	tagged, err := vault.GenerateTenantToken(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tid, ok := vault.ParseTenantToken(tagged); !ok || tid != rec.ID {
		t.Fatal("token does not resolve to the created tenant")
	}
	if _, err := register(second, 2); !errors.Is(err, ErrTenantStateChanged) {
		t.Fatalf("stale registration: %v", err)
	}
	next, err := register(second, 2)
	if err != nil || next.Node.ID == node.Node.ID || next.Node.IPv4 == node.Node.IPv4 {
		t.Fatalf("retry after conflict: id=%v, err=%v", next.Node.ID, err)
	}
	if _, err := register(second, 3); !errors.Is(err, ErrTenantNodeQuota) {
		t.Fatalf("third node above quota: %v", err)
	}
	keys := second.ListPreAuthKeys()
	if len(keys) != 1 || keys[0].UsedCount != 2 || len(second.ListNodes()) != 2 {
		t.Fatal("failed registration consumed a key use or persisted a node")
	}
	if err := first.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := first.AuthenticateNode(node.Node.NodeKey, node.NodeToken); !ok {
		t.Fatal("original node identity was lost")
	}

	if _, err := a.UpdateTenant(t.Context(), rec.ID, func(rec *TenantRecord) error {
		rec.MaxNodes = 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	key, err = first.CreatePreAuthKey("one use", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := register(first, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := register(second, 4); !errors.Is(err, ErrTenantStateChanged) {
		t.Fatalf("stale one-use registration: %v", err)
	}
	if _, err := register(second, 4); !errors.Is(err, ErrInvalidAuthKey) {
		t.Fatalf("used enrollment key after reload: %v", err)
	}
}

func TestTenantNotificationCanReadCommittedState(t *testing.T) {
	ps, err := OpenPlatformStore(t.Context(), PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	st := ps.DefaultTenant()
	observed := make(chan int, 1)
	defer ps.SubscribeTenantChanges(func(_, _ string) { observed <- len(st.ListPreAuthKeys()) })()
	go func() { _, _ = st.CreatePreAuthKey("observe", true, false, nil, time.Hour) }()
	select {
	case n := <-observed:
		if n != 1 {
			t.Fatalf("observed %d keys after commit", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tenant callback blocked reading its own store")
	}
}

func TestDeletedMemoryTenantCannotWriteToReusedID(t *testing.T) {
	ps, err := OpenPlatformStore(t.Context(), PlatformConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	req := CreateTenantRequest{ID: "east", Slug: "east"}
	rec, err := ps.CreateTenant(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	old, err := ps.Tenant(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.DeleteTenant(t.Context(), rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.CreateTenant(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if _, err := old.CreatePreAuthKey("old", false, false, nil, time.Hour); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("deleted store accepted a mutation: %v", err)
	}
}

func TestRevokedNodeSurvivesReopenAndMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db", "center.sqlite")
	node := writeRevokedNode(t, path)
	ps, err := OpenPlatformStore(t.Context(), PlatformConfig{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	checkReopenedRevocation(t, ps.DefaultTenant(), node)
}
