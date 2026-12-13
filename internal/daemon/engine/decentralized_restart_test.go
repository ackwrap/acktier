package engine

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/gossip"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestDecentralizedSwitchToCenter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	hub := newMockRendezvousHub()
	e, key := newDecentralizedTestEngine(t, path, "switcher", hub)
	defer e.Close()
	if _, err := e.InitDecentralized(t.Context(), DecentralizedInitRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Up(t.Context(), UpRequest{ServerURL: "invalid://bad"}); err == nil || !e.stateMgr.Get().Decentralized.Enabled {
		t.Fatal("failed switch discarded P2P mode")
	}
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/node/register" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(types.RegisterResponse{NodeToken: "test", NetMap: types.NetMap{Revision: 1, Self: types.PeerNode{ID: 1, Name: "self", NodeKey: key, IPv4: netip.MustParseAddr("100.64.0.2"), Online: true}}})
	}))
	defer center.Close()
	if _, err := e.Up(t.Context(), UpRequest{ServerURL: center.URL}); err != nil {
		t.Fatal(err)
	}
	if e.Status().NetworkMode != "center" {
		t.Fatal("reported old mode")
	}
	st, err := state.LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	d := st.Get().Decentralized
	if d == nil || d.Enabled || len(d.OwnerPrivKey) == 0 {
		t.Fatal("wrong mode or recovery material on disk")
	}
	if err := e.ResumeDecentralizedIfConfigured(t.Context()); err != nil || e.isDecentralizedActive() {
		t.Fatalf("resumed old network: %v", err)
	}
}

func TestDecentralizedPendingSurvivesBothRestarts(t *testing.T) {
	ctx := t.Context()
	dir, hub := t.TempDir(), newMockRendezvousHub()
	aPath, bPath := filepath.Join(dir, "admin.json"), filepath.Join(dir, "member.json")
	admin, _ := newDecentralizedTestEngine(t, aPath, "admin", hub)
	member, key := newDecentralizedTestEngine(t, bPath, "member", hub)
	defer admin.Close()
	defer member.Close()
	if _, err := admin.InitDecentralized(ctx, DecentralizedInitRequest{}); err != nil {
		t.Fatal(err)
	}
	uri, _, err := admin.CreateDecentralizedInvite(time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.JoinDecentralized(ctx, DecentralizedJoinRequest{Invite: uri}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "pending request", func() bool { return len(admin.DecentralizedStatus().PendingJoins) == 1 })
	if err := member.Close(); err != nil {
		t.Fatal(err)
	}
	if err := admin.Close(); err != nil {
		t.Fatal(err)
	}
	admin, _ = newDecentralizedTestEngine(t, aPath, "admin2", hub)
	defer admin.Close()
	if err := admin.ResumeDecentralizedIfConfigured(ctx); err != nil {
		t.Fatal(err)
	}
	if got := admin.DecentralizedStatus().PendingJoins; len(got) != 1 || got[0].NodeKey != key {
		t.Fatalf("lost queue: %v", got)
	}
	if err := admin.ApproveDecentralizedJoin(key); err != nil {
		t.Fatal(err)
	}
	member, _ = newDecentralizedTestEngine(t, bPath, "member2", hub)
	defer member.Close()
	if err := member.ResumeDecentralizedIfConfigured(ctx); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "approval on new endpoint", func() bool { return member.Status().NetworkAuthorized })
	st, err := state.LoadOrCreate(bPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Get().Decentralized.PendingInvite != "" {
		t.Fatal("approved member retained invite")
	}
}

func TestDecentralizedFailedPersistenceAndLatePolicy(t *testing.T) {
	dir, hub := t.TempDir(), newMockRendezvousHub()
	path := filepath.Join(dir, "admin.json")
	e, _ := newDecentralizedTestEngine(t, path, "admin", hub)
	defer e.Close()
	if _, err := e.InitDecentralized(t.Context(), DecentralizedInitRequest{}); err != nil {
		t.Fatal(err)
	}
	rt := e.decentralized.Load()
	factory := e.rendezvousFactory
	e.rendezvousFactory = func([]byte, []string) (rendezvous.Provider, error) { return nil, errors.New("unavailable") }
	if _, err := e.InitDecentralized(t.Context(), DecentralizedInitRequest{}); err == nil || e.decentralized.Load() != rt || !bytes.Equal(e.stateMgr.Get().Decentralized.OwnerPubKey, rt.ownerPubKey) {
		t.Fatal("failed setup replaced a working network")
	}
	e.rendezvousFactory = factory
	env, _ := rt.admin.CurrentAuthorization()
	_, inv, err := e.CreateDecentralizedInvite(time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the state file with a directory to force atomic rename to fail.
	backup := path + ".bak"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.CreateDecentralizedInvite(time.Minute, true); err == nil {
		t.Fatal("acknowledged an unpersisted invite")
	}
	if len(rt.admin.Admissions().Codes) != 1 || len(e.stateMgr.Get().Decentralized.Admissions.Codes) != 1 {
		t.Fatal("failed write mutated live state")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	if _, ok := rt.admin.Admissions().Codes[inv.JoinCode]; !ok {
		t.Fatal("lost original invite")
	}
	if _, err := e.InitDecentralized(t.Context(), DecentralizedInitRequest{}); err != nil {
		t.Fatal(err)
	}
	e.applyVerifiedDecentralizedUpdate(rt, env, types.PublicKey{}, types.Endpoint{})
	if err := e.ResumeDecentralizedIfConfigured(t.Context()); err != nil {
		t.Fatalf("old session corrupted new state: %v", err)
	}
}

func TestDecentralizedLateVersionCannotRollBackDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "member.json")
	e, key := newDecentralizedTestEngine(t, path, "receiver", newMockRendezvousHub())
	defer e.Close()
	admin, err := gossip.CreateNetwork(mustGenKey(t), "admin", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	inv, uri, err := admin.CreateInvite(time.Minute, true, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.JoinDecentralized(t.Context(), DecentralizedJoinRequest{Invite: uri}); err != nil {
		t.Fatal(err)
	}
	_, old, err := admin.HandleJoinRequest(key, "member", inv.JoinCode, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	latest, err := admin.RevokeMember(key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rt := e.decentralized.Load()
	e.applyVerifiedDecentralizedUpdate(rt, latest, types.PublicKey{}, types.Endpoint{})
	e.applyVerifiedDecentralizedUpdate(rt, old, types.PublicKey{}, types.Endpoint{})
	disk, err := state.LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	d := disk.Get().Decentralized
	if !bytes.Equal(d.Authorization.Payload, latest.Payload) || !bytes.Equal(d.OwnerPubKey, admin.OwnerPrivateKey().Public().(ed25519.PublicKey)) {
		t.Fatal("late membership replaced durable revocation")
	}
}

func TestDecentralizedPublishPolicyBroadcastsToMembers(t *testing.T) {
	ctx := t.Context()
	dir, hub := t.TempDir(), newMockRendezvousHub()
	admin, _ := newDecentralizedTestEngine(t, filepath.Join(dir, "admin.json"), "admin", hub)
	member, _ := newDecentralizedTestEngine(t, filepath.Join(dir, "member.json"), "member", hub)
	defer admin.Close()
	defer member.Close()

	if _, err := admin.InitDecentralized(ctx, DecentralizedInitRequest{}); err != nil {
		t.Fatal(err)
	}
	beforeJoin, err := admin.DecentralizedPolicy()
	if err != nil {
		t.Fatal(err)
	}
	uri, _, err := admin.CreateDecentralizedInvite(time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.JoinDecentralized(ctx, DecentralizedJoinRequest{Invite: uri}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, "member authorized v2", func() bool {
		return member.DecentralizedStatus().PolicyVersion == 2
	})

	if _, err := member.DecentralizedPolicy(); err == nil {
		t.Fatal("expected non-admin member DecentralizedPolicy to fail")
	}
	// An editor opened before the auto-approval must not revoke the new member.
	if _, err := admin.PublishDecentralizedPolicy(beforeJoin.Policy, beforeJoin.NetworkID, beforeJoin.Version); !errors.Is(err, ErrDecentralizedPolicyConflict) {
		t.Fatalf("publish stale draft: %v", err)
	}

	snap, err := admin.DecentralizedPolicy()
	if err != nil {
		t.Fatalf("DecentralizedPolicy: %v", err)
	}
	if snap.Version != 2 {
		t.Fatalf("snap.Version = %d, want 2", snap.Version)
	}

	var doc map[string]any
	if err := json.Unmarshal(snap.Policy, &doc); err != nil {
		t.Fatal(err)
	}
	doc["acl"] = map[string]any{
		"acls": []map[string]any{
			{"action": "accept", "src": []string{"*"}, "dst": []string{"*:443"}},
		},
	}
	updated, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := member.PublishDecentralizedPolicy(updated, snap.NetworkID, snap.Version); err == nil {
		t.Fatal("non-admin published policy")
	}
	st, err := admin.PublishDecentralizedPolicy(updated, snap.NetworkID, snap.Version)
	if err != nil {
		t.Fatalf("PublishDecentralizedPolicy: %v", err)
	}
	if st.PolicyVersion != 3 {
		t.Fatalf("admin PolicyVersion = %d, want 3", st.PolicyVersion)
	}
	waitUntil(t, 5*time.Second, "member synced v3 policy", func() bool {
		return member.DecentralizedStatus().PolicyVersion == 3
	})
}
