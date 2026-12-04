package control_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
)

func TestHotHostnameAndManagedOneClickRenameBroadcast(t *testing.T) {
	st, srv, admin, _, _ := newTestManagedEnv(t, nil)
	if _, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil {
		t.Fatal(err)
	}
	wire := httptest.NewServer(srv.Handler())
	t.Cleanup(wire.Close)

	invA := issueTestCode(t, admin, true)
	nodeA, err := client.NewNode(client.NodeConfig{
		StatePath:              filepath.Join(t.TempDir(), "nodeA.json"),
		Hostname:               "node-a-init",
		TUNMode:                client.TUNMemory,
		RequireOwner:           true,
		DeferOwnerCheckUntilUp: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nodeA.Close() })
	nmA, err := nodeA.Up(t.Context(), client.UpOptions{ServerURL: wire.URL, AuthKey: invA})
	if err != nil {
		t.Fatalf("nodeA Up: %v", err)
	}
	_, active, _ := st.OwnerTopology()
	policy, ok := st.ManagedPolicySource(active.Checkpoint.Version)
	if !ok {
		t.Fatal("active managed policy source is missing")
	}
	policy.Members[0].Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	draft, err := st.SaveDraft(store.Draft{
		Name: "Enable exit", BaseVersion: active.Checkpoint.Version, Policy: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.ManagedPublishDraft(draft, "test"); err != nil {
		t.Fatal(err)
	}

	invB := issueTestCode(t, admin, true)
	statePath := filepath.Join(t.TempDir(), "nodeB.json")
	prior, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	// Model a saved, name-based exit setting from before keys were pinned.
	if err := prior.Update(func(cfg *state.ConfigState) { cfg.ExitNode = nmA.Self.Name }); err != nil {
		t.Fatal(err)
	}
	nodeB, err := client.NewNode(client.NodeConfig{
		StatePath:              statePath,
		Hostname:               "node-b-init",
		TUNMode:                client.TUNMemory,
		RequireOwner:           true,
		DeferOwnerCheckUntilUp: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nodeB.Close() })
	nmB, err := nodeB.Up(t.Context(), client.UpOptions{ServerURL: wire.URL, AuthKey: invB})
	if err != nil {
		t.Fatalf("nodeB Up: %v", err)
	}
	saved, err := state.LoadOrCreate(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Get().ExitNodeKey; got != nmA.Self.NodeKey {
		t.Fatalf("exit was not pinned to its key: %s", got)
	}

	// 1. Hot update Chinese display hostname without restarting nodeA.
	if err := nodeA.SetHostname(t.Context(), "istoreos-家"); err != nil {
		t.Fatalf("nodeA SetHostname: %v", err)
	}
	var gotHost string
	for _, rec := range st.ListNodes() {
		if rec.Node.NodeKey == nmA.Self.NodeKey {
			gotHost = rec.Node.Hostname
		}
	}
	if gotHost != "istoreos-家" {
		t.Fatalf("expected UTF-8 hostname stored on center, got %q", gotHost)
	}

	// 2. Managed one-click rename & broadcast for nodeA via Admin API.
	var renResp struct {
		OK      bool   `json:"ok"`
		Version uint64 `json:"version"`
		Name    string `json:"name"`
	}
	admin.doJSON(http.MethodPost, "/admin/api/nodes/"+nmA.Self.NodeKey.String()+"/rename", map[string]string{
		"name": "home-gw",
	}, http.StatusOK, &renResp)
	if !renResp.OK || renResp.Name != "home-gw" || renResp.Version == 0 {
		t.Fatalf("unexpected rename response: %+v", renResp)
	}

	// Duplicate DNS name with nodeB must conflict (409); invalid DNS name -> 400.
	admin.doJSON(http.MethodPost, "/admin/api/nodes/"+nmA.Self.NodeKey.String()+"/rename", map[string]string{
		"name": nmB.Self.Name,
	}, http.StatusConflict, nil)
	admin.doJSON(http.MethodPost, "/admin/api/nodes/"+nmA.Self.NodeKey.String()+"/rename", map[string]string{
		"name": "-bad_name-",
	}, http.StatusBadRequest, nil)

	// Verify that the stream carries both names and preserves the chosen exit.
	deadline := time.Now().Add(4 * time.Second)
	for {
		var seen string
		status := nodeB.Status()
		for _, peer := range status.Peers {
			if peer.NodePublicKey == nmA.Self.NodeKey.String() {
				seen = peer.Name
				if seen == "home-gw" && peer.Hostname != "istoreos-家" {
					t.Fatalf("peer display name = %q, want istoreos-家", peer.Hostname)
				}
			}
		}
		if seen == "home-gw" {
			if status.ExitNode != "home-gw" || status.ExitNodeState == "unreachable" {
				t.Fatalf("renamed exit became inactive: %s (%s)", status.ExitNode, status.ExitNodeState)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nodeB did not observe signed rename to home-gw (last=%q)", seen)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestHostnameUpdateDoesNotRestoreStoppedSession(t *testing.T) {
	_, srv, admin, _, _ := newTestManagedEnv(t, nil)
	if _, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil {
		t.Fatal(err)
	}
	var registrations atomic.Int32
	arrived := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	handler := srv.Handler()
	wire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/node/register" && registrations.Add(1) == 2 {
			close(arrived)
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(wire.Close)
	node, err := client.NewNode(client.NodeConfig{
		StatePath: filepath.Join(t.TempDir(), "node.json"), Hostname: "before",
		TUNMode: client.TUNMemory, RequireOwner: true, DeferOwnerCheckUntilUp: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	if _, err := node.Up(t.Context(), client.UpOptions{ServerURL: wire.URL, AuthKey: issueTestCode(t, admin, true)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- node.SetHostname(ctx, "after") }()
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("hostname registration did not start")
	}
	node.Down()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("hostname registration was not canceled by Down: %v", err)
	}
	if status := node.Status(); status.State != "Stopped" || status.SelfName != "" {
		t.Fatalf("stopped session retained a topology: %s, %q", status.State, status.SelfName)
	}
}
