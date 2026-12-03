package acknet_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/acknet"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestManagedRenewalKeepsEstablishedTCPConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	center := control.NewServer(control.Config{RequireOwner: true}, st)
	trust, _, err := center.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	trustFile := filepath.Join(dir, "trust.json")
	raw, err := json.Marshal(trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := st.CreatePreAuthKey("sdk", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	udp := newMemUDPHub()
	ctrlHTTP := &http.Client{Transport: &memHTTP{h: center.Handler()}}
	start := func(name, endpoint string) *acknet.Server {
		t.Helper()
		srv := &acknet.Server{
			Hostname: name, StateDir: filepath.Join(dir, name), OwnerTrustFile: trustFile, RequireOwner: true,
			ControlURL: "http://127.0.0.1:8080", AuthKey: key.Key, DisableDefaultBind: true,
			CustomUDPConn: udp.Bind(endpoint), HTTPClientOverride: ctrlHTTP, RelayDial: makePipeRelayDialer(center.Relay()),
		}
		t.Cleanup(func() { _ = srv.Close() })
		if _, err := srv.Up(ctx); err == nil || !strings.Contains(err.Error(), "waiting for owner approval") {
			t.Fatalf("pending registration: %v", err)
		}
		srv.AuthKey = "" // Reuse the pending node's saved credentials after approval.
		return srv
	}
	caller := start("caller", "172.30.0.11:51820")
	target := start("target", "172.30.0.22:51820")
	callerIP, targetIP := netip.MustParseAddr("10.77.77.11"), netip.MustParseAddr("10.77.77.22")
	draft := st.ListDrafts()[0]
	for _, record := range st.ListNodes() {
		ip := callerIP
		if record.Node.Name == "target" {
			ip = targetIP
		}
		draft.Policy.Members = append(draft.Policy.Members, owner.Member{
			ID: record.Node.ID, NodeKey: record.Node.NodeKey, Name: record.Node.Name, IPv4: ip,
		})
	}
	draft.Policy.ACL.ACLs = []types.ACLGrantEntry{{
		Action: "accept", Proto: "tcp", Src: []string{callerIP.String()}, Dst: []string{targetIP.String() + ":8080"},
	}}
	draft, err = st.UpdateDraft(draft)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := center.ManagedPublishDraft(draft, "test"); err != nil {
		t.Fatal(err)
	}
	for _, srv := range []*acknet.Server{target, caller} {
		if _, err := srv.Up(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := target.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := caller.Dial(ctx, "tcp", targetIP.String()+":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	deadline, _ := ctx.Deadline()
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	transfer := func(from io.Writer, to io.Reader, text string) {
		t.Helper()
		if _, err := io.WriteString(from, text); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(text))
		if _, err := io.ReadFull(to, buf); err != nil || string(buf) != text {
			t.Fatalf("read %q, want %q: %v", buf, text, err)
		}
	}
	transfer(client, server, "before")
	transfer(server, client, "reply")
	revisions := []uint64{caller.Node().Status().Revision, target.Node().Status().Revision}
	version, _, renewed, err := center.RenewManagedAuthorization("test", true)
	if err != nil || !renewed {
		t.Fatalf("renewal: v%d renewed=%v err=%v", version, renewed, err)
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for i, srv := range []*acknet.Server{caller, target} {
		for {
			raw, err := os.ReadFile(filepath.Join(srv.StateDir, "acknet-state.json"))
			var saved struct{ Owner *state.OwnerState }
			if err == nil && json.Unmarshal(raw, &saved) == nil && saved.Owner != nil &&
				saved.Owner.Checkpoint.Version == version && srv.Node().Status().Revision > revisions[i] {
				break
			}
			select {
			case <-tick.C:
			case <-ctx.Done():
				t.Fatalf("%s did not apply signed version %d", srv.Hostname, version)
			}
		}
	}
	// The ACL allows only caller -> target. The first packet after renewal
	// must use the established flow's reverse permission on both nodes.
	transfer(server, client, "same connection")
	transfer(client, server, "after")
}
