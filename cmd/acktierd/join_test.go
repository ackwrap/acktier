package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestJoinBeforeManagedDaemonStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.json")
	_, opts := newDaemonFlagSet()
	opts.statePath, opts.requireJoined = path, true
	if err := serveDaemon(t.Context(), opts, false); !errors.Is(err, errJoinRequired) {
		t.Fatalf("unenrolled daemon: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("starting an unenrolled daemon created state: %v", err)
	}

	st, err := state.LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	nodeKey := st.Get().NodeKey.Public()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := owner.NewTrust(pub, 1)
	suffix, err := owner.EnrollmentTrustSuffix(trust)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "ackkey-join-fixture"

	var version atomic.Uint64
	version.Store(1)
	issuedAt := time.Now()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/node/register" {
			http.NotFound(w, r)
			return
		}
		var req types.RegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NodeKey != nodeKey || len(req.TransportPorts) != 0 {
			t.Errorf("registration used a wrong node or advertised a listener: %v", err)
			http.Error(w, "wrong registration", http.StatusBadRequest)
			return
		}
		if req.OwnerNetworkID != trust.NetworkID() ||
			(req.AuthKey != "" && req.AuthKey != secret) ||
			(version.Load() == 1 && req.AuthKey != secret) {
			t.Error("registration did not use the bundled pin and raw secret")
			http.Error(w, "wrong enrollment", http.StatusBadRequest)
			return
		}
		snapshot := owner.Snapshot{
			Version: version.Load(), ExpiresAt: issuedAt.Add(time.Hour),
			PacketFilter: []types.FilterRule{owner.DenyAll()},
		}
		if snapshot.Version == 2 {
			snapshot.Members = []owner.Member{{
				ID: 42, NodeKey: nodeKey, Name: "test-node",
				IPv4: netip.MustParseAddr("100.64.0.5"),
			}}
		}
		env, err := owner.Sign(snapshot, key, issuedAt)
		if err != nil {
			t.Errorf("sign fixture: %v", err)
			http.Error(w, "invalid fixture", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(types.RegisterResponse{
			NodeToken: "test-node-token",
			NetMap: types.NetMap{
				Revision: snapshot.Version, OwnerNetworkID: trust.NetworkID(),
				OwnerAuthorization: &env,
			},
		})
	}))
	defer server.Close()

	request := client.UpOptions{ServerURL: server.URL, AuthKey: secret + suffix}
	if err := enrollNode(t.Context(), path, request); !errors.Is(err, engine.ErrAwaitingOwner) {
		t.Fatalf("first registration should await approval: %v", err)
	}
	if saved, err := enrollment.Read(path); err != nil || saved.Ready || !saved.Pending || saved.ServerURL != server.URL {
		t.Fatalf("registration state pending = %t, ready = %t, URL = %q: %v", saved.Pending, saved.Ready, saved.ServerURL, err)
	}
	if err := requireSavedEnrollment(path); !errors.Is(err, errJoinRequired) {
		t.Fatalf("pending enrollment allowed startup: %v", err)
	}
	version.Store(2)
	request.AuthKey = "" // Retry with the stored token and pin.
	if err := enrollNode(t.Context(), path, request); err != nil {
		t.Fatalf("enroll approved node: %v", err)
	}
	if err := requireSavedEnrollment(path); err != nil {
		t.Fatalf("approved enrollment did not unlock startup: %v", err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherSuffix, err := owner.EnrollmentTrustSuffix(owner.NewTrust(other, 1))
	if err != nil {
		t.Fatal(err)
	}
	differentOwner := client.UpOptions{ServerURL: server.URL, AuthKey: secret + otherSuffix}
	if err := enrollNode(t.Context(), path, differentOwner); err == nil || !strings.Contains(err.Error(), "does not match the pinned node state") {
		t.Fatalf("different managed code should not repin this node: %v", err)
	}

	systemPath := filepath.Join(dir, "system", "state.json")
	lock, err := lockExclusiveFile(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = lock.Close()
	}()
	if err := importSavedEnrollment(path, systemPath); err != nil {
		t.Fatalf("import enrollment after the desktop releases its state lock: %v", err)
	}
	if err := importSavedEnrollment(path, systemPath); err != nil {
		t.Fatalf("reuse the existing system enrollment: %v", err)
	}
	systemState, err := state.LoadOrCreate(systemPath)
	if err != nil || systemState.Get().NodeKey.Public() != nodeKey {
		t.Fatalf("system enrollment did not preserve the node identity: %v", err)
	}

	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("ACKTIER_LOCAL_TOKEN", st.Get().LocalAPIToken)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts.apiAddr = listener.Addr().String()
	_ = listener.Close()
	opts.statePath = systemPath
	opts.ipcAddr, opts.tunMode = "off", "memory"
	opts.udpAddr, opts.tcpAddr, opts.hy2Addr, opts.anyTLSAddr = "", "", "", ""
	opts.enableUPnP, opts.enableLANDis = false, false

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	exited := make(chan struct{})
	var daemonErr error
	go func() {
		defer close(exited)
		daemonErr = serveDaemon(ctx, opts, false)
	}()
	defer func() {
		cancel()
		<-exited
	}()
	daemon := client.NewDaemonClient("http://"+opts.apiAddr, nil)
	for ctx.Err() == nil {
		if status, err := daemon.Status(ctx); err == nil && status.NetworkAuthorized {
			if status.IPv4 != "100.64.0.5" {
				t.Fatalf("unexpected enrolled address: %v", status.IPv4)
			}
			if status.SelfNodePublicKey != nodeKey.String() {
				t.Fatal("LocalAPI did not report the enrolled node identity")
			}
			cancel()
			<-exited
			if daemonErr != nil {
				t.Fatalf("close test daemon: %v", daemonErr)
			}
			version.Store(3)
			if err := enrollNode(t.Context(), systemPath, request); !errors.Is(err, engine.ErrAwaitingOwner) {
				t.Fatalf("withdrawn enrollment: %v", err)
			}
			if err := serveDaemon(t.Context(), opts, false); !errors.Is(err, errJoinRequired) {
				t.Fatalf("revoked state allowed daemon startup: %v", err)
			}
			version.Store(2)
			if err := enrollNode(t.Context(), systemPath, request); !errors.Is(err, owner.ErrRollback) {
				t.Fatalf("old signed membership accepted after withdrawal: %v", err)
			}
			return
		}
		select {
		case <-exited:
			t.Fatalf("enrolled daemon exited before connecting: %v", daemonErr)
		case <-time.After(30 * time.Millisecond):
		}
	}
	t.Fatal("enrolled daemon did not reconnect before the deadline")
}
