package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/enrollmentproof"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestCenterNodeJoinsFirstWithoutAnEnrollmentKey(t *testing.T) {
	for _, mode := range []string{"managed", "trusted-node"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "private", "center.sqlite")
			st, err := store.NewFileStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			embedded, err := prepareCenterNode(path)
			if err != nil {
				t.Fatal(err)
			}
			ctrl := control.NewServer(control.Config{
				RequireOwner: true, CenterNodeKey: embedded.key, DisableKeylessJoin: true,
			}, st)
			public := httptest.NewServer(ctrl.Handler())
			defer public.Close()
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- embedded.run(ctx, ctrl, st, client.TUNMemory) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("embedded node: %v", err)
				}
			}()

			wantIP := netip.MustParseAddr("10.77.77.1")
			if mode == "managed" {
				wantIP = netip.MustParseAddr("10.198.34.1")
				_, _, err := ctrl.InitializeManagedOwner(netip.MustParsePrefix("10.198.34.0/24"), netip.Addr{}, "test")
				if err != nil {
					t.Fatal(err)
				}
			} else {
				code := strings.Repeat("a", 32)
				sum := sha256.Sum256([]byte(code))
				if err := st.BeginTrustedNodePairing(hex.EncodeToString(sum[:]), time.Now().Add(time.Minute),
					store.AuditEntry{Action: "test.pairing"}); err != nil {
					t.Fatal(err)
				}
				signer := filepath.Join(dir, "signer")
				if err := trustednode.Prepare(signer); err != nil {
					t.Fatal(err)
				}
				cc, _, _, err := trustednode.Client(signer, public.URL, "")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := trustednode.Pair(t.Context(), cc, signer, code); err != nil {
					t.Fatal(err)
				}
			}
			_, v, _ := st.OwnerTopology()
			if v == nil || len(v.Snapshot.Members) != 1 {
				t.Fatal("initial signed policy must contain exactly the center")
			}
			m := v.Snapshot.Members[0]
			if m.NodeKey != embedded.key || m.ID != 1 || m.IPv4 != wantIP || m.IPv6.IsValid() {
				t.Fatalf("unexpected initial member: %+v", m)
			}
			token := waitForCenterEnrollment(t, embedded)
			trust, _ := st.OwnerTrust()
			checkCenterMapIdentity(t, public, trust.NetworkID(), embedded.key, token)
			if len(st.ListPreAuthKeys()) != 0 {
				t.Fatal("embedded enrollment must not issue a reusable or one-time enrollment key")
			}
			resp, err := public.Client().Get(public.URL + enrollmentproof.ChallengePath)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 404 {
				t.Fatalf("public keyless enrollment was enabled, status %d", resp.StatusCode)
			}
		})
	}
}

func waitForCenterEnrollment(t *testing.T, node *centerNode) string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, err := state.LoadOrCreate(node.statePath)
		if err == nil && st.Get().WantRunning {
			if token := st.TokenForServer(centerNodeOrigin); token != "" {
				return token
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("center did not enroll through its private listener")
	return ""
}

func checkCenterMapIdentity(t *testing.T, center *httptest.Server, networkID string, key types.PublicKey, token string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	query := url.Values{"ownerNetworkId": {networkID}, "nodeKey": {key.String()}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, center.URL+"/api/v1/node/map/stream?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := center.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("center map stream returned HTTP %d", resp.StatusCode)
	}
	var event types.MapStreamEvent
	if err := json.NewDecoder(resp.Body).Decode(&event); err != nil {
		t.Fatal(err)
	}
	if event.NetMap == nil || event.NetMap.CenterNodeKey != key {
		t.Fatal("first map did not identify the center member")
	}
}
