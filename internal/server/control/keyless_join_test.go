package control_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	trustedSDK "github.com/ackwrap/acktier/pkg/trustednode"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestKeylessJoinRequiresSignedApproval(t *testing.T) {
	for _, mode := range []string{"managed", "trusted-node"} {
		t.Run(mode, func(t *testing.T) {
			st, srv, admin, _, _ := newTestManagedEnv(t, nil)
			dir := filepath.Join(t.TempDir(), "signer")
			var trust owner.Trust
			var cc *client.ControllerClient
			if mode == "managed" {
				var err error
				trust, _, err = srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test")
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var pairing struct{ Code string }
				admin.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusOK, &pairing)
				if err := trustedSDK.Prepare(dir); err != nil {
					t.Fatal(err)
				}
				signer, pin, err := trustednode.LoadSigner(dir)
				if err != nil {
					t.Fatal(err)
				}
				hc := &http.Client{Transport: &handlerTransport{h: srv.Handler(), https: true}}
				cc = client.NewTrustedNodeClient("https://center.test", pin.NetworkID(), ed25519.NewKeyFromSeed(signer.Seed), hc)
				if _, err := trustedSDK.Pair(t.Context(), cc, dir, pairing.Code); err != nil {
					t.Fatal(err)
				}
				_, trust, err = trustednode.LoadSigner(dir)
				if err != nil {
					t.Fatal(err)
				}
			}
			handler := srv.Handler()
			wire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/node/register" {
					var req types.RegisterRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						http.Error(w, "invalid registration", http.StatusBadRequest)
						return
					}
					// Simulate a center predating the new field when verifying a v1 proof.
					if req.KeylessProof != nil {
						req.MeshSourceRoute = false
					}
					raw, _ := json.Marshal(req)
					r.Body = io.NopCloser(bytes.NewReader(raw))
					r.ContentLength = int64(len(raw))
				}
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(wire.Close)
			node, err := client.NewNode(client.NodeConfig{
				StatePath: filepath.Join(t.TempDir(), "node.json"), Hostname: "keyless-device",
				TUNMode: client.TUNMemory, RequireOwner: true, DeferOwnerCheckUntilUp: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = node.Close() })
			pin, err := json.Marshal(trust)
			if err != nil {
				t.Fatal(err)
			}
			opts := client.UpOptions{ServerURL: wire.URL, EnrollmentTrust: string(pin)}
			badCode := opts
			badCode.AuthKey = "invalid-enrollment-code"
			if _, err := node.Up(t.Context(), badCode); err == nil || errors.Is(err, client.ErrAwaitingOwner) {
				t.Fatalf("invalid code fell back to keyless enrollment: %v", err)
			}
			if _, err := node.Up(t.Context(), opts); !errors.Is(err, client.ErrAwaitingOwner) {
				t.Fatalf("expected pending request: %v", err)
			}
			_, before, records := st.OwnerTopology()
			if len(records) != 1 {
				t.Fatalf("expected one pending coordination record: %d", len(records))
			}
			pending := records[0]
			key := pending.Node.NodeKey
			if !pending.Keyless || pending.Node.IPv4.IsValid() || before.Contains(key) ||
				node.Status().NetworkAuthorized || st.OwnerAllowsRelay(key, time.Now()) {
				t.Fatal("keyless request received authorization before approval")
			}
			if mode == "managed" {
				admin.doJSON(http.MethodPost, "/admin/api/requests/"+key.String()+"/approve",
					map[string]bool{"confirmed": true}, http.StatusOK, nil)
			} else {
				member, err := trustedSDK.PrepareMember(t.Context(), cc, dir, key.String(), "keyless-device", []byte(`{}`))
				if err != nil {
					t.Fatal(err)
				}
				policy, err := json.Marshal(owner.Policy{Members: []owner.Member{member}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := trustedSDK.Publish(t.Context(), cc, dir, "", policy, time.Hour, false, before.Checkpoint.Version); err != nil {
					t.Fatal(err)
				}
			}
			nm, err := node.Up(t.Context(), client.UpOptions{})
			if err != nil || nm.Self.NodeKey != key || !nm.Self.IPv4.Is4() || !node.Status().NetworkAuthorized {
				t.Fatalf("approved device could not join with its original identity: %v", err)
			}
			if rec := registerInvite(srv.Handler(), types.RegisterRequest{
				MachineKey: types.PublicKey{24}, NodeKey: types.PublicKey{42}, OwnerNetworkID: trust.NetworkID(),
			}, ""); rec.Code != http.StatusUnauthorized {
				t.Fatalf("unproven registration returned HTTP %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}
