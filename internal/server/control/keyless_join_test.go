package control_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/enrollment"
	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/client"
	trustedSDK "github.com/ackwrap/acktier/pkg/trustednode"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestKeylessAndPlainCodeJoinAutoCompleteWithoutTrustFile(t *testing.T) {
	for _, mode := range []string{"managed", "trusted-node"} {
		for _, withCode := range []bool{false, true} {
			name := mode + "/keyless"
			if withCode {
				name = mode + "/plain-code"
			}
			t.Run(name, func(t *testing.T) {
				st, srv, admin, _, _ := newTestManagedEnv(t, nil)
				dir := filepath.Join(t.TempDir(), "signer")
				var trust owner.Trust
				var cc *client.ControllerClient
				var plainCode string
				if mode == "managed" {
					var err error
					trust, _, err = srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test")
					if err != nil {
						t.Fatal(err)
					}
					if withCode {
						var created struct{ Key string }
						admin.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{
							"label": "plain-approval", "ttlHours": 1,
						}, http.StatusOK, &created)
						// Strip any embedded suffix to verify plain-code enrollment works without trust.json.
						secret, _, err := owner.SplitEnrollmentCode(created.Key)
						if err != nil {
							t.Fatal(err)
						}
						plainCode = secret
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
					if withCode {
						created, err := cc.CreateKey(t.Context(), "trusted-plain", false, time.Hour)
						if err != nil {
							t.Fatal(err)
						}
						plainCode = created.Key
					}
				}

				wire := httptest.NewServer(srv.Handler())
				t.Cleanup(wire.Close)
				statePath := filepath.Join(t.TempDir(), "node.json")
				node, err := client.NewNode(client.NodeConfig{
					StatePath: statePath, Hostname: "fresh-device",
					TUNMode: client.TUNMemory, RequireOwner: true, DeferOwnerCheckUntilUp: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = node.Close() })

				// Invalid code must fail closed without pinning owner trust or falling back to keyless join.
				if _, err := node.Up(t.Context(), client.UpOptions{
					ServerURL: wire.URL, AuthKey: "invalid-enrollment-code", TrustOnFirstUse: true,
				}); err == nil || errors.Is(err, client.ErrAwaitingOwner) {
					t.Fatalf("invalid code unexpectedly succeeded or went pending: %v", err)
				}
				if saved, err := enrollment.Read(statePath); err != nil || saved.Pending || saved.Ready || saved.Owner.Trust.PublicKey != "" {
					t.Fatalf("invalid code must not persist trust or pending state: %+v (%v)", saved, err)
				}

				// 1. Submit with ONLY center URL (+ optional code), zero trust.json.
				if _, err := node.Up(t.Context(), client.UpOptions{
					ServerURL: wire.URL, AuthKey: plainCode, TrustOnFirstUse: true,
				}); !errors.Is(err, client.ErrAwaitingOwner) {
					t.Fatalf("expected pending approval on first join: %v", err)
				}
				saved, err := enrollment.Read(statePath)
				if err != nil || !saved.Pending || saved.Ready ||
					saved.Owner.Trust.PublicKey != trust.PublicKey || saved.ServerURL != wire.URL || saved.NodeKey.IsZero() {
					t.Fatalf("expected pinned pending enrollment, got %+v (%v)", saved, err)
				}
				_, before, records := st.OwnerTopology()
				if len(records) != 1 || records[0].Node.NodeKey != saved.NodeKey {
					t.Fatalf("expected one pending record for %s, got %d", saved.NodeKey, len(records))
				}
				if node.Status().NetworkAuthorized || st.OwnerAllowsRelay(saved.NodeKey, time.Now()) {
					t.Fatal("device must not be authorized before owner approval")
				}

				// 2. Owner approves and signs policy.
				key := saved.NodeKey
				if mode == "managed" {
					admin.doJSON(http.MethodPost, "/admin/api/requests/"+key.String()+"/approve",
						map[string]bool{"confirmed": true}, http.StatusOK, nil)
				} else {
					member, err := trustedSDK.PrepareMember(t.Context(), cc, dir, key.String(), "fresh-device", []byte(`{}`))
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

				// 3. Reconnect (even if the original code flag is still passed!) completes automatically using saved token & pinned trust.
				nm, err := node.Up(t.Context(), client.UpOptions{
					ServerURL: wire.URL, AuthKey: plainCode, TrustOnFirstUse: true,
				})
				if err != nil || nm.Self.NodeKey != key || !nm.Self.IPv4.Is4() || !node.Status().NetworkAuthorized {
					t.Fatalf("approved device failed to come online automatically: %v", err)
				}
				finalSaved, err := enrollment.Read(statePath)
				if err != nil || !finalSaved.Ready || finalSaved.Pending {
					t.Fatalf("expected ready enrollment after approval, got %+v (%v)", finalSaved, err)
				}
				if rec := registerInvite(srv.Handler(), types.RegisterRequest{
					MachineKey: types.PublicKey{24}, NodeKey: types.PublicKey{42}, OwnerNetworkID: trust.NetworkID(),
				}, ""); rec.Code != http.StatusUnauthorized {
					t.Fatalf("unproven registration returned HTTP %d: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
}
