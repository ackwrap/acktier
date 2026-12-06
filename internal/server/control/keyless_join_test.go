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

	"github.com/ackwrap/acktier/internal/daemon/enrollment"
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
			statePath := filepath.Join(t.TempDir(), "node.json")
			node, err := client.NewNode(client.NodeConfig{
				StatePath: statePath, Hostname: "keyless-device",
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
			request := client.UpOptions{ServerURL: wire.URL, SubmitUnpinnedRequest: true}
			badCode := request
			badCode.EnrollmentTrust = string(pin)
			badCode.AuthKey = "invalid-enrollment-code"
			if _, err := node.Up(t.Context(), badCode); err == nil || errors.Is(err, client.ErrAwaitingOwner) {
				t.Fatalf("invalid code fell back to keyless enrollment: %v", err)
			}
			if _, err := node.Up(t.Context(), request); !errors.Is(err, client.ErrAwaitingOwner) {
				t.Fatalf("expected pending request: %v", err)
			}
			saved, err := enrollment.Read(statePath)
			if err != nil || !saved.Pending || saved.Ready || saved.Owner.Trust.PublicKey != "" ||
				saved.ServerURL != wire.URL || saved.NodeKey.IsZero() {
				t.Fatalf("unexpected saved enrollment after submitting only: %+v (%v)", saved, err)
			}
			_, before, records := st.OwnerTopology()
			if len(records) != 1 {
				t.Fatalf("expected one pending coordination record: %d", len(records))
			}
			pending := records[0]
			key := pending.Node.NodeKey
			if !pending.Keyless || key != saved.NodeKey || pending.Node.IPv4.IsValid() || before.Contains(key) ||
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
			if nm, err := node.Up(t.Context(), request); !errors.Is(err, client.ErrAwaitingOwner) ||
				nm != nil || node.Status().NetworkAuthorized {
				t.Fatalf("server approval installed a data plane without pinned owner trust: %v", err)
			}
			nm, err := node.Up(t.Context(), client.UpOptions{EnrollmentTrust: string(pin)})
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

func TestKeylessJoinTrustOnFirstUseAutoCompletesAfterApproval(t *testing.T) {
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
			wire := httptest.NewServer(srv.Handler())
			t.Cleanup(wire.Close)
			statePath := filepath.Join(t.TempDir(), "node.json")
			node, err := client.NewNode(client.NodeConfig{
				StatePath: statePath, Hostname: "tofu-device",
				TUNMode: client.TUNMemory, RequireOwner: true, DeferOwnerCheckUntilUp: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = node.Close() })

			// 1. Submit with ONLY server URL (no code, no trust.json).
			if _, err := node.Up(t.Context(), client.UpOptions{
				ServerURL:       wire.URL,
				TrustOnFirstUse: true,
			}); !errors.Is(err, client.ErrAwaitingOwner) {
				t.Fatalf("expected pending approval on first TOFU join: %v", err)
			}
			saved, err := enrollment.Read(statePath)
			if err != nil || !saved.Pending || saved.Ready ||
				saved.Owner.Trust.PublicKey != trust.PublicKey || saved.ServerURL != wire.URL {
				t.Fatalf("expected pinned pending enrollment, got %+v (%v)", saved, err)
			}
			_, before, records := st.OwnerTopology()
			if len(records) != 1 || !records[0].Keyless {
				t.Fatalf("expected one keyless pending record, got %d", len(records))
			}
			key := records[0].Node.NodeKey
			if node.Status().NetworkAuthorized {
				t.Fatal("device must not be authorized before owner approval")
			}

			// 2. Owner approves the pending device.
			if mode == "managed" {
				admin.doJSON(http.MethodPost, "/admin/api/requests/"+key.String()+"/approve",
					map[string]bool{"confirmed": true}, http.StatusOK, nil)
			} else {
				member, err := trustedSDK.PrepareMember(t.Context(), cc, dir, key.String(), "tofu-device", []byte(`{}`))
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

			// 3. Retry with ONLY server URL (no trust.json, no code) completes immediately!
			nm, err := node.Up(t.Context(), client.UpOptions{ServerURL: wire.URL})
			if err != nil || nm.Self.NodeKey != key || !nm.Self.IPv4.Is4() || !node.Status().NetworkAuthorized {
				t.Fatalf("approved TOFU device failed to auto-complete join: %v", err)
			}
			finalSaved, err := enrollment.Read(statePath)
			if err != nil || !finalSaved.Ready || finalSaved.Pending {
				t.Fatalf("expected ready enrollment after approval, got %+v (%v)", finalSaved, err)
			}
		})
	}
}
