package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestControllerClientMultiTenantHeadersAndQuery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pubHex := hex.EncodeToString(pub)
	trust := owner.NewTrust(pub, 1)
	netID := trust.NetworkID()

	cases := []struct {
		name              string
		trustedNode       bool
		clientNetID       string
		wantChallengePath string
		wantNodesPath     string
		wantChallengeQ    string
		wantChallengeHdr  string
	}{
		{
			name:              "trusted node client sends networkId query and header",
			trustedNode:       true,
			clientNetID:       netID,
			wantChallengePath: owner.TrustedNodeAPIPath + "/challenge",
			wantNodesPath:     owner.TrustedNodeAPIPath + "/nodes",
			wantChallengeQ:    netID,
			wantChallengeHdr:  netID,
		},
		{
			name:              "controller client sends networkId query and header",
			trustedNode:       false,
			clientNetID:       netID,
			wantChallengePath: owner.AdminChallengePath,
			wantNodesPath:     "/api/v1/admin/nodes",
			wantChallengeQ:    netID,
			wantChallengeHdr:  netID,
		},
		{
			name:              "empty networkID omits challenge query and header",
			trustedNode:       false,
			clientNetID:       "",
			wantChallengePath: owner.AdminChallengePath,
			wantNodesPath:     "/api/v1/admin/nodes",
			wantChallengeQ:    "",
			wantChallengeHdr:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const challengeToken = "chal-mt-123"
			var gotChallengeQuery string
			var gotChallengeHasParam bool
			var gotChallengeHdr string
			var gotSignedHdr string

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case tc.wantChallengePath:
					gotChallengeHasParam = r.URL.Query().Has("networkId")
					gotChallengeQuery = r.URL.Query().Get("networkId")
					gotChallengeHdr = r.Header.Get(ControllerNetworkIDHeader)
					_ = json.NewEncoder(w).Encode(owner.AdminChallenge{
						Challenge: challengeToken,
						NetworkID: netID,
					})
				case tc.wantNodesPath:
					gotSignedHdr = r.Header.Get(ControllerNetworkIDHeader)
					body, _ := io.ReadAll(r.Body)
					if len(body) != 0 {
						http.Error(w, "unexpected body", http.StatusBadRequest)
						return
					}
					proof, ok := owner.ParseAdminProof(r.Header.Get("Authorization"))
					if !ok {
						http.Error(w, "missing proof", http.StatusUnauthorized)
						return
					}
					if proof.Challenge != challengeToken {
						http.Error(w, "wrong challenge", http.StatusUnauthorized)
						return
					}
					if !proof.Verify(pubHex, netID, r.Method, r.URL.RequestURI()) {
						http.Error(w, "invalid signature", http.StatusUnauthorized)
						return
					}
					_ = json.NewEncoder(w).Encode([]types.PeerNode{})
				default:
					http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
				}
			}))
			defer ts.Close()

			var cli *ControllerClient
			if tc.trustedNode {
				cli = NewTrustedNodeClient(ts.URL, tc.clientNetID, priv, ts.Client())
			} else {
				cli = NewControllerClient(ts.URL, tc.clientNetID, priv, ts.Client())
			}

			nodes, err := cli.Nodes(context.Background())
			if err != nil {
				t.Fatalf("Nodes failed: %v", err)
			}
			if len(nodes) != 0 {
				t.Fatalf("expected 0 nodes, got %d", len(nodes))
			}

			if tc.wantChallengeQ == "" {
				if gotChallengeHasParam {
					t.Fatalf("expected no networkId query param, got %q", gotChallengeQuery)
				}
			} else if gotChallengeQuery != tc.wantChallengeQ {
				t.Fatalf("challenge networkId query = %q, want %q", gotChallengeQuery, tc.wantChallengeQ)
			}
			if gotChallengeHdr != tc.wantChallengeHdr {
				t.Fatalf("challenge %s header = %q, want %q", ControllerNetworkIDHeader, gotChallengeHdr, tc.wantChallengeHdr)
			}
			if gotSignedHdr != netID {
				t.Fatalf("signed request %s header = %q, want %q", ControllerNetworkIDHeader, gotSignedHdr, netID)
			}
		})
	}
}

func TestTrustedNodePairChallengeSendsPairingCodeHeader(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pubHex := hex.EncodeToString(pub)
	trust := owner.NewTrust(pub, 1)
	netID := trust.NetworkID()

	now := time.Now().UTC()
	snap := owner.Snapshot{
		NetworkID:    netID,
		Version:      1,
		ExpiresAt:    now.Add(24 * time.Hour),
		Members:      []owner.Member{},
		PacketFilter: []types.FilterRule{owner.DenyAll()},
		DNS:          types.DNSConfig{MagicDNSSuffix: "acktier.internal"},
	}
	env, err := owner.Sign(snap, priv, now)
	if err != nil {
		t.Fatalf("sign initial snapshot: %v", err)
	}

	const pairingCode = "PAIR-TENANT-ACME-9999"
	const pairChallenge = "pair-chal-456"

	var gotChallengeCode string
	var gotChallengeHasNetID bool
	var gotChallengeNetHdr string
	var gotPairCode string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case owner.TrustedNodePairPath + "/challenge":
			gotChallengeCode = r.Header.Get(owner.TrustedNodePairCodeHeader)
			gotChallengeHasNetID = r.URL.Query().Has("networkId")
			gotChallengeNetHdr = r.Header.Get(ControllerNetworkIDHeader)
			_ = json.NewEncoder(w).Encode(owner.AdminChallenge{
				Challenge: pairChallenge,
			})
		case owner.TrustedNodePairPath:
			gotPairCode = r.Header.Get(owner.TrustedNodePairCodeHeader)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read body", http.StatusBadRequest)
				return
			}
			proof, ok := owner.ParseAdminProof(r.Header.Get("Authorization"))
			if !ok || proof.Challenge != pairChallenge || !proof.Verify(pubHex, netID, r.Method, r.URL.RequestURI()) {
				http.Error(w, "bad proof", http.StatusUnauthorized)
				return
			}
			if len(body) == 0 {
				http.Error(w, "empty body", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]uint64{"version": 1})
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cli := NewTrustedNodeClient(ts.URL, netID, priv, ts.Client())
	ver, err := cli.PairTrustedNode(context.Background(), pairingCode, trust, env)
	if err != nil {
		t.Fatalf("PairTrustedNode failed: %v", err)
	}
	if ver != 1 {
		t.Fatalf("paired version = %d, want 1", ver)
	}
	if gotChallengeCode != pairingCode {
		t.Fatalf("pair/challenge %s = %q, want %q", owner.TrustedNodePairCodeHeader, gotChallengeCode, pairingCode)
	}
	if gotChallengeHasNetID || gotChallengeNetHdr != "" {
		t.Fatalf("pair/challenge should not send unregistered networkId (hasQuery=%v, hdr=%q)", gotChallengeHasNetID, gotChallengeNetHdr)
	}
	if gotPairCode != pairingCode {
		t.Fatalf("pair %s = %q, want %q", owner.TrustedNodePairCodeHeader, gotPairCode, pairingCode)
	}
}

func TestAdminClientTenantHeader(t *testing.T) {
	var sawHeader bool
	var gotTenant string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sawHeader = r.Header[http.CanonicalHeaderKey(AdminTenantIDHeader)]
		gotTenant = r.Header.Get(AdminTenantIDHeader)
		_ = json.NewEncoder(w).Encode([]types.PeerNode{})
	}))
	defer ts.Close()

	ac := NewAdminClient(ts.URL, "secret-token", ts.Client())

	// Default (no tenant): header must be omitted.
	if _, err := ac.ListNodes(context.Background()); err != nil {
		t.Fatalf("ListNodes without tenant failed: %v", err)
	}
	if sawHeader {
		t.Fatalf("expected %s header to be omitted when tenant is empty, got %q", AdminTenantIDHeader, gotTenant)
	}

	// SetTenant("acme"): header must be sent.
	ac.SetTenant("acme")
	if ac.Tenant() != "acme" {
		t.Fatalf("Tenant() = %q, want %q", ac.Tenant(), "acme")
	}
	if _, err := ac.ListNodes(context.Background()); err != nil {
		t.Fatalf("ListNodes with tenant acme failed: %v", err)
	}
	if !sawHeader || gotTenant != "acme" {
		t.Fatalf("expected %s=acme, got present=%v val=%q", AdminTenantIDHeader, sawHeader, gotTenant)
	}

	// Whitespace is trimmed.
	ac.SetTenant("  beta  ")
	if _, err := ac.ListNodes(context.Background()); err != nil {
		t.Fatalf("ListNodes with padded tenant failed: %v", err)
	}
	if !sawHeader || gotTenant != "beta" {
		t.Fatalf("expected %s=beta, got present=%v val=%q", AdminTenantIDHeader, sawHeader, gotTenant)
	}

	// Clearing tenant omits header again.
	ac.SetTenant("")
	if _, err := ac.ListNodes(context.Background()); err != nil {
		t.Fatalf("ListNodes after clearing tenant failed: %v", err)
	}
	if sawHeader {
		t.Fatalf("expected %s header to be omitted after SetTenant(\"\"), got %q", AdminTenantIDHeader, gotTenant)
	}
}
