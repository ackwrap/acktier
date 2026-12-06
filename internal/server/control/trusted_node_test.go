package control_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/trustednode"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/pkg/client"
	trustedSDK "github.com/ackwrap/acktier/pkg/trustednode"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestTrustedSDKPrepareMember(t *testing.T) {
	st, srv, web, _, _ := newTestManagedEnv(t, nil)
	var pairing struct{ Code string }
	web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusOK, &pairing)
	dir := filepath.Join(t.TempDir(), "signer")
	if err := trustedSDK.Prepare(dir); err != nil {
		t.Fatal(err)
	}
	signer, trust, err := trustednode.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	nodeHandler := srv.Handler()
	hc := &http.Client{Transport: &handlerTransport{h: nodeHandler, https: true}}
	cc := client.NewTrustedNodeClient("https://center.test", trust.NetworkID(), ed25519.NewKeyFromSeed(signer.Seed), hc)
	ctx := t.Context()
	version, err := trustedSDK.Pair(ctx, cc, dir, pairing.Code)
	if err != nil {
		t.Fatal(err)
	}
	key, err := cc.CreateKey(ctx, "pending-device", false, 1)
	if err != nil {
		t.Fatal(err)
	}
	req := invitationRequest(trust, key.Key, 17)
	req.InviteRecovery = ""
	req.IPv6Support = types.IPv6Supported
	policy := owner.Policy{AutoIPv6: true}
	encode := func() []byte {
		t.Helper()
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	prepare := func() (trustedSDK.Member, error) {
		return trustedSDK.PrepareMember(ctx, cc, dir, req.NodeKey.String(), " Approved-Node ", encode())
	}
	if _, err := prepare(); err == nil || !strings.Contains(err.Error(), "no longer pending") {
		t.Fatalf("prepared a device without a pending request: %v", err)
	}
	if rec := registerInvite(nodeHandler, req, ""); rec.Code != http.StatusOK {
		t.Fatalf("register pending device: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	member, err := prepare()
	if err != nil {
		t.Fatal(err)
	}
	_, active, _ := st.OwnerTopology()
	firstIP := active.Snapshot.Overlay.IPv4Pool.Addr().Next()
	if member.ID != 1 || member.NodeKey != req.NodeKey || member.Name != "approved-node" ||
		member.IPv4 != firstIP || !member.IPv6.Is6() || member.IPv6 != active.Snapshot.Overlay.PairedIPv6(firstIP) ||
		len(member.Routes) != 0 || len(member.Tags) != 0 {
		t.Fatalf("unexpected prepared member: %+v", member)
	}
	pending, err := cc.OwnerJoinRequests(ctx)
	if err != nil || len(pending) != 1 || pending[0].NodeKey != req.NodeKey ||
		active.Checkpoint.Version != version || active.Contains(req.NodeKey) {
		t.Fatalf("preparation changed membership: pending=%+v, active v%d, err=%v", pending, active.Checkpoint.Version, err)
	}

	policy.Members = []trustedSDK.Member{member}
	published, err := trustedSDK.Publish(ctx, cc, dir, "", encode(), time.Hour, false, version)
	if err != nil || published != version+1 {
		t.Fatalf("publish confirmed member: v%d: %v", published, err)
	}
	_, active, _ = st.OwnerTopology()
	if !active.Contains(req.NodeKey) {
		t.Fatal("published policy did not include the prepared member")
	}
	if _, err := prepare(); err == nil || !strings.Contains(err.Error(), "already a signed member") {
		t.Fatalf("prepared an already signed member: %v", err)
	}
	if err := cc.RejectOwnerJoinRequest(ctx, req.NodeKey.String()); err == nil {
		t.Fatal("rejecting an already authorized member must fail")
	}

	// Register a second pending device and reject it via trusted-node API.
	key2, err := cc.CreateKey(ctx, "spurious", false, 1)
	if err != nil {
		t.Fatal(err)
	}
	spurious := invitationRequest(trust, key2.Key, 21)
	spurious.InviteRecovery = ""
	spurious.Hostname = "spurious-node"
	if rec := registerInvite(nodeHandler, spurious, ""); rec.Code != http.StatusOK {
		t.Fatalf("register spurious pending device: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	pending, err = cc.OwnerJoinRequests(ctx)
	if err != nil || len(pending) != 1 || pending[0].NodeKey != spurious.NodeKey {
		t.Fatalf("expected spurious pending request, got %+v (err=%v)", pending, err)
	}
	if err := cc.RejectOwnerJoinRequest(ctx, spurious.NodeKey.String()); err != nil {
		t.Fatalf("reject pending request: %v", err)
	}
	pending, err = cc.OwnerJoinRequests(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("rejected request should be removed from pending queue, got %+v (err=%v)", pending, err)
	}
}

func TestTrustedRenamePreservesActivePolicy(t *testing.T) {
	st, srv, web, _, _ := newTestManagedEnv(t, nil)
	var pairing struct{ Code string }
	web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusOK, &pairing)
	dir := filepath.Join(t.TempDir(), "signer")
	if err := trustednode.Prepare(dir); err != nil {
		t.Fatal(err)
	}
	signer, trust, err := trustednode.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &handlerTransport{h: srv.Handler(), https: true}}
	cc := client.NewTrustedNodeClient("https://center.test", trust.NetworkID(), ed25519.NewKeyFromSeed(signer.Seed), hc)
	if _, err := trustednode.Pair(t.Context(), cc, dir, pairing.Code); err != nil {
		t.Fatal(err)
	}
	_, active, _ := st.OwnerTopology()
	policy := owner.Policy{Overlay: active.Snapshot.Overlay, DNS: types.DNSConfig{EnableMagicDNS: true, MagicDNSSuffix: "ack.internal"}}
	var key types.PublicKey
	key[0] = 42
	member, err := trustednode.NextMember(policy, nil, key, "old-name", types.IPv6Unavailable)
	if err != nil {
		t.Fatal(err)
	}
	policy.Members = []owner.Member{member}
	publish := func(path string, source []byte) uint64 {
		t.Helper()
		v, err := trustedSDK.Publish(t.Context(), cc, dir, path, source, time.Hour, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	encode := func() []byte {
		t.Helper()
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	publish("", encode())
	policy.DNS.EnableMagicDNS = false
	raw := encode()
	path := filepath.Join(t.TempDir(), "reviewed-policy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	version := publish(path, nil)
	rename := func() (uint64, error) {
		return trustedSDK.RenameMember(t.Context(), cc, dir, key.String(), "new-name", time.Hour)
	}
	if _, err := rename(); err == nil || !strings.Contains(err.Error(), "local policy source does not match") {
		t.Fatalf("rename accepted a stale policy source: %v", err)
	}
	if _, active, _ := st.OwnerTopology(); active.Checkpoint.Version != version || active.Snapshot.DNS.EnableMagicDNS {
		t.Fatal("rename changed the active policy despite stale input")
	}
	if err := os.WriteFile(filepath.Join(dir, trustednode.PolicyFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	renamed, err := rename()
	if err != nil || renamed != version+1 {
		t.Fatalf("rename against current source: v%d: %v", renamed, err)
	}
	if _, active, _ := st.OwnerTopology(); active.Snapshot.Members[0].Name != "new-name" || active.Snapshot.DNS.EnableMagicDNS {
		t.Fatalf("rename changed more than the name: %+v", active.Snapshot)
	}
	// Retry after the center committed but the local policy update was lost.
	if err := os.WriteFile(filepath.Join(dir, trustednode.PolicyFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if retried, err := rename(); err != nil || retried != renamed {
		t.Fatalf("retry should reconcile the local source at v%d: v%d, %v", renamed, retried, err)
	}
	var local owner.Policy
	if err := owner.ReadJSON(filepath.Join(dir, trustednode.PolicyFile), owner.MaxPayload, &local); err != nil || local.Members[0].Name != "new-name" {
		t.Fatalf("retry did not persist renamed policy: %+v, %v", local.Members, err)
	}
}

func TestTrustedNodePairsWithSignedSTUNDefaults(t *testing.T) {
	const primary, alternate = "192.0.2.1:15662", "192.0.2.1:15663"
	for _, custom := range []bool{false, true} {
		name := "initial defaults"
		wantPrimary, wantAlternate := primary, alternate
		if custom {
			name = "existing override"
			wantPrimary, wantAlternate = "192.0.2.2:3478", ""
		}
		t.Run(name, func(t *testing.T) {
			st, srv, web, _, _ := newTestManagedEnv(t, func(cfg *control.Config) {
				cfg.STUNAddr, cfg.STUNAltAddr = primary, alternate
			})
			var pairing struct{ Code string }
			web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusOK, &pairing)
			dir := filepath.Join(t.TempDir(), "signer")
			if err := trustednode.Prepare(dir); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, trustednode.PolicyFile)
			if custom {
				raw, err := json.Marshal(owner.Policy{STUNAddr: wantPrimary})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			signer, trust, err := trustednode.LoadSigner(dir)
			if err != nil {
				t.Fatal(err)
			}
			hc := &http.Client{Transport: &handlerTransport{h: srv.Handler(), https: true}}
			cc := client.NewTrustedNodeClient("https://center.test", trust.NetworkID(), ed25519.NewKeyFromSeed(signer.Seed), hc)
			if version, err := trustednode.Pair(t.Context(), cc, dir, pairing.Code); err != nil || version != 1 {
				t.Fatalf("pairing: v%d (%v)", version, err)
			}
			_, active, _ := st.OwnerTopology()
			if active == nil || active.Snapshot.STUNAddr != wantPrimary || active.Snapshot.STUNAltAddr != wantAlternate {
				t.Fatalf("signed STUN defaults: %+v", active)
			}
			var policy owner.Policy
			if err := owner.ReadJSON(path, owner.MaxPayload, &policy); err != nil {
				t.Fatal(err)
			}
			if policy.STUNAddr != wantPrimary || policy.STUNAltAddr != wantAlternate {
				t.Fatalf("saved STUN addresses = %q, %q", policy.STUNAddr, policy.STUNAltAddr)
			}
		})
	}
}

func TestTrustedNodePairingAndSignedPolicy(t *testing.T) {
	st, srv, web, _, signerPath := newTestManagedEnv(t, nil)
	const origin = "https://center.test"
	nodeHandler := srv.Handler()
	hc := &http.Client{Transport: &handlerTransport{h: nodeHandler, https: true}}
	var pairing struct{ Code string }
	web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusOK, &pairing)
	var previous = pairing
	web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusOK, &pairing)
	if pairing.Code == previous.Code || len(pairing.Code) != 32 {
		t.Fatal("pairing code was not replaced")
	}
	var session struct {
		SetupPending bool
		OwnerMode    string
	}
	web.doJSON(http.MethodGet, "/admin/api/session", nil, http.StatusOK, &session)
	if !session.SetupPending || session.OwnerMode != "trusted-node-waiting" {
		t.Fatalf("expected waiting mode: %+v", session)
	}
	web.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]bool{"confirm": true}, http.StatusConflict, nil)
	w := httptest.NewRecorder()
	nodeHandler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, origin+"/api/v1/node/register", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("node registration opened before trusted pairing: %d", w.Code)
	}

	newSigner := func() (owner.Trust, ed25519.PrivateKey, *client.ControllerClient) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		trust := owner.NewTrust(pub, 1)
		return trust, priv, client.NewTrustedNodeClient(origin, trust.NetworkID(), priv, hc)
	}
	sign := func(key ed25519.PrivateKey, v uint64) types.OwnerAuthorization {
		t.Helper()
		now := time.Now()
		env, err := owner.Sign(owner.Snapshot{
			Version: v, ExpiresAt: now.Add(time.Hour), PacketFilter: []types.FilterRule{owner.DenyAll()},
		}, key, now)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	trust, priv, trusted := newSigner()
	_, otherKey, other := newSigner()
	env := sign(priv, 1)
	body, err := json.Marshal(map[string]any{"trust": trust, "authorization": env})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := httptest.NewRequest(http.MethodPost, origin+owner.TrustedNodePairPath, bytes.NewReader(body))
	unsigned.Header.Set(owner.TrustedNodePairCodeHeader, pairing.Code)
	w = httptest.NewRecorder()
	nodeHandler.ServeHTTP(w, unsigned)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("a copied snapshot and pairing code bypassed live proof: %d", w.Code)
	}
	if _, err := trusted.PairTrustedNode(t.Context(), previous.Code, trust, env); err == nil {
		t.Fatal("old pairing code worked after rotation")
	}
	if v, err := trusted.PairTrustedNode(t.Context(), pairing.Code, trust, env); err != nil || v != 1 {
		t.Fatalf("pairing: v%d (%v)", v, err)
	}
	otherTrust := owner.NewTrust(otherKey.Public().(ed25519.PublicKey), 1)
	if _, err := other.PairTrustedNode(t.Context(), pairing.Code, otherTrust, sign(otherKey, 1)); err == nil {
		t.Fatal("the second node replaced the trusted node")
	}
	if _, err := os.Stat(signerPath); !os.IsNotExist(err) {
		t.Fatalf("center created a private signing key: %v", err)
	}
	if pinned, ok := st.OwnerTrust(); !ok || pinned != trust || srv.OwnerMode() != "trusted-node" {
		t.Fatal("trusted mode did not pin the first node")
	}
	web.doJSON(http.MethodGet, "/admin/api/policy/active", nil, http.StatusOK, nil)
	web.doJSON(http.MethodGet, "/admin/api/trust", nil, http.StatusForbidden, nil)
	web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node", nil, http.StatusConflict, nil)
	web.doJSON(http.MethodPost, "/admin/api/setup/trusted-node/cancel", nil, http.StatusConflict, nil)
	for _, ep := range []struct{ method, path string }{
		{"POST", "/admin/api/keys"},
		{"POST", "/admin/api/requests/test/approve"},
		{"POST", "/admin/api/drafts"},
		{"POST", "/admin/api/authorization"},
		{"POST", "/admin/api/authorization/renew"},
		{"POST", "/admin/api/drafts/test/publish"},
		{"PUT", "/admin/api/nodes/test/inventory"},
		{"PUT", "/admin/api/delegation"},
		{"DELETE", "/admin/api/delegation"},
	} {
		web.doJSON(ep.method, ep.path, env, http.StatusForbidden, nil)
	}
	wrongAuthority := client.NewTrustedNodeClient(origin, trust.NetworkID(), otherKey, hc)
	if _, err := wrongAuthority.CreateKey(t.Context(), "not-trusted", false, 1); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("an unrelated management key was not rejected by the authority check: %v", err)
	}
	if _, err := trusted.CreateKey(t.Context(), "trusted", false, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := trusted.PublishOwnerAuthorization(t.Context(), sign(otherKey, 2)); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("the request signature bypassed snapshot verification: %v", err)
	}
	if v, err := trusted.PublishOwnerAuthorization(t.Context(), sign(priv, 2)); err != nil || v != 2 {
		t.Fatalf("trusted update: v%d (%v)", v, err)
	}
	if _, active, _ := st.OwnerTopology(); active == nil || active.Checkpoint.Version != 2 {
		t.Fatal("trusted update failed to replace the active snapshot")
	}
}

func TestCancelTrustedNodePairingReturnsToSetup(t *testing.T) {
	_, srv, web, _, _ := newTestManagedEnv(t, func(cfg *control.Config) {
		cfg.UseTLS = true
		cfg.RelayAddr = "[2001:db8::1]:15662"
	})
	const setup = "/admin/api/setup/trusted-node"
	var pairing struct{ Code string }
	web.doJSON(http.MethodPost, setup, nil, http.StatusOK, &pairing)
	nodeHandler := srv.Handler()
	challengeStatus := func() int {
		req := httptest.NewRequest(http.MethodGet, "https://center.test"+owner.TrustedNodePairPath+"/challenge", nil)
		req.Header.Set(owner.TrustedNodePairCodeHeader, pairing.Code)
		rec := httptest.NewRecorder()
		nodeHandler.ServeHTTP(rec, req)
		return rec.Code
	}
	if status := challengeStatus(); status != http.StatusOK {
		t.Fatalf("current code was not accepted: %d", status)
	}
	rec := httptest.NewRecorder()
	web.h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://center.test"+setup+"/cancel", nil))
	if rec.Code != http.StatusUnauthorized || srv.OwnerMode() != "trusted-node-waiting" {
		t.Fatal("an unauthenticated request affected the pending pairing")
	}

	var session struct {
		Authenticated  bool   `json:"authenticated"`
		SetupPending   bool   `json:"setupPending"`
		OwnerMode      string `json:"ownerMode"`
		NodeControlURL string `json:"nodeControlUrl"`
	}
	web.doJSON(http.MethodPost, setup+"/cancel", nil, http.StatusOK, &session)
	if !session.Authenticated || !session.SetupPending || session.OwnerMode != "unbound" ||
		session.NodeControlURL != "https://[2001:db8::1]:15662" {
		t.Fatalf("expected a fresh mode selection with the node URL: %+v", session)
	}
	if status := challengeStatus(); status != http.StatusForbidden {
		t.Fatalf("canceled pairing code was still accepted: %d", status)
	}
	rec = httptest.NewRecorder()
	nodeHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "https://center.test/api/v1/node/register", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("canceling opened node registration before setup: %d", rec.Code)
	}
	web.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]bool{"confirm": true}, http.StatusOK, nil)
	web.doJSON(http.MethodPost, setup+"/cancel", nil, http.StatusConflict, nil)
	if srv.OwnerMode() != "managed" {
		t.Fatalf("expected the managed binding to be retained, got %s", srv.OwnerMode())
	}
}
