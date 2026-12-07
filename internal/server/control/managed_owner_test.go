package control_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/secfile"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func newTestManagedEnv(t *testing.T, cfgMod func(*control.Config)) (*store.FileStore, *control.Server, *adminSessionClient, string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "center")
	dbPath := filepath.Join(dir, "server.sqlite")
	signerPath := filepath.Join(dir, "managed-signer.json")
	st, err := store.NewFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SetAdminPassword(testWebAdminPassword); err != nil {
		t.Fatal(err)
	}
	cfg := control.Config{
		PublicHost:        "127.0.0.1",
		RelayAddr:         "127.0.0.1:8080",
		RequireOwner:      true,
		ManagedSignerPath: signerPath,
	}
	if cfgMod != nil {
		cfgMod(&cfg)
	}
	srv := control.NewServer(cfg, st)
	cli := &adminSessionClient{t: t, h: srv.AdminHandler()}
	cli.login(testWebAdminPassword, http.StatusOK)
	return st, srv, cli, dbPath, signerPath
}

func TestManagedOwnerWebSetupPublishTrustAndNodeVerify(t *testing.T) {
	_, srv, cli, _, signerPath := newTestManagedEnv(t, nil)

	var sess struct {
		SetupPending bool   `json:"setupPending"`
		OwnerMode    string `json:"ownerMode"`
	}
	cli.doJSON(http.MethodGet, "/admin/api/session", nil, http.StatusOK, &sess)
	if !sess.SetupPending || sess.OwnerMode != "unbound" {
		t.Fatalf("unexpected initial session: %+v", sess)
	}

	// Confirmation is mandatory.
	cli.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]any{"confirm": false}, http.StatusBadRequest, nil)

	var initResp struct {
		NetworkID string `json:"networkId"`
		PublicKey string `json:"publicKey"`
		OwnerMode string `json:"ownerMode"`
		Version   uint64 `json:"version"`
	}
	cli.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]any{"confirm": true}, http.StatusOK, &initResp)
	var traffic struct {
		PerNode      map[string]json.RawMessage `json:"perNodeTriggers"`
		InitMapBytes *uint64                    `json:"initMapBytes"`
	}
	cli.doJSON(http.MethodGet, "/admin/api/map-traffic", nil, http.StatusOK, &traffic)
	if traffic.PerNode == nil || traffic.InitMapBytes == nil {
		t.Fatal("map traffic diagnostics missing tenant counters")
	}
	anonymous := &adminSessionClient{t: t, h: srv.AdminHandler()}
	anonymous.doJSON(http.MethodGet, "/admin/api/map-traffic", nil, http.StatusUnauthorized, nil)
	if initResp.OwnerMode != "managed" || initResp.Version != 1 || initResp.NetworkID == "" {
		t.Fatalf("unexpected managed init response: %+v", initResp)
	}
	if _, err := os.Stat(signerPath); err != nil {
		t.Fatalf("expected managed signer persisted at %s: %v", signerPath, err)
	}
	// Cannot re-initialize once bound.
	cli.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]any{"confirm": true}, http.StatusConflict, nil)

	// Download public trust.json.
	trustRec := cli.doJSON(http.MethodGet, "/admin/api/trust", nil, http.StatusOK, nil)
	var downloadedTrust owner.Trust
	if err := json.Unmarshal(trustRec.Body.Bytes(), &downloadedTrust); err != nil {
		t.Fatalf("decode downloaded trust.json: %v", err)
	}
	if err := downloadedTrust.Validate(); err != nil || downloadedTrust.NetworkID() != initResp.NetworkID {
		t.Fatalf("invalid downloaded trust: %+v err=%v", downloadedTrust, err)
	}

	// Create enrollment key and register a node.
	var keyResp struct {
		Key string `json:"key"`
	}
	cli.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{"label": "managed-node", "ttlHours": 1}, http.StatusCreated, &keyResp)

	var machineKey, nodeKey types.PublicKey
	machineKey[0] = 0x11
	nodeKey[0] = 0x42
	nodeKey[31] = 0x24
	regBody, _ := json.Marshal(types.RegisterRequest{
		OwnerNetworkID: initResp.NetworkID,
		AuthKey:        keyResp.Key,
		MachineKey:     machineKey,
		NodeKey:        nodeKey,
		Hostname:       "office-nas",
		OS:             "linux",
	})
	nodeHandler := srv.Handler()
	regRec := httptest.NewRecorder()
	nodeHandler.ServeHTTP(regRec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/node/register", bytes.NewReader(regBody)))
	if regRec.Code != http.StatusOK {
		t.Fatalf("node register failed: %d %s", regRec.Code, regRec.Body.String())
	}
	var firstReg types.RegisterResponse
	if err := json.Unmarshal(regRec.Body.Bytes(), &firstReg); err != nil {
		t.Fatal(err)
	}
	if firstReg.NetMap.OwnerAuthorization != nil {
		t.Fatalf("pending node must not receive authorization before approval")
	}

	// Find initial draft, add the pending node, and publish in one click.
	var drafts []struct {
		ID        string `json:"id"`
		UpdatedAt string `json:"updatedAt"`
	}
	cli.doJSON(http.MethodGet, "/admin/api/drafts", nil, http.StatusOK, &drafts)
	if len(drafts) != 1 {
		t.Fatalf("expected 1 initial managed draft, got %d", len(drafts))
	}
	var addOut struct {
		Draft struct {
			ID        string `json:"id"`
			UpdatedAt string `json:"updatedAt"`
		} `json:"draft"`
	}
	revPath := "/admin/api/drafts/" + drafts[0].ID + "/members?revision=" + url.QueryEscape(drafts[0].UpdatedAt)
	cli.doJSON(http.MethodPost, revPath, map[string]any{
		"nodeKey": nodeKey.String(),
		"name":    "office-nas",
	}, http.StatusOK, &addOut)

	var pubOut struct {
		Version uint64 `json:"version"`
	}
	pubPath := "/admin/api/drafts/" + addOut.Draft.ID + "/publish?revision=" + url.QueryEscape(addOut.Draft.UpdatedAt)
	cli.doJSON(http.MethodPost, pubPath, nil, http.StatusOK, &pubOut)
	if pubOut.Version != 2 {
		t.Fatalf("expected published version 2, got %d", pubOut.Version)
	}

	// Re-register with the saved node token and verify the node receives a valid signed snapshot.
	reg2Body, _ := json.Marshal(types.RegisterRequest{
		OwnerNetworkID: initResp.NetworkID,
		MachineKey:     machineKey,
		NodeKey:        nodeKey,
		Hostname:       "office-nas",
	})
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/node/register", bytes.NewReader(reg2Body))
	req2.Header.Set("Authorization", "Bearer "+firstReg.NodeToken)
	reg2Rec := httptest.NewRecorder()
	nodeHandler.ServeHTTP(reg2Rec, req2)
	if reg2Rec.Code != http.StatusOK {
		t.Fatalf("re-register failed: %d %s", reg2Rec.Code, reg2Rec.Body.String())
	}
	var approvedReg types.RegisterResponse
	if err := json.Unmarshal(reg2Rec.Body.Bytes(), &approvedReg); err != nil {
		t.Fatal(err)
	}
	if approvedReg.NetMap.OwnerAuthorization == nil {
		t.Fatal("approved node did not receive signed OwnerAuthorization")
	}
	verified, err := owner.Verify(downloadedTrust, *approvedReg.NetMap.OwnerAuthorization)
	if err != nil {
		t.Fatalf("node could not verify managed authorization with downloaded trust.json: %v", err)
	}
	if verified.Checkpoint.Version != 2 || !verified.Contains(nodeKey) {
		t.Fatalf("unexpected verified snapshot: v%d contains=%v", verified.Checkpoint.Version, verified.Contains(nodeKey))
	}

	// Manual renewal bumps version to 3 without dropping the member.
	var renewOut struct {
		Version uint64 `json:"version"`
		Renewed bool   `json:"renewed"`
	}
	cli.doJSON(http.MethodPost, "/admin/api/authorization/renew", nil, http.StatusOK, &renewOut)
	if !renewOut.Renewed || renewOut.Version != 3 {
		t.Fatalf("unexpected renew result: %+v", renewOut)
	}
}

func TestManagedOwnerPersistsAcrossRestartAndRejectsMismatch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "center")
	dbPath := filepath.Join(dir, "server.sqlite")
	signerPath := filepath.Join(dir, "managed-signer.json")

	st1, err := store.NewFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	srv1 := control.NewServer(control.Config{
		PublicHost:        "127.0.0.1",
		RequireOwner:      true,
		ManagedSignerPath: signerPath,
	}, st1)
	trust, ver, err := srv1.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test")
	if err != nil || ver != 1 {
		t.Fatalf("InitializeManagedOwner: v%d err=%v", ver, err)
	}
	if err := st1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen database and reload managed signer.
	st2, err := store.NewFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	srv2 := control.NewServer(control.Config{
		PublicHost:        "127.0.0.1",
		RequireOwner:      true,
		ManagedSignerPath: signerPath,
	}, st2)
	if err := srv2.LoadManagedSigner(); err != nil {
		t.Fatalf("LoadManagedSigner after restart: %v", err)
	}
	if srv2.OwnerMode() != "managed" {
		t.Fatalf("expected managed mode after restart, got %q", srv2.OwnerMode())
	}
	renewVer, verified, renewed, err := srv2.RenewManagedAuthorization("test", true)
	if err != nil || !renewed || renewVer != 2 || verified.Snapshot.NetworkID != trust.NetworkID() {
		t.Fatalf("renew after restart: v%d renewed=%v err=%v", renewVer, renewed, err)
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}

	// Replace signer file with an unrelated key and verify LoadManagedSigner fails fast.
	_, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	badRaw, _ := json.Marshal(map[string]any{"seed": otherKey.Seed(), "lastVersion": 5})
	if err := secfile.WritePrivate(signerPath, badRaw); err != nil {
		t.Fatal(err)
	}
	st3, err := store.NewFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	srv3 := control.NewServer(control.Config{
		PublicHost:        "127.0.0.1",
		RequireOwner:      true,
		ManagedSignerPath: signerPath,
	}, st3)
	if err := srv3.LoadManagedSigner(); err == nil {
		t.Fatal("expected LoadManagedSigner to reject a mismatched key")
	}
}

func TestManagedOwnerMissingSignerAndPendingSetupRecovery(t *testing.T) {
	for _, signerWritten := range []bool{false, true} {
		name := "before_key_write"
		if signerWritten {
			name = "after_key_write"
		}
		t.Run(name, func(t *testing.T) {
			st, _, _, db, signerPath := newTestManagedEnv(t, nil)
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			pending := owner.NewTrust(pub, 1)
			prefix := netip.MustParsePrefix("10.88.99.0/24")
			pending.Overlay, err = owner.NewOverlay(prefix, netip.Addr{})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.PrepareManagedOwner(pending); err != nil {
				t.Fatal(err)
			}
			if signerWritten {
				raw, err := json.Marshal(map[string]any{"seed": key.Seed(), "lastVersion": 1, "overlay": pending.Overlay})
				if err != nil {
					t.Fatal(err)
				}
				if err := secfile.WritePrivate(signerPath, raw); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := store.NewFileStore(db)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			cfg := control.Config{RequireOwner: true, ManagedSignerPath: signerPath}
			restarted := control.NewServer(cfg, reopened)
			if err := restarted.LoadManagedSigner(); err != nil {
				t.Fatal(err)
			}
			if _, ok := reopened.OwnerTrust(); ok || restarted.OwnerMode() != "unbound" {
				t.Fatal("pending setup exposed a pinned trust")
			}
			cli := &adminSessionClient{t: t, h: restarted.AdminHandler()}
			cli.login(testWebAdminPassword, http.StatusOK)
			cli.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]any{"confirm": true}, http.StatusOK, nil)
			got, ok := reopened.OwnerTrust()
			if _, active, _ := reopened.OwnerTopology(); !ok || active == nil || active.Checkpoint.Version != 1 || got.Overlay != pending.Overlay || len(reopened.DraftSummaries()) != 1 {
				t.Fatal("resumed setup did not commit the original overlay, first authorization and draft")
			}
			if signerWritten && got.PublicKey != pending.PublicKey {
				t.Fatal("resumed setup replaced its existing key")
			}
			if err := os.Remove(signerPath); err != nil {
				t.Fatal(err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err = store.NewFileStore(db)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			noSigner := control.NewServer(cfg, reopened)
			if err := noSigner.LoadManagedSigner(); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "restore the original key") || noSigner.OwnerMode() != "managed" {
				t.Fatalf("managed database without its signer: mode=%q err=%v", noSigner.OwnerMode(), err)
			}
		})
	}
}

func TestManagedOwnerRejectsStaleDraftAndReviewedBase(t *testing.T) {
	st, srv, cli, _, _ := newTestManagedEnv(t, nil)
	if _, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil {
		t.Fatal(err)
	}
	first := st.ListDrafts()[0]
	stale, err := st.SaveDraft(store.Draft{Name: "other draft", BaseVersion: 1, Policy: first.Policy})
	if err != nil {
		t.Fatal(err)
	}
	draftPath := "/admin/api/drafts/" + stale.ID
	revision := "?revision=" + url.QueryEscape(stale.UpdatedAt.Format(time.RFC3339Nano))
	cli.doJSON(http.MethodPost, draftPath+"/publish", nil, http.StatusBadRequest, nil)
	if version, _, renewed, err := srv.RenewManagedAuthorization("test", true); err != nil || !renewed || version != 2 {
		t.Fatalf("renewal: v%d renewed=%v err=%v", version, renewed, err)
	}
	for _, summary := range st.DraftSummaries() {
		if summary.BaseStale {
			t.Fatal("pure renewal marked an unchanged draft stale")
		}
	}
	first.Policy.DNS.MagicDNSSuffix = "updated.ack.internal"
	edited, err := st.UpdateDraft(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.ManagedPublishDraft(first, "test"); !errors.Is(err, store.ErrDraftChanged) {
		t.Fatalf("published a replaced draft revision: %v", err)
	}
	active, err := srv.ManagedPublishDraft(edited, "test")
	if err != nil {
		t.Fatalf("could not publish an up-to-date draft after a pure renewal: %v", err)
	}
	cli.doJSON(http.MethodPost, draftPath+"/publish"+revision, nil, http.StatusConflict, nil)
	if _, err := srv.ManagedPublishDraft(stale, "test"); !errors.Is(err, store.ErrDraftBaseChanged) {
		t.Fatalf("storage accepted a stale base: %v", err)
	}
	cli.doJSON(http.MethodPut, draftPath+revision, map[string]any{"rebase": true, "reviewedVersion": "2"}, http.StatusConflict, nil)
	_, after, _ := st.OwnerTopology()
	if after.Checkpoint != active.Checkpoint {
		t.Fatal("a stale publication replaced the active authorization")
	}
	cli.doJSON(http.MethodPut, draftPath+revision, map[string]any{
		"rebase": true, "reviewedVersion": strconv.FormatUint(active.Checkpoint.Version, 10),
	}, http.StatusOK, nil)
	current, err := st.GetDraft(stale.ID)
	if err != nil || current.BaseVersion != active.Checkpoint.Version {
		t.Fatalf("reviewed base was not stored: %+v, %v", current, err)
	}
}

func TestManagedIPv6PreferenceFollowsPublication(t *testing.T) {
	st, srv, cli, _, _ := newTestManagedEnv(t, nil)
	if _, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil {
		t.Fatal(err)
	}
	draft := st.ListDrafts()[0]
	draft.Policy.AutoIPv6 = false
	draft, err := st.UpdateDraft(draft)
	if err != nil {
		t.Fatal(err)
	}
	checkNewDraft := func(name string, enabled bool) {
		t.Helper()
		var reply struct{ Draft store.Draft }
		cli.doJSON(http.MethodPost, "/admin/api/drafts", map[string]any{
			"name": name, "fromActive": true,
		}, http.StatusCreated, &reply)
		if reply.Draft.Policy.AutoIPv6 != enabled {
			t.Fatalf("new draft allocation=%v, want %v", reply.Draft.Policy.AutoIPv6, enabled)
		}
	}
	checkNewDraft("before disabling IPv6", true)
	active, err := srv.ManagedPublishDraft(draft, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, policyVersion := st.OwnerPolicyTopology(); policyVersion != active.Checkpoint.Version {
		t.Fatal("changing only the allocation preference did not invalidate older drafts")
	}
	if _, _, renewed, err := srv.RenewManagedAuthorization("test", true); err != nil || !renewed {
		t.Fatalf("renewal: renewed=%v err=%v", renewed, err)
	}
	checkNewDraft("after disabling IPv6 and renewing", false)
}

func TestManagedOwnerAutoRenewalLoop(t *testing.T) {
	st, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	srv := control.NewServer(control.Config{
		PublicHost:         "127.0.0.1",
		RequireOwner:       true,
		ManagedValidFor:    600 * time.Millisecond,
		ManagedRenewBefore: 250 * time.Millisecond,
		ManagedRenewTick:   25 * time.Millisecond,
	}, st)
	if _, ver, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil || ver != 1 {
		t.Fatalf("init managed: v%d err=%v", ver, err)
	}
	_, initial, _ := st.OwnerTopology()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.StartManagedRenewalLoop(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, current, _ := st.OwnerTopology()
		if current != nil && current.Checkpoint.Version >= 2 && current.Snapshot.ExpiresAt.After(initial.Snapshot.ExpiresAt) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	_, current, _ := st.OwnerTopology()
	t.Fatalf("managed snapshot was not renewed in time: initial=v%d current=v%d", initial.Checkpoint.Version, current.Checkpoint.Version)
}
