package control_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func issueTestCode(t *testing.T, admin *adminSessionClient, direct bool) string {
	t.Helper()
	var out struct {
		Key string `json:"key"`
		Row struct {
			Direct bool `json:"direct"`
		} `json:"row"`
	}
	admin.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{
		"label": "test device", "ttlHours": 1, "direct": direct,
	}, http.StatusCreated, &out)
	if out.Key == "" || out.Row.Direct != direct {
		t.Fatal("unexpected enrollment code type")
	}
	return out.Key
}

func publishTestPolicy(t *testing.T, st *store.FileStore, srv *control.Server, edit func(*owner.Policy)) {
	t.Helper()
	_, active, _ := st.OwnerTopology()
	policy, ok := st.ManagedPolicySource(active.Checkpoint.Version)
	if !ok {
		t.Fatal("no published policy source")
	}
	edit(&policy)
	draft, err := st.SaveDraft(store.Draft{Policy: policy, Name: "manual policy", BaseVersion: active.Checkpoint.Version})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.ManagedPublishDraft(draft, "test administrator"); err != nil {
		t.Fatal(err)
	}
}

type dropRegisterReply struct{ dropped atomic.Bool }

func (d *dropRegisterReply) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && r.URL.Path == "/api/v1/node/register" && d.dropped.CompareAndSwap(false, true) {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, io.ErrUnexpectedEOF
	}
	return resp, err
}

func TestNodeUpEnrollmentStatusAndDirectInvitation(t *testing.T) {
	st, srv, admin, _, _ := newTestManagedEnv(t, nil)
	if _, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil {
		t.Fatal(err)
	}
	wire := httptest.NewServer(srv.Handler())
	t.Cleanup(wire.Close)
	newNode := func(name string, transport http.RoundTripper) *client.Node {
		cfg := client.NodeConfig{
			StatePath: filepath.Join(t.TempDir(), name+".json"), Hostname: name,
			TUNMode: client.TUNMemory, RequireOwner: true, DeferOwnerCheckUntilUp: true,
		}
		if transport != nil {
			cfg.HTTPClient = &http.Client{Transport: transport}
		}
		node, err := client.NewNode(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		return node
	}
	requestCode := issueTestCode(t, admin, false)
	requester := newNode("requester", nil)
	bad := client.UpOptions{ServerURL: wire.URL, AuthKey: "invalid-" + requestCode}
	if netmap, err := requester.Up(t.Context(), bad); err == nil || errors.Is(err, client.ErrAwaitingOwner) || netmap != nil {
		t.Fatalf("an invalid code must not look like a pending enrollment: %v", err)
	}
	if len(st.ListNodes()) != 0 {
		t.Fatal("invalid code created a coordination record")
	}
	if netmap, err := requester.Up(t.Context(), client.UpOptions{ServerURL: wire.URL, AuthKey: requestCode}); !errors.Is(err, client.ErrAwaitingOwner) || netmap != nil {
		t.Fatalf("normal code did not report pending owner approval: %v", err)
	}
	request := st.ListNodes()[0].Node
	publishTestPolicy(t, st, srv, func(p *owner.Policy) {
		p.Members = append(p.Members, owner.Member{ID: 1, Name: "approved", NodeKey: request.NodeKey, IPv4: netip.MustParseAddr("10.77.77.1")})
		p.ACL.ACLs = []types.ACLGrantEntry{{Action: "accept", Proto: "tcp", Src: []string{"*"}, Dst: []string{"node:1:443"}}}
	})
	if netmap, err := requester.Up(t.Context(), client.UpOptions{}); err != nil || netmap.Self.NodeKey != request.NodeKey {
		t.Fatalf("approved node could not retry without the code: %v", err)
	}
	guest := newNode("guest", &dropRegisterReply{})
	invite := issueTestCode(t, admin, true)
	join := client.UpOptions{ServerURL: wire.URL, AuthKey: invite}
	if _, err := guest.Up(t.Context(), join); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected an interrupted invitation reply: %v", err)
	}
	if netmap, err := guest.Up(t.Context(), join); err != nil ||
		netmap.Self.Name != "guest" || len(netmap.Self.ApprovedRoutes) != 0 {
		t.Fatalf("invited device did not go directly online as an ordinary member: %v", err)
	}
	_, active, _ := st.OwnerTopology()
	policy, ok := st.ManagedPolicySource(active.Checkpoint.Version)
	if !ok || len(policy.Members) != 2 || len(policy.ACL.ACLs) != 1 || policy.ACL.ACLs[0].Dst[0] != "node:1:443" {
		t.Fatal("invitation changed or lost the existing ACL")
	}
}

func registerInvite(h http.Handler, req types.RegisterRequest, token string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/node/register", bytes.NewReader(raw))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func invitationRequest(trust owner.Trust, key string, identity byte) types.RegisterRequest {
	return types.RegisterRequest{
		MachineKey: types.PublicKey{identity, 1}, NodeKey: types.PublicKey{identity, 2},
		AuthKey: key, OwnerNetworkID: trust.NetworkID(), Hostname: "invited",
		InviteRecovery: strings.Repeat("ab", 32),
		AdvertisedRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("192.168.4.0/24"),
		},
	}
}

func TestManagedInvitationExpiryRevocationAndConcurrentRedemption(t *testing.T) {
	st, srv, admin, _, _ := newTestManagedEnv(t, nil)
	trust, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	admin.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{
		"label": "invalid reusable invite", "direct": true, "reusable": true,
	}, http.StatusBadRequest, nil)
	admin.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{
		"label": "invalid invitation lifetime", "direct": true, "ttlHours": 25,
	}, http.StatusBadRequest, nil)
	anonymous := &adminSessionClient{t: t, h: admin.h}
	anonymous.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{"label": "not authorized", "direct": true},
		http.StatusUnauthorized, nil)
	h := srv.Handler()
	for _, revoked := range []bool{false, true} {
		ttl := time.Nanosecond
		if revoked {
			ttl = time.Hour
		}
		code, err := st.CreateInvitation("unavailable", ttl)
		if err != nil {
			t.Fatal(err)
		}
		if revoked {
			admin.doJSON(http.MethodPost, "/admin/api/keys/"+code.ID+"/revoke", nil, http.StatusOK, nil)
		}
		if w := registerInvite(h, invitationRequest(trust, code.Key, 1), ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("expired or revoked code accepted: %d", w.Code)
		}
	}
	if len(st.ListNodes()) != 0 {
		t.Fatal("unavailable codes created a device")
	}

	code := issueTestCode(t, admin, true)
	type redemption struct {
		request types.RegisterRequest
		reply   *httptest.ResponseRecorder
	}
	const participants = 8
	start := make(chan struct{})
	results := make(chan redemption, participants)
	for i := byte(1); i <= participants; i++ {
		go func(id byte) {
			req := invitationRequest(trust, code, id)
			<-start
			results <- redemption{request: req, reply: registerInvite(h, req, "")}
		}(i)
	}
	close(start)
	var winner redemption
	successes := 0
	for range participants {
		got := <-results
		switch got.reply.Code {
		case http.StatusOK:
			successes++
			winner = got
		case http.StatusUnauthorized:
		default:
			t.Errorf("unexpected contender result: %d", got.reply.Code)
		}
	}
	_, active, records := st.OwnerTopology()
	if successes != 1 || len(records) != 1 || len(active.Snapshot.Members) != 1 ||
		!active.Contains(winner.request.NodeKey) || len(active.Snapshot.Members[0].Routes) != 0 ||
		len(active.Snapshot.Members[0].Tags) != 0 {
		t.Fatal("invitation admitted more than one identity or granted unauthorized routes/tags")
	}
	var first, retry types.RegisterResponse
	if err := json.Unmarshal(winner.reply.Body.Bytes(), &first); err != nil || first.NetMap.OwnerAuthorization == nil {
		t.Fatalf("winning registration lacked signed membership: %v", err)
	}
	lostReplyRetry := registerInvite(h, winner.request, "")
	if err := json.Unmarshal(lostReplyRetry.Body.Bytes(), &retry); err != nil || lostReplyRetry.Code != 200 || retry.NodeToken != first.NodeToken {
		t.Fatalf("same device could not recover its lost reply: %d %v", lostReplyRetry.Code, err)
	}
	replay := winner.request
	replay.InviteRecovery = strings.Repeat("ff", 32)
	if w := registerInvite(h, replay, ""); w.Code != http.StatusForbidden {
		t.Fatalf("public identifiers and the invite alone allowed token recovery: %d", w.Code)
	}
	publishTestPolicy(t, st, srv, func(p *owner.Policy) { p.Members = nil })
	version := active.Checkpoint.Version + 1
	registerInvite(h, winner.request, first.NodeToken)
	_, active, _ = st.OwnerTopology()
	if active.Checkpoint.Version != version || active.Contains(winner.request.NodeKey) {
		t.Fatal("a spent invitation re-authorized a withdrawn member")
	}
}

func TestManagedInvitationRetriesAfterSigningFailureAndRestart(t *testing.T) {
	st, srv, admin, dbPath, signerPath := newTestManagedEnv(t, nil)
	trust, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	code := issueTestCode(t, admin, true)
	req := invitationRequest(trust, code, 7)
	if err := os.Rename(signerPath, signerPath+".hold"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(signerPath, 0o700); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	var pending types.RegisterResponse
	w := registerInvite(h, req, "")
	if err := json.Unmarshal(w.Body.Bytes(), &pending); err != nil || w.Code != http.StatusOK || pending.NetMap.OwnerAuthorization != nil || pending.NodeToken == "" {
		t.Fatalf("failed signing did not leave a pending registration: %d %v", w.Code, err)
	}
	if w := registerInvite(h, invitationRequest(trust, code, 8), ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("another identity could claim the code after a failed signing: %d", w.Code)
	}
	if err := os.Remove(signerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(signerPath+".hold", signerPath); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = store.OpenExistingFileStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv = control.NewServer(control.Config{RequireOwner: true, ManagedSignerPath: signerPath}, st)
	if err := srv.LoadManagedSigner(); err != nil {
		t.Fatal(err)
	}
	publishTestPolicy(t, st, srv, func(p *owner.Policy) { p.DNS.MagicDNSSuffix = "edited.internal" })
	versionBeforeRetry := st.Publications()[0].Version
	w = registerInvite(srv.Handler(), req, pending.NodeToken)
	_, active, records := st.OwnerTopology()
	if w.Code != http.StatusOK || !active.Contains(req.NodeKey) || active.Checkpoint.Version <= versionBeforeRetry ||
		active.Snapshot.DNS.MagicDNSSuffix != "edited.internal" || len(records) != 1 || records[0].InvitePending {
		t.Fatalf("retry did not add the same device to the latest policy: %d", w.Code)
	}
	list := st.ListPreAuthKeys()
	if len(list) != 1 || list[0].UsedCount != 1 || !list[0].Direct {
		t.Fatal("invitation was consumed more than once")
	}
}
