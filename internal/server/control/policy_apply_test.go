package control_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

func newManagedPolicyMember(t *testing.T) (*store.FileStore, *adminSessionClient, types.PublicKey, string) {
	t.Helper()
	st, srv, cli, _, signerPath := newTestManagedEnv(t, nil)
	var initResp struct {
		NetworkID string `json:"networkId"`
	}
	cli.doJSON(http.MethodPost, "/admin/api/setup/managed", map[string]any{
		"confirm": true,
	}, http.StatusOK, &initResp)

	var keyOut struct {
		Key string `json:"key"`
	}
	cli.doJSON(http.MethodPost, "/admin/api/keys", map[string]any{
		"label": "router-a", "ttlHours": 1,
	}, http.StatusCreated, &keyOut)

	var machineKey, nodeKey types.PublicKey
	machineKey[0] = 0x21
	nodeKey[0] = 0x55
	nodeKey[31] = 0x77
	regBody, _ := json.Marshal(types.RegisterRequest{
		OwnerNetworkID: initResp.NetworkID,
		AuthKey:        keyOut.Key,
		MachineKey:     machineKey,
		NodeKey:        nodeKey,
		Hostname:       "raw-box",
		OS:             "linux",
	})
	regRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(regRec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/node/register", bytes.NewReader(regBody)))
	if regRec.Code != http.StatusOK {
		t.Fatalf("node register failed: %d %s", regRec.Code, regRec.Body.String())
	}

	// Approve with custom name, IPv4, tags, and routes in one step.
	var approved struct {
		Member  owner.Member `json:"member"`
		Version uint64       `json:"version"`
	}
	cli.doJSON(http.MethodPost, "/admin/api/requests/"+url.PathEscape(nodeKey.String())+"/approve", map[string]any{
		"confirmed": true,
		"name":      "edge-gw",
		"ipv4":      "10.77.77.10",
		"tags":      []string{"tag:router"},
		"routes":    []string{"192.168.10.0/24"},
	}, http.StatusOK, &approved)
	if approved.Member.Name != "edge-gw" || approved.Member.IPv4 != netip.MustParseAddr("10.77.77.10") {
		t.Fatalf("approved member = %+v", approved.Member)
	}
	if len(approved.Member.Routes) != 1 || approved.Member.Routes[0] != netip.MustParsePrefix("192.168.10.0/24") {
		t.Fatalf("approved routes = %+v", approved.Member.Routes)
	}
	return st, cli, nodeKey, signerPath
}

type activePolicyResponse struct {
	Authorization struct {
		Version uint64 `json:"version"`
	} `json:"authorization"`
	Policy                owner.Policy `json:"policy"`
	PolicySourceAvailable bool         `json:"policySourceAvailable"`
}

func getActivePolicy(cli *adminSessionClient) activePolicyResponse {
	var active activePolicyResponse
	cli.doJSON(http.MethodGet, "/admin/api/policy/active", nil, http.StatusOK, &active)
	return active
}

func TestManagedDirectPolicyApplyAndRoutes(t *testing.T) {
	st, cli, nodeKey, _ := newManagedPolicyMember(t)
	nodePath := "/admin/api/nodes/" + url.PathEscape(nodeKey.String())

	active := getActivePolicy(cli)
	if !active.PolicySourceAvailable || len(active.Policy.Members) != 1 {
		t.Fatalf("active policy = %+v (source=%v)", active.Policy, active.PolicySourceAvailable)
	}

	// PUT /admin/api/policy/active applies ACL rules + group immediately without drafts.
	nextPol := active.Policy
	nextPol.AutoIPv6 = true
	nextPol.ACL = types.ACLPolicy{
		Groups: map[string][]string{"group:ops": {"tag:router"}},
		ACLs: []types.ACLGrantEntry{
			{Action: "accept", Proto: "*", Src: []string{"group:ops"}, Dst: []string{"*:*"}},
		},
	}
	var applied struct {
		OK      bool         `json:"ok"`
		Version uint64       `json:"version"`
		Policy  owner.Policy `json:"policy"`
	}
	cli.doJSON(http.MethodPut, "/admin/api/policy/active", map[string]any{
		"baseVersion": active.Authorization.Version,
		"policy":      nextPol,
		"action":      "acl.update",
	}, http.StatusOK, &applied)
	if !applied.OK || applied.Version <= active.Authorization.Version || len(applied.Policy.ACL.ACLs) != 1 {
		t.Fatalf("applied = %+v", applied)
	}
	if !applied.Policy.AutoIPv6 || !getActivePolicy(cli).Policy.AutoIPv6 {
		t.Fatal("immediate publication did not retain the automatic IPv6 preference")
	}

	// Stale baseVersion is rejected with 409 Conflict.
	cli.doJSON(http.MethodPut, "/admin/api/policy/active", map[string]any{
		"baseVersion": active.Authorization.Version,
		"policy":      nextPol,
	}, http.StatusConflict, nil)

	// POST /admin/api/nodes/{key}/routes updates member routes directly.
	var routeRes struct {
		OK      bool   `json:"ok"`
		Version uint64 `json:"version"`
	}
	cli.doJSON(http.MethodPost, nodePath+"/routes", map[string]any{
		"baseVersion": strconv.FormatUint(applied.Version, 10),
		"routes":      []string{"0.0.0.0/0"},
	}, http.StatusOK, &routeRes)
	if !routeRes.OK || routeRes.Version <= applied.Version {
		t.Fatalf("routeRes = %+v", routeRes)
	}
	cli.doJSON(http.MethodPost, nodePath+"/routes", map[string]any{
		"baseVersion": applied.Version,
		"routes":      []string{"192.168.10.0/24"},
	}, http.StatusConflict, nil)
	memberEdit := map[string]any{
		"baseVersion": applied.Version,
		"name":        "edge-gw-hq",
		"ipv4":        "10.77.77.11",
		"tags":        []string{"tag:router", "tag:hq"},
		"routes":      []string{"192.168.10.0/24"},
	}
	cli.doJSON(http.MethodPut, nodePath+"/member", memberEdit, http.StatusConflict, nil)
	active = getActivePolicy(cli)
	if active.Authorization.Version != routeRes.Version || !active.Policy.AutoIPv6 ||
		len(active.Policy.Members[0].Routes) != 1 || active.Policy.Members[0].Routes[0] != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf("stale editor or route update changed the active policy: %+v", active)
	}

	// Export policy.json works without drafts.
	cli.doJSON(http.MethodGet, "/admin/api/policy/export", nil, http.StatusOK, nil)

	// PUT /admin/api/nodes/{key}/member updates member name, IP, tags, and routes atomically.
	var memberRes struct {
		OK      bool         `json:"ok"`
		Version uint64       `json:"version"`
		Member  owner.Member `json:"member"`
	}
	memberEdit["baseVersion"] = routeRes.Version
	memberEdit["routes"] = []string{"192.168.20.0/24"}
	cli.doJSON(http.MethodPut, nodePath+"/member", memberEdit, http.StatusOK, &memberRes)
	if !memberRes.OK || memberRes.Member.Name != "edge-gw-hq" || memberRes.Member.IPv4 != netip.MustParseAddr("10.77.77.11") {
		t.Fatalf("memberRes = %+v", memberRes)
	}

	// POST /admin/api/nodes/{key}/revoke atomically revokes the key AND removes the member from signed policy.
	var revokeRes struct {
		OK                bool   `json:"ok"`
		RemovedFromPolicy bool   `json:"removedFromPolicy"`
		Version           uint64 `json:"version"`
	}
	cli.doJSON(http.MethodPost, nodePath+"/revoke", nil, http.StatusOK, &revokeRes)
	if !revokeRes.OK || !revokeRes.RemovedFromPolicy || revokeRes.Version <= memberRes.Version {
		t.Fatalf("revokeRes = %+v", revokeRes)
	}
	active = getActivePolicy(cli)
	nodes := st.ListNodes()
	if len(active.Policy.Members) != 0 || len(nodes) != 1 || !nodes[0].Node.KeyRevoked {
		t.Fatalf("membership and coordination key did not both change: members=%+v, revoked=%v", active.Policy.Members, len(nodes) == 1 && nodes[0].Node.KeyRevoked)
	}
}

func TestManagedPolicyApplyRequiresPolicyAndBase(t *testing.T) {
	_, cli, _, _ := newManagedPolicyMember(t)
	before := getActivePolicy(cli)
	path := "/admin/api/policy/active"
	for _, body := range []map[string]any{
		{},
		{"baseVersion": before.Authorization.Version, "policy": nil},
		{"baseVersion": before.Authorization.Version, "policy": map[string]any{}},
		{"policy": before.Policy},
	} {
		cli.doJSON(http.MethodPut, path, body, http.StatusBadRequest, nil)
	}
	cli.doJSON(http.MethodPut, path, map[string]any{"baseVersion": 0, "policy": before.Policy}, http.StatusConflict, nil)
	after := getActivePolicy(cli)
	if after.Authorization.Version != before.Authorization.Version || len(after.Policy.Members) != 1 {
		t.Fatalf("rejected requests changed the signed policy: %+v", after)
	}
}

func TestManagedPolicyMissingSourceBlocksEditsAndRevocation(t *testing.T) {
	st, cli, nodeKey, signerPath := newManagedPolicyMember(t)
	before := getActivePolicy(cli)
	pol := before.Policy
	pol.ACL.ACLs = []types.ACLGrantEntry{{Action: "accept", Proto: "*", Src: []string{"*"}, Dst: []string{"*:*"}}}
	var signer struct {
		Seed        []byte        `json:"seed"`
		LastVersion uint64        `json:"lastVersion"`
		Overlay     types.Overlay `json:"overlay"`
	}
	if err := owner.ReadJSON(signerPath, 4096, &signer); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	snap, err := pol.Snapshot(before.Authorization.Version+1, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	env, err := owner.Sign(snap, ed25519.NewKeyFromSeed(signer.Seed), now)
	if err != nil {
		t.Fatal(err)
	}
	// An externally signed publication has no editable source at the center.
	if _, _, err := st.PublishOwner(env, now); err != nil {
		t.Fatal(err)
	}
	active := getActivePolicy(cli)
	if active.PolicySourceAvailable {
		t.Fatal("expected the signed policy to have no editable source")
	}
	active.Policy.DNS.MagicDNSSuffix = "changed.internal"
	cli.doJSON(http.MethodPut, "/admin/api/policy/active", map[string]any{
		"baseVersion": active.Authorization.Version, "policy": active.Policy, "action": "dns.update",
	}, http.StatusConflict, nil)
	cli.doJSON(http.MethodGet, "/admin/api/policy/export", nil, http.StatusConflict, nil)
	cli.doJSON(http.MethodPost, "/admin/api/nodes/"+url.PathEscape(nodeKey.String())+"/revoke", nil, http.StatusConflict, nil)
	_, verified, records := st.OwnerTopology()
	if verified.Checkpoint.Version != active.Authorization.Version || !verified.Contains(nodeKey) ||
		verified.Snapshot.PacketFilter[0].Action != types.FilterAccept || len(records) != 1 || records[0].Node.KeyRevoked {
		t.Fatal("rejected edits changed the signed policy or coordination record")
	}
	cli.doJSON(http.MethodPut, "/admin/api/policy/active", map[string]any{
		"baseVersion": active.Authorization.Version, "policy": pol, "replace": true,
	}, http.StatusOK, nil)
	if repaired := getActivePolicy(cli); !repaired.PolicySourceAvailable || len(repaired.Policy.ACL.ACLs) != 1 {
		t.Fatal("explicit import did not restore the edited source")
	}
}
