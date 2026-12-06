package control_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestManagedApprovalPublishesOnlyReviewedDevice(t *testing.T) {
	st, srv, admin, _, _ := newTestManagedEnv(t, nil)
	if _, _, err := srv.InitializeManagedOwner(netip.Prefix{}, netip.Addr{}, "test"); err != nil {
		t.Fatal(err)
	}
	wire := httptest.NewServer(srv.Handler())
	t.Cleanup(wire.Close)

	requestNode := func(hostname string, direct bool) *client.Node {
		t.Helper()
		node, err := client.NewNode(client.NodeConfig{
			StatePath: filepath.Join(t.TempDir(), "node.json"), Hostname: hostname,
			TUNMode: client.TUNMemory, RequireOwner: true, DeferOwnerCheckUntilUp: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		_, err = node.Up(t.Context(), client.UpOptions{ServerURL: wire.URL, AuthKey: issueTestCode(t, admin, direct)})
		if direct && err != nil || !direct && !errors.Is(err, client.ErrAwaitingOwner) {
			t.Fatalf("enrollment for %s: %v", hostname, err)
		}
		return node
	}
	requestNode("existing-device", true)
	publishTestPolicy(t, st, srv, func(policy *owner.Policy) {
		policy.ACL.ACLs = []types.ACLGrantEntry{{Action: "accept", Proto: "tcp", Src: []string{"node:1"}, Dst: []string{"node:1:443"}}}
	})
	node := requestNode("pending-device", false)
	nk := node.Status().SelfNodePublicKey
	key, err := types.ParsePublicKey(nk)
	if err != nil {
		t.Fatal(err)
	}
	_, before, _ := st.OwnerTopology()
	draftPolicy, ok := st.ManagedPolicySource(before.Checkpoint.Version)
	if !ok {
		t.Fatal("published policy source is missing")
	}
	draftPolicy.DNS.MagicDNSSuffix = "unpublished.example"
	draftPolicy.Members = append(draftPolicy.Members, owner.Member{
		ID: 99, NodeKey: key, Name: "unpublished-name", IPv4: netip.MustParseAddr("10.77.77.99"),
		Tags: []string{"tag:unpublished"}, Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	})
	draft, err := st.SaveDraft(store.Draft{
		Name: "Unpublished changes", BaseVersion: before.Checkpoint.Version, Policy: draftPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/admin/api/requests/" + nk + "/approve"
	body := map[string]bool{"confirmed": true}
	anonymous := &adminSessionClient{t: t, h: srv.AdminHandler()}
	anonymous.doJSON(http.MethodPost, path, body, http.StatusUnauthorized, nil)
	admin.doJSON(http.MethodPost, path, map[string]bool{"confirmed": false}, http.StatusBadRequest, nil)
	admin.doJSON(http.MethodPost, path, map[string]any{"confirmed": true, "draftId": draft.ID}, http.StatusBadRequest, nil)
	if _, active, _ := st.OwnerTopology(); active.Checkpoint != before.Checkpoint {
		t.Fatal("unconfirmed or unauthorized approval changed the policy")
	}

	var approved struct {
		Version     uint64
		VersionText string
		Member      owner.Member
	}
	admin.doJSON(http.MethodPost, path, body, http.StatusOK, &approved)
	if approved.Version != before.Checkpoint.Version+1 || approved.VersionText != strconv.FormatUint(approved.Version, 10) ||
		approved.Member.NodeKey != key || approved.Member.Name != "pending-device" || len(approved.Member.Tags) != 0 || len(approved.Member.Routes) != 0 {
		t.Fatalf("unexpected approval: %+v", approved)
	}
	_, active, _ := st.OwnerTopology()
	memberIPs := []netip.Prefix{netip.PrefixFrom(before.Snapshot.Members[0].IPv4, 32), netip.PrefixFrom(approved.Member.IPv4, 32)}
	expectedRules := slices.Clone(before.Snapshot.PacketFilter)
	expectedRules[1].SrcPrefixes, expectedRules[1].DstPrefixes = memberIPs, memberIPs
	if approved.Member.IPv6.Is6() {
		memberIPs6 := []netip.Prefix{netip.PrefixFrom(before.Snapshot.Members[0].IPv6, 128), netip.PrefixFrom(approved.Member.IPv6, 128)}
		expectedRules[2].SrcPrefixes, expectedRules[2].DstPrefixes = memberIPs6, memberIPs6
	}
	if !reflect.DeepEqual(active.Snapshot.DNS, before.Snapshot.DNS) ||
		!reflect.DeepEqual(active.Snapshot.PacketFilter, expectedRules) ||
		len(active.Snapshot.Members) != 2 || !reflect.DeepEqual(active.Snapshot.Members[0], before.Snapshot.Members[0]) {
		t.Fatalf("approval changed more than the reviewed member: %+v", active.Snapshot)
	}
	if unchanged, err := st.GetDraft(draft.ID); err != nil || !reflect.DeepEqual(unchanged, draft) {
		t.Fatalf("approval modified an existing draft: %v", err)
	}
	admin.doJSON(http.MethodPost, path, body, http.StatusOK, &approved)
	if approved.Version != active.Checkpoint.Version {
		t.Fatal("retry unexpectedly signed another version")
	}
	if nm, err := node.Up(t.Context(), client.UpOptions{}); err != nil || nm.Self.NodeKey != key {
		t.Fatalf("approved node could not join without reapplying: %v", err)
	}
	revoked := requestNode("revoked-device", false).Status().SelfNodePublicKey
	records := st.ListNodes()
	idx := slices.IndexFunc(records, func(rec store.StoredNode) bool { return rec.Node.NodeKey.String() == revoked })
	if idx < 0 {
		t.Fatal("registration to remove was not found")
	}
	if _, err := st.DeleteNode(records[idx].Node.ID); err != nil {
		t.Fatal(err)
	}
	admin.doJSON(http.MethodPost, "/admin/api/requests/"+revoked+"/approve", body, http.StatusNotFound, nil)
}
