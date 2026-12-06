package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/server/ipam"
	"github.com/ackwrap/acktier/pkg/types"
)

func writeRevokedNode(t *testing.T, path string) StoredNode {
	t.Helper()
	st, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	}()
	key, err := st.CreatePreAuthKey("test", false, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := ipam.NewAllocator(ipam.DefaultIPv4Prefix, ipam.DefaultIPv6Prefix)
	req := types.RegisterRequest{NodeKey: types.PublicKey{1}, MachineKey: types.PublicKey{2}, AuthKey: key.Key}
	node, _, err := st.RegisterNode(req, "", pool.Allocate, pool.Release)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeNodeKey(req.NodeKey, AuditEntry{Action: "revoke"}); err != nil {
		t.Fatal(err)
	}
	return node
}

func checkReopenedRevocation(t *testing.T, st *FileStore, node StoredNode) {
	t.Helper()
	if st == nil {
		t.Fatal("could not load revoked node")
	}
	if _, ok := st.AuthenticateNode(node.Node.NodeKey, node.NodeToken); ok {
		t.Fatal("revoked credential authenticated after reopen")
	}
	nodes := st.ListNodes()
	if len(nodes) != 1 || !nodes[0].Node.KeyRevoked {
		t.Fatal("revocation state lost after reopen")
	}
}

func TestSQLiteReopensWithRevokedNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db", "center.sqlite")
	node := writeRevokedNode(t, path)
	st, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	checkReopenedRevocation(t, st, node)
}
