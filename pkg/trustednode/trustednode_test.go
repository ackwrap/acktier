package trustednode_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/pkg/client"
	"github.com/ackwrap/acktier/pkg/trustednode"
)

func TestRejectMismatchedCenterBeforeWritingState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "signer")
	nodeState := filepath.Join(t.TempDir(), "profile", "node.json")
	cc := client.NewTrustedNodeClient("https://center.example", "", nil, nil)
	if err := cc.ValidateTrustedCenter(" https://CENTER.example:443/ "); err != nil {
		t.Fatalf("equivalent origin should be accepted: %v", err)
	}
	for name, err := range map[string]error{
		"connect": trustednode.Connect(t.Context(), cc, dir, "https://different.example"),
		"join":    trustednode.JoinLocal(t.Context(), cc, dir, nodeState, "https://different.example", "", true),
	} {
		if err == nil || !strings.Contains(err.Error(), "same origin") {
			t.Errorf("%s did not reject mismatched origin: %v", name, err)
		}
	}
	for _, path := range []string{dir, filepath.Dir(nodeState)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("unexpected state created at %s: %v", path, err)
		}
	}
}

func TestPrepareInspectAndClient(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "trusted-node")

	st, err := trustednode.Inspect(dir)
	if err != nil {
		t.Fatalf("Inspect missing dir: %v", err)
	}
	if st.Paired {
		t.Fatalf("expected unpaired before Prepare, got %+v", st)
	}

	if err := trustednode.Prepare(dir); err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	for _, name := range []string{trustednode.SignerFile, trustednode.TrustFile, trustednode.PolicyFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected %s after Prepare: %v", name, err)
		}
	}

	if err := trustednode.SaveConnection(dir, "https://ctrl.example.com:8443"); err != nil {
		t.Fatalf("SaveConnection failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, trustednode.ConnectionFile)); err != nil {
		t.Fatalf("expected %s after SaveConnection: %v", trustednode.ConnectionFile, err)
	}

	cc, err := trustednode.NewClient(dir, "https://ctrl.example.com:8443", "")
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if cc == nil {
		t.Fatal("expected non-nil ControllerClient")
	}

	lock, err := trustednode.LockSigner(dir)
	if err != nil {
		t.Fatalf("LockSigner failed: %v", err)
	}
	_ = lock.Close()

	// Compile-time checks for remaining exported functions so external callers'
	// signatures stay verified without internal/ types.
	_ = trustednode.Pair
	_ = trustednode.PairAndConnect
	_ = trustednode.Connect
	_ = trustednode.Publish
	_ = trustednode.Renew
	_ = trustednode.WatchRenewal
	_ = trustednode.JoinLocal
	_ = trustednode.LockExclusiveFile
	_ = trustednode.RenameMember
	_ = trustednode.DefaultSignedTTL

	if _, err := trustednode.RenameMember(t.Context(), cc, dir, "nkey_missing", "-bad-", 0); err == nil {
		t.Fatal("expected invalid DNS name error from RenameMember")
	}
	if _, err := trustednode.RenameMember(t.Context(), cc, dir, "nkey_missing", "valid-name", 0); err == nil {
		t.Fatal("expected missing member error from RenameMember")
	}
}
