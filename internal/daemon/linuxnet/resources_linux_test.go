package linuxnet

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLockInSystemServiceRuntimeDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acktier")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const name = "kernel-egress.lock"
	lock, err := lockRuntimeFile(dir, name)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("runtime lock is not private: %v, %v", info, err)
	}
	if other, err := lockRuntimeFile(dir, name); !errors.Is(err, unix.EWOULDBLOCK) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatalf("second owner acquired the same runtime lock: %v", err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if other, err := lockRuntimeFile(dir, "other.lock"); err == nil {
		_ = other.Close()
		t.Fatal("accepted a directory writable by other users")
	}
}

func TestExistingUnreachableRuleUsesSelectorAndChecksAction(t *testing.T) {
	spec := []string{"pref", "10522", "not", "fwmark", "0x40000/0x40000", "unreachable", "protocol", "186"}
	for _, tc := range []struct {
		name, output string
		match        bool
	}{
		{"owned", "10522:\tnot from all fwmark 0x40000/0x40000 unreachable proto bgp", true},
		{"wrong action", "10522:\tnot from all fwmark 0x40000/0x40000 prohibit proto bgp", false},
		{"extra selector", "10522:\tnot from all fwmark 0x40000/0x40000 iif eth0 unreachable proto bgp", false},
		{"multiple", "10522:\tnot from all fwmark 0x40000/0x40000 unreachable proto bgp\n10522:\tfrom all lookup main", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := func(_, exe string, args ...string) (string, error) {
				if exe != "ip" || slices.Contains(args, "unreachable") ||
					(len(args) > 5 && !slices.Equal(args[3:], []string{
						"pref", "10522", "not", "fwmark", "0x40000/0x40000", "protocol", "186",
					})) {
					t.Fatalf("incorrect rule query: %s %v", exe, args)
				}
				return tc.output, nil
			}
			for _, family := range []string{"-4", "-6"} {
				exists, err := existingRule(family, spec, query)
				if exists != tc.match || (err == nil) != tc.match {
					t.Fatalf("%s existingRule = %v, %v; want match=%v", family, exists, err, tc.match)
				}
			}
		})
	}
}

func TestNFTTableDigestAcceptsNFT106OmittedTableComment(t *testing.T) {
	nft106 := `{"nftables":[{"metainfo":{"version":"1.0.6"}},{"table":{"family":"inet","name":"acktier_egress","handle":1}},{"chain":{"name":"classify"}},{"chain":{"name":"forward"}},{"chain":{"name":"ingress"}},{"chain":{"name":"input"}},{"chain":{"name":"nat"}},{"chain":{"name":"replies"}},{"rule":{"expr":[{"mangle":{"value":524288}}]}}]}`
	if _, err := NFTTableDigestWithLayout(nft106, "acktier_egress", "AckTier kernel exit forwarding", "524288", 1,
		"classify", "forward", "ingress", "input", "nat", "replies"); err != nil {
		t.Fatalf("expected nft 1.0.6 table with matching layout and mark to pass: %v", err)
	}
	foreign := `{"nftables":[{"table":{"family":"inet","name":"acktier_egress","comment":"other"}},{"chain":{"name":"classify"}},{"chain":{"name":"forward"}},{"chain":{"name":"ingress"}},{"chain":{"name":"input"}},{"chain":{"name":"nat"}},{"chain":{"name":"replies"}},{"rule":{"expr":[{"mangle":{"value":524288}}]}}]}`
	if _, err := NFTTableDigestWithLayout(foreign, "acktier_egress", "AckTier kernel exit forwarding", "524288", 1,
		"classify", "forward", "ingress", "input", "nat", "replies"); err == nil {
		t.Fatal("expected foreign table comment to be rejected")
	}
}
