package linuxnet

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	const dump = `{"nftables":[
		{"table":{"family":"inet","name":"acktier_exit_dns","handle":262144}},
		{"chain":{"family":"inet","table":"acktier_exit_dns","name":"output"}},
		{"rule":{"family":"inet","table":"acktier_exit_dns","chain":"output","comment":"262144",
			"expr":[{"match":{"op":"!=","left":{"&":[{"meta":{"key":"mark"}},262144]},"right":0}},{"return":null}]}}]}`
	mark := NFTMark{Chain: "output", Source: "meta", Mask: 262144}
	for _, tc := range []struct {
		name, before, after string
		owned               bool
	}{
		{"matching mark", "", "", true},
		{"hex mask", ",262144]", `,"0x40000"]`, true},
		{"mark only in handle and comment", ",262144]", ",16]", false},
		{"different source", `"meta"`, `"ct"`, false},
		{"different key", `"mark"`, `"priority"`, false},
		{"different operation", `"&"`, `"|"`, false},
		{"different comparison", `"!="`, `"=="`, false},
		{"different right operand", `"right":0`, `"right":1`, false},
		{"different rule chain", `"chain":"output"`, `"chain":"input"`, false},
		{"different rule table", `"table":"acktier_exit_dns","chain"`, `"table":"other","chain"`, false},
		{"different layout", `"name":"output"`, `"name":"input"`, false},
		{"foreign owner", `"handle":262144`, `"comment":"other"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(dump, tc.before, tc.after, 1)
			_, err := NFTTableDigestWithLayout(text, "acktier_exit_dns", "AckTier system exit DNS", mark, 1, "output")
			if tc.owned && err != nil || !tc.owned && !errors.Is(err, ErrForeignTable) {
				t.Fatalf("expected owned=%t, got %v", tc.owned, err)
			}
		})
	}
}
