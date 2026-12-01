package linuxnet

import (
	"slices"
	"testing"
)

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
