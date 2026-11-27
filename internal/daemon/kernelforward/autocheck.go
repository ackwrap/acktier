package kernelforward

import (
	"encoding/json"
	"fmt"
	"strings"
)

const egressTableName = "acktier_egress"

// restrictiveForwardReason inspects `nft -j list ruleset` output and optional
// `iptables-legacy-save -t filter` dumps, returning a non-empty reason if
// another host firewall hooks `forward` with a drop policy or reachable
// drop/reject rules that could silently blackhole kernel-forwarded packets.
func restrictiveForwardReason(nftJSON string, legacyFilterDumps ...string) string {
	trimmed := strings.TrimSpace(nftJSON)
	if trimmed != "" {
		var doc struct {
			Nftables []struct {
				Chain *struct {
					Family string `json:"family"`
					Table  string `json:"table"`
					Name   string `json:"name"`
					Hook   string `json:"hook"`
					Policy string `json:"policy"`
				} `json:"chain"`
				Rule *struct {
					Family string            `json:"family"`
					Table  string            `json:"table"`
					Chain  string            `json:"chain"`
					Expr   []json.RawMessage `json:"expr"`
				} `json:"rule"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			return fmt.Sprintf("cannot parse host nftables ruleset: %v", err)
		}

		type chainKey struct{ family, table, chain string }
		var queue []chainKey
		visited := make(map[chainKey]bool)
		for _, item := range doc.Nftables {
			c := item.Chain
			if c == nil || !strings.EqualFold(c.Hook, "forward") {
				continue
			}
			if c.Family == "inet" && c.Table == egressTableName {
				continue
			}
			if strings.EqualFold(c.Policy, "drop") {
				return fmt.Sprintf("nftables %s %s.%s has forward policy drop", c.Family, c.Table, c.Name)
			}
			k := chainKey{c.Family, c.Table, c.Name}
			if !visited[k] {
				visited[k] = true
				queue = append(queue, k)
			}
		}

		edges := make(map[chainKey][]string)
		verdicts := make(map[chainKey]string)
		for _, item := range doc.Nftables {
			r := item.Rule
			if r == nil || (r.Family == "inet" && r.Table == egressTableName) {
				continue
			}
			ck := chainKey{r.Family, r.Table, r.Chain}
			for _, rawExpr := range r.Expr {
				var expr map[string]json.RawMessage
				if json.Unmarshal(rawExpr, &expr) != nil {
					continue
				}
				if _, ok := expr["drop"]; ok && verdicts[ck] == "" {
					verdicts[ck] = "drop"
				}
				if _, ok := expr["reject"]; ok && verdicts[ck] == "" {
					verdicts[ck] = "reject"
				}
				for _, key := range []string{"jump", "goto"} {
					rawJump, ok := expr[key]
					if !ok {
						continue
					}
					var target struct {
						Target string `json:"target"`
					}
					if json.Unmarshal(rawJump, &target) == nil && target.Target != "" {
						edges[ck] = append(edges[ck], target.Target)
					}
				}
			}
		}

		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			if v := verdicts[curr]; v != "" {
				return fmt.Sprintf("nftables %s %s.%s contains forward %s rule", curr.family, curr.table, curr.chain, v)
			}
			for _, target := range edges[curr] {
				next := chainKey{curr.family, curr.table, target}
				if !visited[next] {
					visited[next] = true
					queue = append(queue, next)
				}
			}
		}
	}

	for _, dump := range legacyFilterDumps {
		for line := range strings.Lines(dump) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, ":FORWARD DROP") {
				return "legacy iptables filter FORWARD chain has policy DROP"
			}
			if strings.HasPrefix(line, "-A ") &&
				(strings.Contains(line, " -j DROP") || strings.Contains(line, " -j REJECT")) &&
				!strings.HasPrefix(line, "-A INPUT ") && !strings.HasPrefix(line, "-A OUTPUT ") {
				return "legacy iptables filter table contains forward DROP/REJECT rules"
			}
		}
	}
	return ""
}
