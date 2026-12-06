package linuxnet

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// NFTTableDigest fingerprints the complete ordered nft -j table dump. AckTier
// tables contain no counters or other mutable rule expressions. Ignore the
// tool metadata, but include the table, chains and every rule expression.
func NFTTableDigest(text, name, owner string, ruleCount int) ([sha256.Size]byte, error) {
	return NFTTableDigestWithLayout(text, name, owner, "", ruleCount)
}

// NFTTableDigestWithLayout matches NFTTableDigest and additionally accepts
// nftables <= 1.0.7 (e.g. Debian 12 nftables 1.0.6) JSON dumps where table
// comments are omitted in `-j` output, provided the exact chain layout and
// mark match and no foreign comment is present.
func NFTTableDigestWithLayout(text, name, owner, legacyMark string, ruleCount int, legacyChains ...string) ([sha256.Size]byte, error) {
	var dump struct {
		Nftables []json.RawMessage
	}
	if err := json.Unmarshal([]byte(text), &dump); err != nil {
		return [sha256.Size]byte{}, err
	}
	var entries []json.RawMessage
	var chains []string
	var foundTable bool
	var owned bool
	var foreignComment bool
	var rules int
	for _, raw := range dump.Nftables {
		var entry struct {
			Metainfo json.RawMessage
			Table    *struct{ Family, Name, Comment string }
			Chain    *struct{ Name string }
			Rule     json.RawMessage
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return [sha256.Size]byte{}, err
		}
		if entry.Metainfo != nil {
			continue
		}
		if entry.Table != nil {
			table := entry.Table
			if table.Family == "inet" && table.Name == name {
				foundTable = true
				switch table.Comment {
				case owner:
					owned = true
				case "":
					// nftables <= 1.0.7 omits table comments from JSON output.
				default:
					foreignComment = true
				}
			}
		}
		if entry.Chain != nil && entry.Chain.Name != "" {
			chains = append(chains, entry.Chain.Name)
		}
		if entry.Rule != nil {
			rules++
		}
		entries = append(entries, raw)
	}
	if !owned && foundTable && !foreignComment && legacyMark != "" && len(legacyChains) > 0 {
		slices.Sort(chains)
		if slices.Equal(chains, legacyChains) && strings.Contains(text, legacyMark) {
			owned = true
		}
	}
	if !owned || rules != ruleCount {
		return [sha256.Size]byte{}, fmt.Errorf("nft table %s: expected owned table with %d rules, found %d rules", name, ruleCount, rules)
	}
	canonical, err := json.Marshal(entries)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}
