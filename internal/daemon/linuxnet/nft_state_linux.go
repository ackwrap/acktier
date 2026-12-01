package linuxnet

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// NFTTableDigest fingerprints the complete ordered nft -j table dump. AckTier
// tables contain no counters or other mutable rule expressions. Ignore the
// tool metadata, but include the table, chains and every rule expression.
func NFTTableDigest(text, name, owner string, ruleCount int) ([sha256.Size]byte, error) {
	var dump struct {
		Nftables []json.RawMessage
	}
	if err := json.Unmarshal([]byte(text), &dump); err != nil {
		return [sha256.Size]byte{}, err
	}
	var entries []json.RawMessage
	var owned bool
	var rules int
	for _, raw := range dump.Nftables {
		var entry struct {
			Metainfo json.RawMessage
			Table    *struct{ Family, Name, Comment string }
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
			owned = table.Family == "inet" && table.Name == name && table.Comment == owner
		}
		if entry.Rule != nil {
			rules++
		}
		entries = append(entries, raw)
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
