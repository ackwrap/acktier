package linuxnet

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
)

// NFTMark identifies the legacy "<source> mark & <mask> != 0" rule in a chain.
type NFTMark struct {
	Chain, Source string
	Mask          uint32
}

func (m NFTMark) matches(expr json.RawMessage) bool {
	var statement struct {
		Match struct {
			Op   string
			Left struct {
				And []json.RawMessage `json:"&"`
			}
			Right json.RawMessage
		}
	}
	if err := json.Unmarshal(expr, &statement); err != nil {
		return false
	}
	match := statement.Match
	operands := match.Left.And
	if match.Op != "!=" || len(operands) != 2 || !nftUintEquals(match.Right, 0) || !nftUintEquals(operands[1], m.Mask) {
		return false
	}
	var field map[string]struct{ Key string }
	return json.Unmarshal(operands[0], &field) == nil && len(field) == 1 && field[m.Source].Key == "mark"
}

func nftUintEquals(raw json.RawMessage, want uint32) bool {
	text := string(raw)
	if len(text) > 0 && text[0] == '"' {
		if err := json.Unmarshal(raw, &text); err != nil {
			return false
		}
	}
	n, err := strconv.ParseUint(text, 0, 32)
	return err == nil && uint32(n) == want
}

// NFTTableDigest fingerprints the complete ordered nft -j table dump. AckTier
// tables contain no counters or other mutable rule expressions. Ignore the
// tool metadata, but include the table, chains and every rule expression.
func NFTTableDigest(text, name, owner string, ruleCount int) ([sha256.Size]byte, error) {
	return NFTTableDigestWithLayout(text, name, owner, NFTMark{}, ruleCount)
}

// NFTTableDigestWithLayout matches NFTTableDigest and additionally accepts
// nftables <= 1.0.7 (e.g. Debian 12 nftables 1.0.6) JSON dumps where table
// comments are omitted in `-j` output, provided the exact chain layout and
// mark match and no foreign comment is present.
func NFTTableDigestWithLayout(text, name, owner string, legacyMark NFTMark, ruleCount int, legacyChains ...string) ([sha256.Size]byte, error) {
	entries, rules, err := inspectNFTTable(text, name, owner, legacyMark, legacyChains)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if rules != ruleCount {
		return [sha256.Size]byte{}, fmt.Errorf("nft table %s: expected %d rules, found %d", name, ruleCount, rules)
	}
	canonical, err := json.Marshal(entries)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

func inspectNFTTable(text, name, owner string, legacyMark NFTMark, legacyChains []string) ([]json.RawMessage, int, error) {
	var dump struct {
		Nftables []json.RawMessage
	}
	if err := json.Unmarshal([]byte(text), &dump); err != nil {
		return nil, 0, err
	}
	var entries []json.RawMessage
	var chains []string
	var foundTable bool
	var owned bool
	var foundMark bool
	var rules int
	for _, raw := range dump.Nftables {
		var entry struct {
			Metainfo json.RawMessage
			Table    *struct{ Family, Name, Comment string }
			Chain    *struct{ Family, Table, Name string }
			Rule     *struct {
				Family, Table, Chain string
				Expr                 []json.RawMessage
			}
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, 0, err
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
					return nil, 0, fmt.Errorf("%s: %w", name, ErrForeignTable)
				}
			}
		}
		if chain := entry.Chain; chain != nil && chain.Family == "inet" && chain.Table == name {
			chains = append(chains, chain.Name)
		}
		if rule := entry.Rule; rule != nil {
			rules++
			if !owned && !foundMark && legacyMark.Mask != 0 && rule.Family == "inet" && rule.Table == name && rule.Chain == legacyMark.Chain {
				foundMark = slices.ContainsFunc(rule.Expr, legacyMark.matches)
			}
		}
		entries = append(entries, raw)
	}
	if !owned {
		slices.Sort(chains)
		if !foundTable || !foundMark || len(legacyChains) == 0 || !slices.Equal(chains, legacyChains) {
			return nil, 0, fmt.Errorf("%s: %w", name, ErrForeignTable)
		}
	}
	return entries, rules, nil
}
