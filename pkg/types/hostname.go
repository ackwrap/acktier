package types

import "strings"

// NormalizeHostname bounds a self-reported display label without splitting UTF-8.
func NormalizeHostname(name string) string {
	const maxRunes = 63
	name = strings.ToValidUTF8(strings.TrimSpace(name), "\uFFFD")
	count := 0
	for i := range name {
		if count == maxRunes {
			return strings.TrimSpace(name[:i])
		}
		count++
	}
	return name
}
