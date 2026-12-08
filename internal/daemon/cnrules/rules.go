package cnrules

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const maxDomainLength = 253

// CompiledRules holds pre-indexed exact, suffix, and keyword domain rules for
// fast per-query matching on the DNS hot path.
type CompiledRules struct {
	exact    map[string]struct{}
	suffix   map[string]struct{}
	keywords []string
}

// IsEmpty reports whether no domain rules are active.
func (c *CompiledRules) IsEmpty() bool {
	return c == nil || (len(c.exact) == 0 && len(c.suffix) == 0 && len(c.keywords) == 0)
}

// MatchesDomain reports whether qname matches any compiled exact, suffix, or keyword rule.
func (c *CompiledRules) MatchesDomain(qname string) bool {
	if c.IsEmpty() {
		return false
	}
	q := cleanQueryName(qname)
	if q == "" {
		return false
	}
	if _, ok := c.exact[q]; ok {
		return true
	}
	if len(c.suffix) > 0 {
		for rem := q; ; {
			if _, ok := c.suffix[rem]; ok {
				return true
			}
			dot := strings.IndexByte(rem, '.')
			if dot < 0 {
				break
			}
			rem = rem[dot+1:]
		}
	}
	for _, kw := range c.keywords {
		if strings.Contains(q, kw) {
			return true
		}
	}
	return false
}

// CompileDomainRules normalizes and compiles a list of raw domain rules.
func CompileDomainRules(values []string) (*CompiledRules, []string, error) {
	norm, err := NormalizeDomainRules(values)
	if err != nil {
		return nil, nil, err
	}
	return CompileNormalizedRules(norm), norm, nil
}

// CompileNormalizedRules compiles already-normalized domain rules.
func CompileNormalizedRules(normalized []string) *CompiledRules {
	if len(normalized) == 0 {
		return nil
	}
	out := &CompiledRules{}
	for _, rule := range normalized {
		switch {
		case strings.HasPrefix(rule, "full:"):
			if out.exact == nil {
				out.exact = make(map[string]struct{})
			}
			out.exact[rule[len("full:"):]] = struct{}{}
		case strings.HasPrefix(rule, "keyword:"):
			out.keywords = append(out.keywords, rule[len("keyword:"):])
		case strings.HasPrefix(rule, "."):
			if out.suffix == nil {
				out.suffix = make(map[string]struct{})
			}
			out.suffix[rule[1:]] = struct{}{}
		default:
			if out.suffix == nil {
				out.suffix = make(map[string]struct{})
			}
			out.suffix[rule] = struct{}{}
		}
	}
	return out
}

// NormalizeDomainRules validates, normalizes, and deduplicates a slice of domain
// bypass rules while preserving first-seen order. Empty or whitespace-only entries
// in a slice (such as splitting an empty CSV flag) are ignored; pass a single rule
// to NormalizeDomainRule to reject empty input directly.
func NormalizeDomainRules(values []string) ([]string, error) {
	if values == nil {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, err := NormalizeDomainRule(raw)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[norm]; !exists {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

// NormalizeDomainRule validates and canonicalizes a single domain bypass rule:
//   - Exact match:   "full:<domain>" or "=<domain>" -> "full:<domain>"
//   - Keyword match: "keyword:<token>"              -> "keyword:<token>"
//   - Suffix match:  single-label TLD               -> ".<tld>"
//                    multi-label domain             -> "<domain>"
func NormalizeDomainRule(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("domain rule cannot be empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("domain rule contains whitespace: %q", raw)
	}
	if strings.Contains(s, "://") {
		return "", fmt.Errorf("domain rule must not include a URL scheme: %q", raw)
	}

	probe := s
	for _, pfx := range []string{"full:", "keyword:", "="} {
		if strings.HasPrefix(probe, pfx) {
			probe = probe[len(pfx):]
			break
		}
	}
	probeTrim := strings.TrimSuffix(probe, ".")
	if isIPLiteralOrCIDR(probeTrim) {
		return "", fmt.Errorf("IP belongs in exitBypass, not exitBypassDomains: %q", raw)
	}

	if strings.ContainsAny(s, "/?#@") {
		return "", fmt.Errorf("domain rule must not include a URL path or query: %q", raw)
	}

	switch {
	case strings.HasPrefix(s, "full:"), strings.HasPrefix(s, "="):
		var body string
		if strings.HasPrefix(s, "full:") {
			body = s[len("full:"):]
		} else {
			body = s[1:]
		}
		if strings.HasSuffix(body, "..") {
			return "", fmt.Errorf("invalid domain in exact rule: %q", raw)
		}
		body = strings.TrimSuffix(body, ".")
		if strings.Contains(body, ":") {
			return "", fmt.Errorf("domain rule must not include a port or extra colon: %q", raw)
		}
		if err := validateDomainLabels(body, raw); err != nil {
			return "", err
		}
		return "full:" + body, nil

	case strings.HasPrefix(s, "keyword:"):
		token := s[len("keyword:"):]
		if strings.HasSuffix(token, "..") {
			return "", fmt.Errorf("invalid keyword token: %q", raw)
		}
		token = strings.TrimSuffix(token, ".")
		if strings.Contains(token, ":") {
			return "", fmt.Errorf("keyword rule must not include a port or colon: %q", raw)
		}
		if err := validateKeywordToken(token, raw); err != nil {
			return "", err
		}
		return "keyword:" + token, nil

	default:
		if strings.HasSuffix(s, "..") {
			return "", fmt.Errorf("invalid domain rule: %q", raw)
		}
		body := strings.TrimSuffix(s, ".")
		switch {
		case strings.HasPrefix(body, "*."):
			body = body[2:]
		case strings.HasPrefix(body, "."):
			body = body[1:]
		}
		if strings.Contains(body, "*") {
			return "", fmt.Errorf("wildcard is only supported as a leading '*.': %q", raw)
		}
		if strings.Contains(body, ":") {
			return "", fmt.Errorf("domain rule must not include a port or unsupported prefix: %q", raw)
		}
		if err := validateDomainLabels(body, raw); err != nil {
			return "", err
		}
		if !strings.Contains(body, ".") {
			return "." + body, nil
		}
		return body, nil
	}
}

func isIPLiteralOrCIDR(s string) bool {
	if s == "" {
		return false
	}
	unbracketed := s
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		unbracketed = s[1 : len(s)-1]
	}
	if ip, err := netip.ParseAddr(unbracketed); err == nil && ip.IsValid() {
		return true
	}
	if pfx, err := netip.ParsePrefix(s); err == nil && pfx.IsValid() {
		return true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.IsValid() {
		return true
	}
	return false
}

func validateDomainLabels(domain, raw string) error {
	if domain == "" || len(domain) > maxDomainLength {
		return fmt.Errorf("invalid domain length in rule: %q", raw)
	}
	if isIPLiteralOrCIDR(domain) {
		return fmt.Errorf("IP belongs in exitBypass, not exitBypassDomains: %q", raw)
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid domain label in rule: %q", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("domain label must not start or end with a hyphen: %q", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("invalid character %q in domain rule: %q", c, raw)
			}
		}
	}
	last := labels[len(labels)-1]
	hasAlpha := false
	for i := 0; i < len(last); i++ {
		if last[i] >= 'a' && last[i] <= 'z' {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		if len(labels) == 4 {
			return fmt.Errorf("IP belongs in exitBypass, not exitBypassDomains: %q", raw)
		}
		return fmt.Errorf("domain TLD must contain letters: %q", raw)
	}
	return nil
}

func validateKeywordToken(token, raw string) error {
	if len(token) < 2 || len(token) > maxDomainLength {
		return fmt.Errorf("keyword token must be at least 2 characters: %q", raw)
	}
	if strings.Contains(token, "..") {
		return fmt.Errorf("keyword token must not contain consecutive dots: %q", raw)
	}
	hasNonDot := false
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return fmt.Errorf("invalid character %q in keyword rule: %q", c, raw)
		}
		if c != '.' {
			hasNonDot = true
		}
	}
	if !hasNonDot {
		return fmt.Errorf("invalid keyword token: %q", raw)
	}
	for _, seg := range strings.Split(token, ".") {
		if seg == "" {
			continue
		}
		if seg[0] == '-' || seg[len(seg)-1] == '-' {
			return fmt.Errorf("keyword label must not start or end with a hyphen: %q", raw)
		}
	}
	return nil
}

func cleanQueryName(qname string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
}
