package proxyhdr

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// TrustedProxies holds canonical IP/CIDR prefixes whose forwarded headers are trusted.
type TrustedProxies struct {
	prefixes []netip.Prefix
}

// RequestInfo describes the resolved client address, transport security, and external host
// of an incoming HTTP request after applying trusted-proxy rules.
type RequestInfo struct {
	ClientIP        string
	HTTPS           bool
	Host            string
	ViaTrustedProxy bool
	DirectLoopback  bool
}

var (
	loopbackPrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
	}
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// NewTrustedProxies builds a TrustedProxies matcher from normalized prefixes.
func NewTrustedProxies(prefixes []netip.Prefix) *TrustedProxies {
	if len(prefixes) == 0 {
		return &TrustedProxies{}
	}
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || p.Addr().Zone() != "" {
			continue
		}
		norm := normalizePrefix(p)
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return &TrustedProxies{prefixes: out}
}

// ParseTrustedProxies parses a comma-separated list of proxy IPs, CIDRs, or presets
// ("loopback", "private"). An empty or whitespace-only spec returns (nil, nil).
func ParseTrustedProxies(spec string) (*TrustedProxies, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	appendUnique := func(list ...netip.Prefix) {
		for _, p := range list {
			if !slices.Contains(prefixes, p) {
				prefixes = append(prefixes, p)
			}
		}
	}

	for raw := range strings.SplitSeq(spec, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			return nil, fmt.Errorf("invalid trusted proxy spec %q: empty item", spec)
		}
		switch strings.ToLower(item) {
		case "loopback":
			appendUnique(loopbackPrefixes...)
			continue
		case "private":
			appendUnique(privatePrefixes...)
			continue
		}
		if strings.Contains(item, "%") {
			return nil, fmt.Errorf("invalid trusted proxy %q: zone IDs are not allowed", item)
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", item, err)
			}
			appendUnique(normalizePrefix(p))
			continue
		}
		ip, err := netip.ParseAddr(item)
		if err != nil || !ip.IsValid() || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", item, err)
		}
		ip = ip.Unmap()
		appendUnique(netip.PrefixFrom(ip, ip.BitLen()))
	}
	return &TrustedProxies{prefixes: prefixes}, nil
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// Enabled reports whether at least one trusted proxy prefix is configured.
func (tp *TrustedProxies) Enabled() bool {
	return tp != nil && len(tp.prefixes) > 0
}

// TrustsIP reports whether ip belongs to a configured trusted proxy prefix.
func (tp *TrustedProxies) TrustsIP(ip netip.Addr) bool {
	if !tp.Enabled() || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range tp.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// TrustsAddr reports whether remoteAddr ("host:port" or bare IP) belongs to a trusted proxy.
func (tp *TrustedProxies) TrustsAddr(remoteAddr string) bool {
	if !tp.Enabled() {
		return false
	}
	ip, ok := parseRemoteIP(remoteAddr)
	return ok && tp.TrustsIP(ip)
}

// String formats the configured canonical prefixes as a comma-separated string.
func (tp *TrustedProxies) String() string {
	if !tp.Enabled() {
		return ""
	}
	parts := make([]string, len(tp.prefixes))
	for i, p := range tp.prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

// Resolve computes the effective ClientIP, HTTPS flag, and Host of r.
// Forwarded headers are inspected ONLY when r.RemoteAddr matches tp.
func Resolve(r *http.Request, tp *TrustedProxies) RequestInfo {
	remoteIP, remoteOK := parseRemoteIP(r.RemoteAddr)
	directIP := strings.TrimSpace(r.RemoteAddr)
	if remoteOK {
		directIP = remoteIP.String()
	}
	directLoopback := remoteOK && remoteIP.IsLoopback()

	if !remoteOK || !tp.TrustsIP(remoteIP) {
		return RequestInfo{
			ClientIP:        directIP,
			HTTPS:           r.TLS != nil,
			Host:            r.Host,
			ViaTrustedProxy: false,
			DirectLoopback:  directLoopback,
		}
	}

	entries, hasForwarded := parseForwardedHeaders(r.Header.Values("Forwarded"))
	selectedIdx := -1

	// 1. Resolve ClientIP using rightmost-untrusted hop anti-spoofing.
	clientIP := ""
	if hasForwarded {
		var validIPs []netip.Addr
		for i := len(entries) - 1; i >= 0; i-- {
			if entries[i].forVal == "" {
				continue
			}
			ip, ok := parseForwardedForIP(entries[i].forVal)
			if !ok {
				continue
			}
			validIPs = append(validIPs, ip)
			if !tp.TrustsIP(ip) {
				clientIP = ip.String()
				selectedIdx = i
				break
			}
		}
		if clientIP == "" && len(validIPs) > 0 {
			// validIPs was collected right-to-left, so the last element is leftmost.
			clientIP = validIPs[len(validIPs)-1].String()
			selectedIdx = 0
		}
	} else if xffValues := r.Header.Values("X-Forwarded-For"); len(xffValues) > 0 {
		var candidates []string
		for _, hdr := range xffValues {
			for part := range strings.SplitSeq(hdr, ",") {
				candidates = append(candidates, part)
			}
		}
		var leftmostValid netip.Addr
		for i := len(candidates) - 1; i >= 0; i-- {
			ip, ok := parseHeaderIP(candidates[i])
			if !ok {
				continue
			}
			leftmostValid = ip
			if !tp.TrustsIP(ip) {
				clientIP = ip.String()
				break
			}
		}
		if clientIP == "" && leftmostValid.IsValid() {
			clientIP = leftmostValid.String()
		}
	}

	if clientIP == "" {
		if ip, ok := parseHeaderIP(r.Header.Get("CF-Connecting-IP")); ok {
			clientIP = ip.String()
		} else if ip, ok := parseHeaderIP(r.Header.Get("X-Real-IP")); ok {
			clientIP = ip.String()
		} else {
			clientIP = directIP
		}
	}

	// 2. Resolve HTTPS status.
	isHTTPS := r.TLS != nil
	if !isHTTPS {
		if proto, ok := resolveForwardedProto(entries, selectedIdx); ok {
			isHTTPS = strings.EqualFold(proto, "https")
		} else if xfp := firstCommaToken(r.Header.Get("X-Forwarded-Proto")); xfp != "" {
			isHTTPS = strings.EqualFold(xfp, "https")
		} else if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on") ||
			strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "on") {
			isHTTPS = true
		}
	}

	// 3. Resolve external Host.
	host := r.Host
	if fwdHost, hasFwdHost := resolveForwardedHost(entries, selectedIdx); hasFwdHost {
		if validHost(fwdHost) {
			host = fwdHost
		}
	} else if xfh := firstCommaToken(r.Header.Get("X-Forwarded-Host")); xfh != "" {
		if validHost(xfh) {
			host = xfh
		}
	}

	return RequestInfo{
		ClientIP:        clientIP,
		HTTPS:           isHTTPS,
		Host:            host,
		ViaTrustedProxy: true,
		DirectLoopback:  directLoopback,
	}
}

// GuardPlaintextBackend rejects plaintext HTTP requests that did not arrive via TLS,
// a configured trusted proxy, or (when allowDirectLoopback is true) a loopback peer.
func GuardPlaintextBackend(tp *TrustedProxies, allowDirectLoopback bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			next.ServeHTTP(w, r)
			return
		}
		if (tp.Enabled() && tp.TrustsAddr(r.RemoteAddr)) || (allowDirectLoopback && isLoopbackRemote(r.RemoteAddr)) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "direct plaintext access denied; use HTTPS or a configured trusted proxy", http.StatusForbidden)
	})
}

func isLoopbackRemote(remoteAddr string) bool {
	ip, ok := parseRemoteIP(remoteAddr)
	return ok && ip.IsLoopback()
}

func parseRemoteIP(remoteAddr string) (netip.Addr, bool) {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return netip.Addr{}, false
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func parseHeaderIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "%") {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.IsValid() || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func parseForwardedForIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.Contains(s, "%") {
		return netip.Addr{}, false
	}
	if ip, err := netip.ParseAddr(s); err == nil && ip.IsValid() && ip.Zone() == "" {
		return ip.Unmap(), true
	}
	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			ip, err := netip.ParseAddr(s[1 : len(s)-1])
			if err == nil && ip.IsValid() && ip.Zone() == "" {
				return ip.Unmap(), true
			}
			return netip.Addr{}, false
		}
		host, _, err := net.SplitHostPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.IsValid() || ip.Zone() != "" {
			return netip.Addr{}, false
		}
		return ip.Unmap(), true
	}
	if strings.Count(s, ":") == 1 {
		host, _, ok := strings.Cut(s, ":")
		if !ok {
			return netip.Addr{}, false
		}
		ip, err := netip.ParseAddr(host)
		if err == nil && ip.IsValid() && ip.Is4() && ip.Zone() == "" {
			return ip.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

type forwardedEntry struct {
	forVal string
	proto  string
	host   string
}

func parseForwardedHeaders(values []string) ([]forwardedEntry, bool) {
	if len(values) == 0 {
		return nil, false
	}
	var entries []forwardedEntry
	hasNonEmpty := false
	for _, hdr := range values {
		if strings.TrimSpace(hdr) == "" {
			continue
		}
		hasNonEmpty = true
		for _, elem := range splitOutsideQuotes(hdr, ',') {
			elem = strings.TrimSpace(elem)
			if elem == "" {
				continue
			}
			var e forwardedEntry
			for _, pair := range splitOutsideQuotes(elem, ';') {
				k, v, ok := strings.Cut(pair, "=")
				if !ok {
					continue
				}
				k = strings.ToLower(strings.TrimSpace(k))
				v = unquoteToken(strings.TrimSpace(v))
				switch k {
				case "for":
					if e.forVal == "" {
						e.forVal = v
					}
				case "proto":
					if e.proto == "" {
						e.proto = v
					}
				case "host":
					if e.host == "" {
						e.host = v
					}
				}
			}
			entries = append(entries, e)
		}
	}
	return entries, hasNonEmpty
}

func resolveForwardedProto(entries []forwardedEntry, selectedIdx int) (string, bool) {
	if selectedIdx >= 0 && selectedIdx < len(entries) && entries[selectedIdx].proto != "" {
		return entries[selectedIdx].proto, true
	}
	for _, e := range entries {
		if e.proto != "" {
			return e.proto, true
		}
	}
	return "", false
}

func resolveForwardedHost(entries []forwardedEntry, selectedIdx int) (string, bool) {
	if selectedIdx >= 0 && selectedIdx < len(entries) && entries[selectedIdx].host != "" {
		return entries[selectedIdx].host, true
	}
	for _, e := range entries {
		if e.host != "" {
			return e.host, true
		}
	}
	return "", false
}

func splitOutsideQuotes(s string, sep byte) []string {
	var out []string
	inQuotes := false
	escaped := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			inQuotes = true
			continue
		}
		if c == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func unquoteToken(s string) string {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	inner := s[1 : len(s)-1]
	if !strings.ContainsRune(inner, '\\') {
		return inner
	}
	var b strings.Builder
	b.Grow(len(inner))
	escaped := false
	for i := 0; i < len(inner); i++ {
		if escaped {
			b.WriteByte(inner[i])
			escaped = false
			continue
		}
		if inner[i] == '\\' {
			escaped = true
			continue
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

func firstCommaToken(hdr string) string {
	if hdr == "" {
		return ""
	}
	first, _, _ := strings.Cut(hdr, ",")
	return strings.TrimSpace(first)
}

func validHost(h string) bool {
	if h == "" {
		return false
	}
	for _, r := range h {
		if r == '/' || r == '\\' || r == '@' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
