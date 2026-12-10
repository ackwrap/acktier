package exitupstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/securehttp"
)

const (
	// DefaultSub2ProxyURL is the default local HTTP Feed API endpoint of sub2proxy.
	DefaultSub2ProxyURL = "http://127.0.0.1:38470"

	defaultSub2ProxyTimeout = 5 * time.Second
	maxSub2ProxyBodyBytes   = 2 << 20 // 2 MiB
)

type sub2ProxyDocument struct {
	Entries []sub2ProxyEntry `json:"entries"`
}

type sub2ProxyEntry struct {
	NodeUID   string `json:"node_uid"`
	BindType  string `json:"bind_type"`
	Socks5URL string `json:"socks5_url"`
	NodeName  string `json:"node_name"`
	PoolName  string `json:"pool_name"`
	GroupName string `json:"group_name"`
	ExitIP    string `json:"exit_ip"`
	Country   string `json:"country"`
	LatencyMS int    `json:"latency_ms"`
	Status    string `json:"status"`
}

// NormalizeSub2ProxyURL normalizes a user-supplied sub2proxy Feed URL.
// When the URL is "auto" or has an empty/"/" path, it targets /proxies.json?alive=1
// and returns a fallback URL without alive=1 so feeds without verified probes still load.
func NormalizeSub2ProxyURL(raw string) (primaryURL string, fallbackURL string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("sub2proxy URL is empty")
	}
	if strings.EqualFold(trimmed, "auto") {
		return DefaultSub2ProxyURL + "/proxies.json?alive=1", DefaultSub2ProxyURL + "/proxies.json", nil
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", "", errors.New("invalid sub2proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("unsupported sub2proxy URL scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", "", errors.New("sub2proxy URL missing host")
	}
	if portStr := u.Port(); portStr != "" {
		if _, err := parsePortStrict(portStr, false); err != nil {
			return "", "", fmt.Errorf("invalid sub2proxy URL port: %w", err)
		}
	}
	u.Scheme = scheme

	if u.Path == "" || u.Path == "/" {
		u.Path = "/proxies.json"
		q := u.Query()
		if !q.Has("alive") {
			fallbackCopy := *u
			fallbackCopy.RawQuery = q.Encode()
			q.Set("alive", "1")
			u.RawQuery = q.Encode()
			return u.String(), fallbackCopy.String(), nil
		}
		return u.String(), "", nil
	}

	return u.String(), "", nil
}

// FetchSub2ProxyPool fetches and parses SOCKS5 proxies from a sub2proxy HTTP Feed API
// or compatible JSON/plain-text proxy feed.
func FetchSub2ProxyPool(ctx context.Context, httpCli *http.Client, rawURL string) ([]ProxySpec, error) {
	primaryURL, fallbackURL, err := NormalizeSub2ProxyURL(rawURL)
	if err != nil {
		return nil, err
	}

	var cli *http.Client
	if httpCli == nil {
		cli = securehttp.NoRedirects(&http.Client{Timeout: defaultSub2ProxyTimeout})
	} else {
		cli = securehttp.NoRedirects(httpCli)
	}

	specs, err := fetchOneSub2ProxyURL(ctx, cli, primaryURL)
	if err != nil {
		return nil, wrapSub2ProxyFetchError(primaryURL, err)
	}
	if len(specs) == 0 && fallbackURL != "" {
		fallbackSpecs, fbErr := fetchOneSub2ProxyURL(ctx, cli, fallbackURL)
		if fbErr != nil {
			return nil, wrapSub2ProxyFetchError(fallbackURL, fbErr)
		}
		return fallbackSpecs, nil
	}
	return specs, nil
}

func fetchOneSub2ProxyURL(ctx context.Context, cli *http.Client, targetURL string) ([]ProxySpec, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build sub2proxy request for %s: %w", redactHTTPURL(targetURL), sanitizeURLError(err))
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")

	resp, err := cli.Do(req)
	if err != nil {
		return nil, sanitizeURLError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("sub2proxy feed %s returned HTTP %d", redactHTTPURL(targetURL), resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSub2ProxyBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read sub2proxy feed %s: %w", redactHTTPURL(targetURL), err)
	}
	if len(body) > maxSub2ProxyBodyBytes {
		return nil, fmt.Errorf("sub2proxy feed %s exceeds %d bytes limit", redactHTTPURL(targetURL), maxSub2ProxyBodyBytes)
	}
	return parseSub2ProxyResponse(body)
}

func parseSub2ProxyResponse(body []byte) ([]ProxySpec, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var specs []ProxySpec
	switch trimmed[0] {
	case '{':
		var doc sub2ProxyDocument
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode sub2proxy JSON document: %w", err)
		}
		var err error
		specs, err = parseSub2ProxyEntries(doc.Entries)
		if err != nil {
			return nil, err
		}
	case '[':
		var urlList []string
		if err := json.Unmarshal(trimmed, &urlList); err == nil {
			for _, raw := range urlList {
				raw = strings.TrimSpace(raw)
				if raw == "" {
					continue
				}
				spec, err := ParseProxyURL(raw)
				if err != nil {
					return nil, fmt.Errorf("invalid proxy entry in JSON array: %w", err)
				}
				specs = append(specs, spec)
			}
		} else {
			var entries []sub2ProxyEntry
			if err := json.Unmarshal(trimmed, &entries); err != nil {
				return nil, fmt.Errorf("decode sub2proxy JSON array: %w", err)
			}
			specs, err = parseSub2ProxyEntries(entries)
			if err != nil {
				return nil, err
			}
		}
	default:
		scanner := bufio.NewScanner(bytes.NewReader(trimmed))
		scanner.Buffer(make([]byte, 0, 4096), maxSub2ProxyBodyBytes)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
				continue
			}
			if strings.HasPrefix(lower, "socks5://") || strings.HasPrefix(lower, "socks5h://") {
				spec, err := ParseProxyURL(line)
				if err != nil {
					return nil, fmt.Errorf("invalid SOCKS5 line in feed: %w", err)
				}
				specs = append(specs, spec)
				continue
			}
			return nil, errors.New("unsupported line format in sub2proxy text feed")
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("scan sub2proxy text feed: %w", err)
		}
	}

	return dedupeProxySpecs(specs), nil
}

func parseSub2ProxyEntries(entries []sub2ProxyEntry) ([]ProxySpec, error) {
	specs := make([]ProxySpec, 0, len(entries))
	for _, entry := range entries {
		raw := strings.TrimSpace(entry.Socks5URL)
		if raw == "" {
			continue
		}
		spec, err := ParseProxyURL(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid socks5_url in sub2proxy entry: %w", err)
		}
		spec.NodeName = strings.TrimSpace(entry.NodeName)
		spec.NodeUID = strings.TrimSpace(entry.NodeUID)
		spec.BindType = entry.BindType
		spec.Status = entry.Status
		spec.PoolName = strings.TrimSpace(entry.PoolName)
		spec.GroupName = strings.TrimSpace(entry.GroupName)
		spec.ExitIP = strings.TrimSpace(entry.ExitIP)
		spec.Country = strings.TrimSpace(entry.Country)
		spec.LatencyMS = entry.LatencyMS
		specs = append(specs, spec)
	}
	return specs, nil
}

func dedupeProxySpecs(specs []ProxySpec) []ProxySpec {
	if len(specs) <= 1 {
		return specs
	}
	seen := make(map[string]struct{}, len(specs))
	out := make([]ProxySpec, 0, len(specs))
	for _, s := range specs {
		if _, dup := seen[s.RawURL]; dup {
			continue
		}
		seen[s.RawURL] = struct{}{}
		out = append(out, s)
	}
	return out
}

func wrapSub2ProxyFetchError(targetURL string, err error) error {
	redacted := redactHTTPURL(targetURL)
	if isDefaultSub2ProxyAddr(targetURL) && isConnectionRefused(err) {
		return fmt.Errorf("failed to connect to sub2proxy HTTP Feed API at %s (make sure sub2proxy is running with HTTP Feed API enabled): %w", redacted, err)
	}
	return fmt.Errorf("fetch sub2proxy feed %s: %w", redacted, err)
}

func isDefaultSub2ProxyAddr(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	return (host == "127.0.0.1" || host == "localhost" || host == "::1") && port == "38470"
}

func isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused it")
}

func redactHTTPURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<invalid-url>"
	}
	u.Fragment = ""
	if u.RawQuery != "" && u.RawQuery != "alive=1" {
		u.RawQuery = "***"
	}
	if u.User != nil {
		copied := *u
		copied.User = nil
		// Rebuild with ***@ prefix without percent-encoding asterisks.
		var b strings.Builder
		if copied.Scheme != "" {
			b.WriteString(copied.Scheme)
			b.WriteString("://")
		}
		b.WriteString("***@")
		b.WriteString(copied.Host)
		b.WriteString(copied.EscapedPath())
		if copied.RawQuery != "" {
			b.WriteByte('?')
			b.WriteString(copied.RawQuery)
		}
		return b.String()
	}
	return u.String()
}

func sanitizeURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		copied := *urlErr
		copied.URL = redactHTTPURL(urlErr.URL)
		return &copied
	}
	return err
}
