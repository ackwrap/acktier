package tlsutil

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// LetsEncryptProduction is the Let's Encrypt ACME v2 production directory.
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	// LetsEncryptStaging is the Let's Encrypt ACME v2 staging directory for testing.
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	// ALPNProto is the RFC 8737 TLS-ALPN-01 negotiation protocol.
	ALPNProto = "acme-tls/1"
	// ProfileShortLived is the ACME certificate profile required by Let's Encrypt
	// for public IP address certificates (~6 day validity).
	ProfileShortLived = "shortlived"
)

var oidACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// Identifier represents an RFC 8555 / RFC 8738 authorization identifier ("dns" or "ip").
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ParseHosts classifies comma-separated or slice host entries into ACME
// identifiers. Public/literal IPv4 and IPv6 addresses become "ip" identifiers;
// domain names become lowercased "dns" identifiers.
func ParseHosts(raw []string) (ids []Identifier, hasIP bool, err error) {
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			h := strings.TrimSpace(part)
			if h == "" {
				continue
			}
			// Strip brackets around IPv6 literals if provided, e.g. [2001:db8::1].
			if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
				h = h[1 : len(h)-1]
			}
			if addr, parseErr := netip.ParseAddr(h); parseErr == nil {
				addr = addr.Unmap()
				if addr.Zone() != "" {
					return nil, false, fmt.Errorf("invalid ACME IP host %q: zone ID not allowed", h)
				}
				val := addr.String()
				key := "ip:" + val
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				ids = append(ids, Identifier{Type: "ip", Value: val})
				hasIP = true
				continue
			}
			dns := strings.ToLower(strings.TrimSuffix(h, "."))
			if dns == "" || strings.ContainsAny(dns, " /:\\@") {
				return nil, false, fmt.Errorf("invalid ACME host %q", h)
			}
			key := "dns:" + dns
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			ids = append(ids, Identifier{Type: "dns", Value: dns})
		}
	}
	if len(ids) == 0 {
		return nil, false, fmt.Errorf("at least one ACME host (IP or domain) is required")
	}
	return ids, hasIP, nil
}

// ReverseArpaName returns the RFC 8738 §6 reverse-DNS SNI name used by ACME
// servers during TLS-ALPN-01 validation of an IP address (without trailing dot).
func ReverseArpaName(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	const hex = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(64 + len("ip6.arpa"))
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	Meta       struct {
		Profiles map[string]string `json:"profiles"`
	} `json:"meta"`
}

type acmeOrder struct {
	URL            string       `json:"-"`
	Status         string       `json:"status"`
	Identifiers    []Identifier `json:"identifiers"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate"`
	Error          *acmeProblem `json:"error,omitempty"`
}

type acmeAuthz struct {
	URL        string          `json:"-"`
	Status     string          `json:"status"`
	Identifier Identifier      `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Token  string       `json:"token"`
	Status string       `json:"status"`
	Error  *acmeProblem `json:"error,omitempty"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *acmeProblem) Error() string {
	if p == nil {
		return ""
	}
	if p.Detail != "" {
		return fmt.Sprintf("%s: %s (HTTP %d)", p.Type, p.Detail, p.Status)
	}
	return fmt.Sprintf("%s (HTTP %d)", p.Type, p.Status)
}

type acmeClient struct {
	directoryURL string
	httpClient   *http.Client
	key          *ecdsa.PrivateKey
	accountURL   string

	mu    sync.Mutex
	dir   *acmeDirectory
	nonce string
}

func newACMEClient(directoryURL string, key *ecdsa.PrivateKey, accountURL string, httpClient *http.Client) *acmeClient {
	if directoryURL == "" {
		directoryURL = LetsEncryptProduction
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &acmeClient{
		directoryURL: directoryURL,
		httpClient:   httpClient,
		key:          key,
		accountURL:   accountURL,
	}
}

func (c *acmeClient) discover(ctx context.Context) (*acmeDirectory, error) {
	c.mu.Lock()
	if c.dir != nil {
		d := c.dir
		c.mu.Unlock()
		return d, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.directoryURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "AckTier-ACME/1.0")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch ACME directory %s: %w", c.directoryURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("ACME directory HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var dir acmeDirectory
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&dir); err != nil {
		return nil, fmt.Errorf("decode ACME directory: %w", err)
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" {
		return nil, fmt.Errorf("incomplete ACME directory at %s", c.directoryURL)
	}
	c.mu.Lock()
	c.dir = &dir
	c.mu.Unlock()
	return &dir, nil
}

func (c *acmeClient) popNonce(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.nonce != "" {
		n := c.nonce
		c.nonce = ""
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	dir, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "AckTier-ACME/1.0")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch ACME nonce: %w", err)
	}
	resp.Body.Close()
	n := resp.Header.Get("Replay-Nonce")
	if n == "" {
		return "", fmt.Errorf("ACME newNonce returned no Replay-Nonce header (HTTP %d)", resp.StatusCode)
	}
	return n, nil
}

func (c *acmeClient) saveNonce(h http.Header) {
	if n := h.Get("Replay-Nonce"); n != "" {
		c.mu.Lock()
		c.nonce = n
		c.mu.Unlock()
	}
}

func jwkP256(pub *ecdsa.PublicKey) map[string]string {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	x := make([]byte, byteLen)
	y := make([]byte, byteLen)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	return map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
	}
}

func jwkThumbprint(pub *ecdsa.PublicKey) string {
	jwk := jwkP256(pub)
	// RFC 7638 canonical JSON: lexicographical member order, no whitespace.
	canonical := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (c *acmeClient) keyAuthorization(token string) string {
	return token + "." + jwkThumbprint(&c.key.PublicKey)
}

func (c *acmeClient) signJWS(url, nonce string, payload any, useJWK bool) ([]byte, error) {
	protected := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   url,
	}
	if useJWK {
		protected["jwk"] = jwkP256(&c.key.PublicKey)
	} else {
		protected["kid"] = c.accountURL
	}
	protJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)

	var payB64 string
	if payload != nil {
		payJSON, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		payB64 = base64.RawURLEncoding.EncodeToString(payJSON)
	}

	signingInput := protB64 + "." + payB64
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	body := map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	}
	return json.Marshal(body)
}

func (c *acmeClient) post(ctx context.Context, url string, payload any, useJWK bool, accept string) (*http.Response, []byte, error) {
	for attempt := range 3 {
		nonce, err := c.popNonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		raw, err := c.signJWS(url, nonce, payload, useJWK)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("User-Agent", "AckTier-ACME/1.0")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, nil, err
		}
		c.saveNonce(resp.Header)
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			return nil, nil, readErr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, body, nil
		}
		var prob acmeProblem
		if json.Unmarshal(body, &prob) == nil && prob.Type != "" {
			prob.Status = resp.StatusCode
			if strings.HasSuffix(prob.Type, ":badNonce") && attempt < 2 {
				continue
			}
			return resp, body, &prob
		}
		return resp, body, fmt.Errorf("ACME POST %s failed (HTTP %d): %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil, nil, fmt.Errorf("ACME POST %s exhausted badNonce retries", url)
}

func (c *acmeClient) ensureAccount(ctx context.Context, email string) (string, error) {
	if c.accountURL != "" {
		return c.accountURL, nil
	}
	dir, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	payload := map[string]any{
		"termsOfServiceAgreed": true,
	}
	if email = strings.TrimSpace(email); email != "" {
		if !strings.HasPrefix(email, "mailto:") {
			email = "mailto:" + email
		}
		payload["contact"] = []string{email}
	}
	resp, _, err := c.post(ctx, dir.NewAccount, payload, true, "")
	if err != nil {
		return "", fmt.Errorf("ACME newAccount: %w", err)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("ACME newAccount returned no Location header")
	}
	c.accountURL = loc
	return loc, nil
}

func (c *acmeClient) newOrder(ctx context.Context, ids []Identifier, profile string) (*acmeOrder, error) {
	dir, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"identifiers": ids,
	}
	if profile != "" {
		if len(dir.Meta.Profiles) == 0 {
			payload["profile"] = profile
		} else if _, ok := dir.Meta.Profiles[profile]; ok {
			payload["profile"] = profile
		} else {
			return nil, fmt.Errorf("ACME CA %s does not advertise profile %q", c.directoryURL, profile)
		}
	}
	resp, body, err := c.post(ctx, dir.NewOrder, payload, false, "")
	if err != nil {
		return nil, fmt.Errorf("ACME newOrder: %w", err)
	}
	var order acmeOrder
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, fmt.Errorf("decode ACME order: %w", err)
	}
	order.URL = resp.Header.Get("Location")
	return &order, nil
}

func (c *acmeClient) getAuthz(ctx context.Context, url string) (*acmeAuthz, error) {
	_, body, err := c.post(ctx, url, nil, false, "")
	if err != nil {
		return nil, err
	}
	var a acmeAuthz
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, err
	}
	a.URL = url
	return &a, nil
}

func (c *acmeClient) acceptChallenge(ctx context.Context, url string) error {
	_, _, err := c.post(ctx, url, map[string]any{}, false, "")
	return err
}

func (c *acmeClient) waitAuthz(ctx context.Context, url string) (*acmeAuthz, error) {
	deadline := time.NewTimer(90 * time.Second)
	defer deadline.Stop()
	for {
		resp, body, err := c.post(ctx, url, nil, false, "")
		if err != nil {
			return nil, err
		}
		var a acmeAuthz
		if err := json.Unmarshal(body, &a); err != nil {
			return nil, err
		}
		a.URL = url
		switch a.Status {
		case "valid":
			return &a, nil
		case "invalid", "deactivated", "expired", "revoked":
			for _, ch := range a.Challenges {
				if ch.Error != nil {
					return &a, fmt.Errorf("ACME authorization for %s %s: %w", a.Identifier.Value, a.Status, ch.Error)
				}
			}
			return &a, fmt.Errorf("ACME authorization for %s ended with status %q", a.Identifier.Value, a.Status)
		}
		wait := retryAfterDelay(resp.Header.Get("Retry-After"), 2*time.Second)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, fmt.Errorf("timed out waiting for ACME authorization %s (last status: %s)", a.Identifier.Value, a.Status)
		case <-time.After(wait):
		}
	}
}

func (c *acmeClient) finalizeOrder(ctx context.Context, finalizeURL string, csrDER []byte) (*acmeOrder, error) {
	payload := map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}
	_, body, err := c.post(ctx, finalizeURL, payload, false, "")
	if err != nil {
		return nil, fmt.Errorf("ACME finalize: %w", err)
	}
	var order acmeOrder
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, err
	}
	return &order, nil
}

func (c *acmeClient) waitOrder(ctx context.Context, orderURL string) (*acmeOrder, error) {
	deadline := time.NewTimer(90 * time.Second)
	defer deadline.Stop()
	for {
		resp, body, err := c.post(ctx, orderURL, nil, false, "")
		if err != nil {
			return nil, err
		}
		var order acmeOrder
		if err := json.Unmarshal(body, &order); err != nil {
			return nil, err
		}
		order.URL = orderURL
		switch order.Status {
		case "valid":
			return &order, nil
		case "invalid":
			if order.Error != nil {
				return &order, fmt.Errorf("ACME order invalid: %w", order.Error)
			}
			return &order, fmt.Errorf("ACME order became invalid")
		}
		wait := retryAfterDelay(resp.Header.Get("Retry-After"), 2*time.Second)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, fmt.Errorf("timed out waiting for ACME order %s (last status: %s)", orderURL, order.Status)
		case <-time.After(wait):
		}
	}
}

func (c *acmeClient) downloadCert(ctx context.Context, certURL string) ([]byte, error) {
	_, body, err := c.post(ctx, certURL, nil, false, "application/pem-certificate-chain")
	if err != nil {
		return nil, fmt.Errorf("ACME download certificate: %w", err)
	}
	return body, nil
}

func retryAfterDelay(hdr string, fallback time.Duration) time.Duration {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return fallback
	}
	if secs, err := strconv.Atoi(hdr); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 15*time.Second {
			return 15 * time.Second
		}
		return d
	}
	if t, err := http.ParseTime(hdr); err == nil {
		if d := time.Until(t); d > 0 {
			if d > 15*time.Second {
				return 15 * time.Second
			}
			return d
		}
	}
	return fallback
}

// createCSR builds a minimal SAN-only CSR (without Subject.CommonName, which
// Let's Encrypt's shortlived IP profile forbids).
func createCSR(key crypto.Signer, ids []Identifier) ([]byte, error) {
	tpl := &x509.CertificateRequest{}
	for _, id := range ids {
		switch id.Type {
		case "ip":
			ip := net.ParseIP(id.Value)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP identifier %q", id.Value)
			}
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		case "dns":
			tpl.DNSNames = append(tpl.DNSNames, id.Value)
		default:
			return nil, fmt.Errorf("unsupported ACME identifier type %q", id.Type)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, tpl, key)
}

// buildTLSALPN01Cert builds the short-lived self-signed RFC 8737 / RFC 8738
// challenge certificate carrying critical id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31).
func buildTLSALPN01Cert(ident Identifier, keyAuth string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	sum := sha256.Sum256([]byte(keyAuth))
	extVal, err := asn1.Marshal(sum[:])
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{
			{
				Id:       oidACMEIdentifier,
				Critical: true,
				Value:    extVal,
			},
		},
	}
	switch ident.Type {
	case "ip":
		ip := net.ParseIP(ident.Value)
		if ip == nil {
			return tls.Certificate{}, fmt.Errorf("invalid IP identifier %q", ident.Value)
		}
		tpl.IPAddresses = []net.IP{ip}
	case "dns":
		tpl.DNSNames = []string{ident.Value}
	default:
		return tls.Certificate{}, fmt.Errorf("unsupported ACME identifier type %q", ident.Type)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}
