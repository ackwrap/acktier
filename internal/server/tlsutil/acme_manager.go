package tlsutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/secfile"
)

// ACMEConfig configures automatic ACME certificate issuance and zero-downtime
// hot renewal for IP addresses and/or domain names.
type ACMEConfig struct {
	Hosts           []string
	Email           string
	DirectoryURL    string
	Profile         string // Empty = auto ("shortlived" when any host is an IP)
	CacheDir        string
	EnableHTTP01    bool
	EnableTLSALPN01 bool
	PreferHTTP01    bool         // When both HTTP-01 and TLS-ALPN-01 are enabled, try HTTP-01 first.
	HTTPClient      *http.Client // Optional custom client for tests
}

// ACMEManager obtains, persists, serves, and transparently renews ACME TLS
// certificates without restarting the server or dropping live connections.
type ACMEManager struct {
	cfg     ACMEConfig
	ids     []Identifier
	hasIP   bool
	profile string

	clientMu   sync.Mutex
	client     *acmeClient
	httpTokens sync.Map // token -> keyAuth
	alpnCerts  sync.Map // lowercased SNI / reverse-arpa -> *tls.Certificate

	current atomic.Pointer[tls.Certificate]
	nowFn   func() time.Time
}

const certBundleFile = "cert-bundle.json"

type accountMeta struct {
	DirectoryURL string `json:"directoryUrl"`
	AccountURL   string `json:"accountUrl"`
	Email        string `json:"email,omitempty"`
}

type certBundle struct {
	DirectoryURL string `json:"directoryUrl"`
	CertPEM      string `json:"certPem"`
	KeyPEM       string `json:"keyPem"`
}

// NewACMEManager validates cfg, loads any cached certificate and ACME account
// from cfg.CacheDir, and returns a manager ready to serve TLS and challenges.
func NewACMEManager(cfg ACMEConfig) (*ACMEManager, error) {
	ids, hasIP, err := ParseHosts(cfg.Hosts)
	if err != nil {
		return nil, err
	}
	if !cfg.EnableHTTP01 && !cfg.EnableTLSALPN01 {
		return nil, fmt.Errorf("ACME requires at least one challenge enabled (HTTP-01 or TLS-ALPN-01)")
	}
	if cfg.DirectoryURL == "" {
		cfg.DirectoryURL = LetsEncryptProduction
	}
	profile := strings.TrimSpace(cfg.Profile)
	if profile == "" && hasIP {
		profile = ProfileShortLived
	}

	m := &ACMEManager{
		cfg:     cfg,
		ids:     ids,
		hasIP:   hasIP,
		profile: profile,
		nowFn:   time.Now,
	}
	if cfg.CacheDir != "" {
		if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("create ACME cache dir %s: %w", cfg.CacheDir, err)
		}
		if err := m.loadCachedCert(); err != nil {
			log.Printf("[acme] ignoring cached certificate in %s: %v", cfg.CacheDir, err)
		}
	}
	return m, nil
}

// Identifiers returns a copy of the parsed ACME identifiers.
func (m *ACMEManager) Identifiers() []Identifier {
	out := make([]Identifier, len(m.ids))
	copy(out, m.ids)
	return out
}

// Profile returns the resolved ACME certificate profile (e.g. "shortlived" for IP certs).
func (m *ACMEManager) Profile() string {
	return m.profile
}

// CurrentCertificate returns the currently active TLS certificate, if any.
func (m *ACMEManager) CurrentCertificate() *tls.Certificate {
	return m.current.Load()
}

// TLSConfig returns a TLS 1.2+ config that serves normal traffic using the
// hot-swapped certificate and transparently handles RFC 8737/8738 TLS-ALPN-01
// ("acme-tls/1") validation handshakes on the same listener.
func (m *ACMEManager) TLSConfig() *tls.Config {
	base := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: m.getCertificate,
	}
	if m.cfg.EnableTLSALPN01 {
		base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(hello.SupportedProtos, ALPNProto) {
				return &tls.Config{
					MinVersion:     tls.VersionTLS12,
					NextProtos:     []string{ALPNProto},
					GetCertificate: m.getALPNCertificate,
				}, nil
			}
			return nil, nil
		}
	}
	return base
}

func (m *ACMEManager) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := m.current.Load()
	if cert == nil {
		return nil, fmt.Errorf("ACME certificate not ready yet")
	}
	return cert, nil
}

func (m *ACMEManager) getALPNCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
	if v, ok := m.alpnCerts.Load(name); ok {
		return v.(*tls.Certificate), nil
	}
	return nil, fmt.Errorf("no active TLS-ALPN-01 challenge for %q", hello.ServerName)
}

// HTTPHandler serves RFC 8555 HTTP-01 challenge responses under
// /.well-known/acme-challenge/<token>.
func (m *ACMEManager) HTTPHandler() http.Handler {
	const prefix = "/.well-known/acme-challenge/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		token := strings.TrimPrefix(r.URL.Path, prefix)
		if token == "" || strings.Contains(token, "/") {
			http.NotFound(w, r)
			return
		}
		v, ok := m.httpTokens.Load(token)
		if !ok {
			http.NotFound(w, r)
			return
		}
		keyAuth := v.(string)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(keyAuth))
		}
	})
}

// NeedsRenewal reports whether no valid certificate is loaded, its SANs do not
// cover all configured hosts, or less than 1/3 of its lifetime remains.
func (m *ACMEManager) NeedsRenewal() bool {
	cert := m.current.Load()
	if cert == nil || cert.Leaf == nil {
		return true
	}
	leaf := cert.Leaf
	if !certMatchesIdentifiers(leaf, m.ids) {
		return true
	}
	now := m.nowFn()
	if !now.Before(leaf.NotAfter) {
		return true
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	renewWindow := lifetime / 3
	if renewWindow < 6*time.Hour {
		renewWindow = 6 * time.Hour
	}
	if renewWindow > 30*24*time.Hour {
		renewWindow = 30 * 24 * time.Hour
	}
	return leaf.NotAfter.Sub(now) <= renewWindow
}

// EnsureCert obtains or renews the certificate when needed and atomically swaps
// it in memory and on disk.
func (m *ACMEManager) EnsureCert(ctx context.Context) error {
	if !m.NeedsRenewal() {
		return nil
	}
	return m.ObtainCert(ctx)
}

// ObtainCert unconditionally executes an ACME order for all configured hosts,
// persists the resulting cert/key to CacheDir (if set), and hot-swaps the
// active certificate.
func (m *ACMEManager) ObtainCert(ctx context.Context) error {
	cli, err := m.getClient(ctx)
	if err != nil {
		return err
	}
	order, err := cli.newOrder(ctx, m.ids, m.profile)
	if err != nil {
		return err
	}
	for _, authzURL := range order.Authorizations {
		authz, err := cli.getAuthz(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("get authorization %s: %w", authzURL, err)
		}
		if authz.Status == "valid" {
			continue
		}
		if err := m.solveAuthorization(ctx, cli, authz); err != nil {
			return err
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate leaf key: %w", err)
	}
	csrDER, err := createCSR(leafKey, m.ids)
	if err != nil {
		return fmt.Errorf("create CSR: %w", err)
	}
	finalized, err := cli.finalizeOrder(ctx, order.Finalize, csrDER)
	if err != nil {
		return err
	}
	if finalized.Status != "valid" || finalized.Certificate == "" {
		if order.URL == "" {
			return fmt.Errorf("ACME order pending without Location URL")
		}
		finalized, err = cli.waitOrder(ctx, order.URL)
		if err != nil {
			return err
		}
	}
	if finalized.Certificate == "" {
		return fmt.Errorf("ACME order valid but returned no certificate URL")
	}
	certPEM, err := cli.downloadCert(ctx, finalized.Certificate)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := parseAndVerifyCert(certPEM, keyPEM, m.ids)
	if err != nil {
		return err
	}
	if m.cfg.CacheDir != "" {
		bundleBytes, err := json.MarshalIndent(certBundle{
			DirectoryURL: m.cfg.DirectoryURL,
			CertPEM:      string(certPEM),
			KeyPEM:       string(keyPEM),
		}, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal ACME cert bundle: %w", err)
		}
		if err := secfile.WritePrivate(filepath.Join(m.cfg.CacheDir, certBundleFile), append(bundleBytes, '\n')); err != nil {
			return fmt.Errorf("persist ACME cert bundle: %w", err)
		}
		// Remove legacy split files after the atomic bundle succeeds so only one authoritative cache exists.
		_ = os.Remove(filepath.Join(m.cfg.CacheDir, "cert.pem"))
		_ = os.Remove(filepath.Join(m.cfg.CacheDir, "key.pem"))
	}
	m.current.Store(&cert)
	log.Printf("[acme] installed certificate for %s (valid until %s)", formatIdentifiers(m.ids), cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// Start runs the background automatic renewal loop until ctx is canceled.
func (m *ACMEManager) Start(ctx context.Context) {
	backoff := time.Minute
	for {
		var wait time.Duration
		if m.NeedsRenewal() {
			renewCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			err := m.EnsureCert(renewCtx)
			cancel()
			if err != nil {
				log.Printf("[acme] renewal attempt failed (retrying in %s): %v", backoff, err)
				wait = backoff
				backoff *= 2
				if backoff > time.Hour {
					backoff = time.Hour
				}
			} else {
				backoff = time.Minute
				wait = time.Hour
			}
		} else {
			backoff = time.Minute
			wait = time.Hour
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (m *ACMEManager) solveAuthorization(ctx context.Context, cli *acmeClient, authz *acmeAuthz) error {
	var ch *acmeChallenge
	preferred := make([]string, 0, 2)
	if m.cfg.PreferHTTP01 {
		if m.cfg.EnableHTTP01 {
			preferred = append(preferred, "http-01")
		}
		if m.cfg.EnableTLSALPN01 {
			preferred = append(preferred, "tls-alpn-01")
		}
	} else {
		if m.cfg.EnableTLSALPN01 {
			preferred = append(preferred, "tls-alpn-01")
		}
		if m.cfg.EnableHTTP01 {
			preferred = append(preferred, "http-01")
		}
	}
	for _, want := range preferred {
		for i := range authz.Challenges {
			if authz.Challenges[i].Type == want {
				ch = &authz.Challenges[i]
				break
			}
		}
		if ch != nil {
			break
		}
	}
	if ch == nil {
		return fmt.Errorf("ACME CA offered no supported challenge for %s (enabled: %v)", authz.Identifier.Value, preferred)
	}

	keyAuth := cli.keyAuthorization(ch.Token)
	switch ch.Type {
	case "http-01":
		m.httpTokens.Store(ch.Token, keyAuth)
		defer m.httpTokens.Delete(ch.Token)
	case "tls-alpn-01":
		challengeCert, err := buildTLSALPN01Cert(authz.Identifier, keyAuth)
		if err != nil {
			return fmt.Errorf("build TLS-ALPN-01 cert for %s: %w", authz.Identifier.Value, err)
		}
		keys := alpnLookupKeys(authz.Identifier)
		for _, k := range keys {
			m.alpnCerts.Store(k, &challengeCert)
		}
		defer func() {
			for _, k := range keys {
				m.alpnCerts.Delete(k)
			}
		}()
	}

	if err := cli.acceptChallenge(ctx, ch.URL); err != nil {
		return fmt.Errorf("accept %s challenge for %s: %w", ch.Type, authz.Identifier.Value, err)
	}
	_, err := cli.waitAuthz(ctx, authz.URL)
	return err
}

func alpnLookupKeys(ident Identifier) []string {
	if ident.Type == "ip" {
		if addr, err := netip.ParseAddr(ident.Value); err == nil {
			return []string{strings.ToLower(ReverseArpaName(addr)), strings.ToLower(addr.Unmap().String())}
		}
	}
	return []string{strings.ToLower(strings.TrimSuffix(ident.Value, "."))}
}

func (m *ACMEManager) getClient(ctx context.Context) (*acmeClient, error) {
	m.clientMu.Lock()
	defer m.clientMu.Unlock()
	if m.client != nil && m.client.accountURL != "" {
		return m.client, nil
	}
	key, meta, err := m.loadOrCreateAccountKey()
	if err != nil {
		return nil, err
	}
	acctURL := ""
	if meta != nil && meta.DirectoryURL == m.cfg.DirectoryURL {
		acctURL = meta.AccountURL
	}
	cli := newACMEClient(m.cfg.DirectoryURL, key, acctURL, m.cfg.HTTPClient)
	loc, err := cli.ensureAccount(ctx, m.cfg.Email)
	if err != nil {
		return nil, err
	}
	if m.cfg.CacheDir != "" && loc != acctURL {
		metaBytes, _ := json.MarshalIndent(accountMeta{
			DirectoryURL: m.cfg.DirectoryURL,
			AccountURL:   loc,
			Email:        m.cfg.Email,
		}, "", "  ")
		if err := secfile.WritePrivate(filepath.Join(m.cfg.CacheDir, "account.json"), append(metaBytes, '\n')); err != nil {
			log.Printf("[acme] warning: failed to save account metadata: %v", err)
		}
	}
	m.client = cli
	return cli, nil
}

func (m *ACMEManager) loadOrCreateAccountKey() (*ecdsa.PrivateKey, *accountMeta, error) {
	if m.cfg.CacheDir != "" {
		keyPath := filepath.Join(m.cfg.CacheDir, "account.key")
		if raw, err := os.ReadFile(keyPath); err == nil {
			block, _ := pem.Decode(raw)
			if block != nil {
				if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
					var meta accountMeta
					if mb, err := os.ReadFile(filepath.Join(m.cfg.CacheDir, "account.json")); err == nil {
						_ = json.Unmarshal(mb, &meta)
					}
					return key, &meta, nil
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if m.cfg.CacheDir != "" {
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := secfile.WritePrivate(filepath.Join(m.cfg.CacheDir, "account.key"), pemBytes); err != nil {
			return nil, nil, fmt.Errorf("persist ACME account key: %w", err)
		}
	}
	return key, nil, nil
}

func (m *ACMEManager) loadCachedCert() error {
	var certPEM, keyPEM []byte
	bundlePath := filepath.Join(m.cfg.CacheDir, certBundleFile)
	if raw, err := os.ReadFile(bundlePath); err == nil {
		var bundle certBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return fmt.Errorf("parse %s: %w", certBundleFile, err)
		}
		if bundle.DirectoryURL != m.cfg.DirectoryURL {
			return fmt.Errorf("cached certificate directory %q does not match configured directory %q", bundle.DirectoryURL, m.cfg.DirectoryURL)
		}
		certPEM = []byte(bundle.CertPEM)
		keyPEM = []byte(bundle.KeyPEM)
	} else if !os.IsNotExist(err) {
		return err
	} else {
		// Backward-compatible fallback for legacy cert.pem/key.pem caches:
		// only accept them when account.json exists and matches the configured directory.
		certPath := filepath.Join(m.cfg.CacheDir, "cert.pem")
		keyPath := filepath.Join(m.cfg.CacheDir, "key.pem")
		var err error
		certPEM, err = os.ReadFile(certPath)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		keyPEM, err = os.ReadFile(keyPath)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		var meta accountMeta
		metaRaw, err := os.ReadFile(filepath.Join(m.cfg.CacheDir, "account.json"))
		if err != nil {
			return fmt.Errorf("legacy certificate cache missing account.json directory binding: %w", err)
		}
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			return fmt.Errorf("parse legacy account.json: %w", err)
		}
		if meta.DirectoryURL != m.cfg.DirectoryURL {
			return fmt.Errorf("legacy cached certificate directory %q does not match configured directory %q", meta.DirectoryURL, m.cfg.DirectoryURL)
		}
	}

	cert, err := parseAndVerifyCert(certPEM, keyPEM, m.ids)
	if err != nil {
		return err
	}
	if !m.nowFn().Before(cert.Leaf.NotAfter) {
		return fmt.Errorf("cached certificate expired at %s", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	m.current.Store(&cert)
	log.Printf("[acme] loaded cached certificate for %s (valid until %s)", formatIdentifiers(m.ids), cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func parseAndVerifyCert(certPEM, keyPEM []byte, ids []Identifier) (tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse certificate pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, fmt.Errorf("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	cert.Leaf = leaf
	if !certMatchesIdentifiers(leaf, ids) {
		return tls.Certificate{}, fmt.Errorf("certificate SANs do not match requested hosts %s", formatIdentifiers(ids))
	}
	return cert, nil
}

func certMatchesIdentifiers(leaf *x509.Certificate, ids []Identifier) bool {
	ips := make(map[netip.Addr]struct{}, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			ips[a.Unmap()] = struct{}{}
		}
	}
	names := make(map[string]struct{}, len(leaf.DNSNames))
	for _, n := range leaf.DNSNames {
		names[strings.ToLower(strings.TrimSuffix(n, "."))] = struct{}{}
	}
	for _, id := range ids {
		switch id.Type {
		case "ip":
			a, err := netip.ParseAddr(id.Value)
			if err != nil {
				return false
			}
			if _, ok := ips[a.Unmap()]; !ok {
				return false
			}
		case "dns":
			if _, ok := names[strings.ToLower(id.Value)]; !ok {
				return false
			}
		}
	}
	return true
}

func formatIdentifiers(ids []Identifier) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id.Value
	}
	return strings.Join(parts, ", ")
}
