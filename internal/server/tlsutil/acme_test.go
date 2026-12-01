package tlsutil

import (
	"bytes"
	"context"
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
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseHostsAndReverseArpa(t *testing.T) {
	ids, hasIP, err := ParseHosts([]string{"124.221.167.73, [2402:4e00::1]", "Example.COM.", "124.221.167.73"})
	if err != nil {
		t.Fatalf("ParseHosts error: %v", err)
	}
	if !hasIP {
		t.Fatal("expected hasIP=true")
	}
	if len(ids) != 3 {
		t.Fatalf("got %d identifiers, want 3: %+v", len(ids), ids)
	}
	if ids[0] != (Identifier{Type: "ip", Value: "124.221.167.73"}) ||
		ids[1] != (Identifier{Type: "ip", Value: "2402:4e00::1"}) ||
		ids[2] != (Identifier{Type: "dns", Value: "example.com"}) {
		t.Fatalf("unexpected identifiers: %+v", ids)
	}

	if got := ReverseArpaName(netip.MustParseAddr("124.221.167.73")); got != "73.167.221.124.in-addr.arpa" {
		t.Fatalf("IPv4 arpa = %q", got)
	}
	want6 := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
	if got := ReverseArpaName(netip.MustParseAddr("::1")); got != want6 {
		t.Fatalf("IPv6 arpa = %q, want %q", got, want6)
	}
}

type mockACMECA struct {
	t           *testing.T
	srv         *httptest.Server
	caCert      *x509.Certificate
	caKey       *ecdsa.PrivateKey
	caPEM       []byte
	verifyChall func(chType string, ident Identifier, token, expectedKeyAuth string) error

	mu            sync.Mutex
	badNonceOnce  bool
	nonceSeq      int
	serialSeq     int64
	orderSeq      int
	lastProfile   string
	lastCSRCName  string
	issuedCount   atomic.Int32
	accountThumb  string
	orders        map[string]*mockOrder
	authzs        map[string]*mockAuthz
	certs         map[string][]byte
	certLifetime  time.Duration
	notBeforeFn   func(time.Time) time.Time
	notAfterFn    func(time.Time) time.Time
}

type mockOrder struct {
	id       string
	status   string
	ids      []Identifier
	authzIDs []string
	certID   string
}

type mockAuthz struct {
	id     string
	status string
	ident  Identifier
	token  string
}

func newMockACMECA(t *testing.T, certLifetime time.Duration, verify func(string, Identifier, string, string) error) *mockACMECA {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock ACME Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	ca := &mockACMECA{
		t:            t,
		caCert:       caCert,
		caKey:        caKey,
		caPEM:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		verifyChall:  verify,
		badNonceOnce: true,
		serialSeq:    100,
		orders:       make(map[string]*mockOrder),
		authzs:       make(map[string]*mockAuthz),
		certs:        make(map[string][]byte),
		certLifetime: certLifetime,
	}
	ca.srv = httptest.NewServer(http.HandlerFunc(ca.handle))
	t.Cleanup(ca.srv.Close)
	return ca
}

func (ca *mockACMECA) nextNonce() string {
	ca.nonceSeq++
	return fmt.Sprintf("nonce-%d", ca.nonceSeq)
}

func (ca *mockACMECA) handle(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	w.Header().Set("Replay-Nonce", ca.nextNonce())

	if r.URL.Path == "/directory" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"newNonce":   ca.srv.URL + "/nonce",
			"newAccount": ca.srv.URL + "/acct",
			"newOrder":   ca.srv.URL + "/order",
			"meta": map[string]any{
				"profiles": map[string]string{
					"classic":    "90-day profile",
					"shortlived": "6-day IP profile",
				},
			},
		})
		return
	}
	if r.URL.Path == "/nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}

	raw, _ := io.ReadAll(r.Body)
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &jws); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	protBytes, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
	var prot struct {
		JWK map[string]string `json:"jwk"`
	}
	_ = json.Unmarshal(protBytes, &prot)
	payBytes, _ := base64.RawURLEncoding.DecodeString(jws.Payload)

	switch {
	case r.URL.Path == "/acct":
		if prot.JWK != nil {
			canonical := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, prot.JWK["crv"], prot.JWK["kty"], prot.JWK["x"], prot.JWK["y"])
			sum := sha256.Sum256([]byte(canonical))
			ca.accountThumb = base64.RawURLEncoding.EncodeToString(sum[:])
		}
		w.Header().Set("Location", ca.srv.URL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})

	case r.URL.Path == "/order":
		if ca.badNonceOnce {
			ca.badNonceOnce = false
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "urn:ietf:params:acme:error:badNonce",
				"detail": "simulated stale nonce",
			})
			return
		}
		var req struct {
			Identifiers []Identifier `json:"identifiers"`
			Profile     string       `json:"profile"`
		}
		_ = json.Unmarshal(payBytes, &req)
		ca.lastProfile = req.Profile
		ca.orderSeq++
		oid := fmt.Sprintf("%d", ca.orderSeq)
		ord := &mockOrder{id: oid, status: "pending", ids: req.Identifiers}
		authzURLs := make([]string, 0, len(req.Identifiers))
		for i, id := range req.Identifiers {
			aid := fmt.Sprintf("%s-%d", oid, i)
			ca.authzs[aid] = &mockAuthz{
				id:     aid,
				status: "pending",
				ident:  id,
				token:  fmt.Sprintf("tok-%s", aid),
			}
			ord.authzIDs = append(ord.authzIDs, aid)
			authzURLs = append(authzURLs, ca.srv.URL+"/authz/"+aid)
		}
		ca.orders[oid] = ord
		w.Header().Set("Location", ca.srv.URL+"/order/"+oid)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         ord.status,
			"identifiers":    ord.ids,
			"authorizations": authzURLs,
			"finalize":       ca.srv.URL + "/finalize/" + oid,
		})

	case strings.HasPrefix(r.URL.Path, "/authz/"):
		aid := strings.TrimPrefix(r.URL.Path, "/authz/")
		a := ca.authzs[aid]
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     a.status,
			"identifier": a.ident,
			"challenges": []map[string]any{
				{"type": "http-01", "url": ca.srv.URL + "/chall/http-01/" + aid, "token": a.token, "status": a.status},
				{"type": "tls-alpn-01", "url": ca.srv.URL + "/chall/tls-alpn-01/" + aid, "token": a.token, "status": a.status},
			},
		})

	case strings.HasPrefix(r.URL.Path, "/chall/"):
		rest := strings.TrimPrefix(r.URL.Path, "/chall/")
		parts := strings.SplitN(rest, "/", 2)
		chType, aid := parts[0], parts[1]
		a := ca.authzs[aid]
		expected := a.token + "." + ca.accountThumb
		verifyFn := ca.verifyChall
		ident := a.ident
		tok := a.token
		ca.mu.Unlock()
		err := verifyFn(chType, ident, tok, expected)
		ca.mu.Lock()
		if err != nil {
			a.status = "invalid"
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "urn:ietf:params:acme:error:unauthorized",
				"detail": err.Error(),
			})
			return
		}
		a.status = "valid"
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})

	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		oid := strings.TrimPrefix(r.URL.Path, "/finalize/")
		ord := ca.orders[oid]
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payBytes, &req)
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ca.lastCSRCName = csr.Subject.CommonName
		ca.serialSeq++
		now := time.Now()
		nb := now.Add(-time.Minute)
		na := now.Add(ca.certLifetime)
		if ca.notBeforeFn != nil {
			nb = ca.notBeforeFn(now)
		}
		if ca.notAfterFn != nil {
			na = ca.notAfterFn(now)
		}
		leafTpl := &x509.Certificate{
			SerialNumber: big.NewInt(ca.serialSeq),
			NotBefore:    nb,
			NotAfter:     na,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:  csr.IPAddresses,
			DNSNames:     csr.DNSNames,
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca.caCert, csr.PublicKey, ca.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var chain bytes.Buffer
		_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		chain.Write(ca.caPEM)
		cid := fmt.Sprintf("cert-%d", ca.serialSeq)
		ca.certs[cid] = chain.Bytes()
		ord.status = "valid"
		ord.certID = cid
		ca.issuedCount.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "valid",
			"certificate": ca.srv.URL + "/cert/" + cid,
		})

	case strings.HasPrefix(r.URL.Path, "/cert/"):
		cid := strings.TrimPrefix(r.URL.Path, "/cert/")
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ca.certs[cid])
	}
}

func TestACMEIPShortLivedHTTP01AndHotReload(t *testing.T) {
	var mgr *ACMEManager
	var httpSrv *httptest.Server

	ca := newMockACMECA(t, 160*time.Hour, func(chType string, ident Identifier, token, expectedKeyAuth string) error {
		if chType != "http-01" {
			return fmt.Errorf("expected http-01 challenge, got %s", chType)
		}
		resp, err := http.Get(httpSrv.URL + "/.well-known/acme-challenge/" + token)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("HTTP-01 status %d", resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if string(body) != expectedKeyAuth {
			return fmt.Errorf("keyAuth mismatch: got %q want %q", string(body), expectedKeyAuth)
		}
		return nil
	})

	cacheDir := filepath.Join(t.TempDir(), "acme")
	var err error
	mgr, err = NewACMEManager(ACMEConfig{
		Hosts:        []string{"127.0.0.1", "::1"},
		Email:        "ops@example.com",
		DirectoryURL: ca.srv.URL + "/directory",
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mgr.Profile() != ProfileShortLived {
		t.Fatalf("profile = %q, want %q", mgr.Profile(), ProfileShortLived)
	}

	httpSrv = httptest.NewServer(mgr.HTTPHandler())
	defer httpSrv.Close()

	if err := mgr.EnsureCert(context.Background()); err != nil {
		t.Fatalf("EnsureCert failed: %v", err)
	}
	if ca.lastProfile != ProfileShortLived {
		t.Fatalf("CA received profile %q, want %q", ca.lastProfile, ProfileShortLived)
	}
	if ca.lastCSRCName != "" {
		t.Fatalf("IP CSR must not set CommonName, got %q", ca.lastCSRCName)
	}

	// Start a live TLS server backed by mgr.TLSConfig() and verify hot-swap.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", mgr.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(ca.caCert)
	dialTLS := func() (*tls.Conn, *big.Int) {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots})
		if err != nil {
			t.Fatalf("tls.Dial failed: %v", err)
		}
		return c, c.ConnectionState().PeerCertificates[0].SerialNumber
	}

	conn1, serial1 := dialTLS()
	defer conn1.Close()

	// Trigger seamless hot renewal while conn1 stays open.
	if err := mgr.ObtainCert(context.Background()); err != nil {
		t.Fatalf("hot renewal ObtainCert failed: %v", err)
	}

	// Existing connection stays alive across cert rotation.
	if _, err := conn1.Write([]byte("ping")); err != nil {
		t.Fatalf("existing connection broke on hot reload: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn1, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("existing connection echo = %q, err=%v", reply, err)
	}

	// New connection immediately receives the rotated certificate.
	conn2, serial2 := dialTLS()
	defer conn2.Close()
	if serial1.Cmp(serial2) == 0 {
		t.Fatalf("expected rotated certificate serial, both were %v", serial1)
	}

	// Restarting ACMEManager reuses the cached certificate without re-issuing.
	mgr2, err := NewACMEManager(ACMEConfig{
		Hosts:        []string{"127.0.0.1", "::1"},
		DirectoryURL: ca.srv.URL + "/directory",
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mgr2.NeedsRenewal() {
		t.Fatal("restarted manager should reuse fresh cached certificate")
	}
	beforeCount := ca.issuedCount.Load()
	if err := mgr2.EnsureCert(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ca.issuedCount.Load() != beforeCount {
		t.Fatal("EnsureCert unexpectedly re-issued a fresh cached certificate")
	}
}

func TestACMEIPShortLivedTLSALPN01(t *testing.T) {
	var alpnAddr string
	ca := newMockACMECA(t, 160*time.Hour, func(chType string, ident Identifier, token, expectedKeyAuth string) error {
		if chType != "tls-alpn-01" {
			return fmt.Errorf("expected tls-alpn-01 challenge, got %s", chType)
		}
		sni := ident.Value
		if ident.Type == "ip" {
			sni = ReverseArpaName(netip.MustParseAddr(ident.Value))
		}
		conn, err := tls.Dial("tcp", alpnAddr, &tls.Config{
			ServerName:         sni,
			NextProtos:         []string{ALPNProto},
			InsecureSkipVerify: true,
		})
		if err != nil {
			return fmt.Errorf("TLS-ALPN-01 dial failed for %s (SNI %s): %w", ident.Value, sni, err)
		}
		defer conn.Close()
		st := conn.ConnectionState()
		if st.NegotiatedProtocol != ALPNProto {
			return fmt.Errorf("negotiated ALPN = %q, want %q", st.NegotiatedProtocol, ALPNProto)
		}
		leaf := st.PeerCertificates[0]
		if ident.Type == "ip" {
			wantIP := net.ParseIP(ident.Value)
			if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(wantIP) {
				return fmt.Errorf("challenge cert IP SAN = %v, want %v", leaf.IPAddresses, wantIP)
			}
		}
		wantSum := sha256.Sum256([]byte(expectedKeyAuth))
		wantExt, _ := asn1.Marshal(wantSum[:])
		found := false
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(oidACMEIdentifier) {
				if !ext.Critical {
					return fmt.Errorf("acmeIdentifier extension is not critical")
				}
				if !bytes.Equal(ext.Value, wantExt) {
					return fmt.Errorf("acmeIdentifier digest mismatch")
				}
				found = true
			}
		}
		if !found {
			return fmt.Errorf("acmeIdentifier extension missing")
		}
		return nil
	})

	mgr, err := NewACMEManager(ACMEConfig{
		Hosts:           []string{"127.0.0.1", "::1"},
		DirectoryURL:    ca.srv.URL + "/directory",
		CacheDir:        filepath.Join(t.TempDir(), "acme-alpn"),
		EnableTLSALPN01: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", mgr.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	alpnAddr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	if err := mgr.EnsureCert(context.Background()); err != nil {
		t.Fatalf("TLS-ALPN-01 EnsureCert failed: %v", err)
	}
	if mgr.CurrentCertificate() == nil || mgr.CurrentCertificate().Leaf == nil {
		t.Fatal("expected issued certificate to be active")
	}
}

func TestFileReloaderHotReloadAndCorruptResilience(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	writeSelfSigned := func(serial int64) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kder, _ := x509.MarshalECPrivateKey(key)
		_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	}

	writeSelfSigned(11)
	rel, err := NewFileReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	got1, _ := rel.GetCertificate(nil)
	if got1.Leaf.SerialNumber.Int64() != 11 {
		t.Fatalf("initial serial = %v, want 11", got1.Leaf.SerialNumber)
	}

	// Corrupt write must fail ReloadIfChanged while keeping serial 11 live.
	_ = os.WriteFile(certPath, []byte("not-a-cert"), 0o600)
	if reloaded, err := rel.ReloadIfChanged(); err == nil || reloaded {
		t.Fatalf("expected error on corrupt cert, got reloaded=%v err=%v", reloaded, err)
	}
	gotStill, _ := rel.GetCertificate(nil)
	if gotStill.Leaf.SerialNumber.Int64() != 11 {
		t.Fatalf("serial after corrupt write = %v, want 11", gotStill.Leaf.SerialNumber)
	}

	// Valid replacement must hot-swap to serial 22.
	future := time.Now().Add(2 * time.Second)
	writeSelfSigned(22)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)
	if reloaded, err := rel.ReloadIfChanged(); err != nil || !reloaded {
		t.Fatalf("ReloadIfChanged = (%v, %v), want (true, nil)", reloaded, err)
	}
	got2, _ := rel.GetCertificate(nil)
	if got2.Leaf.SerialNumber.Int64() != 22 {
		t.Fatalf("reloaded serial = %v, want 22", got2.Leaf.SerialNumber)
	}
}

func TestACMECertCacheDirectoryIsolationAndAtomicBundle(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "acme-shared")

	var stagingSrv *httptest.Server
	stagingCA := newMockACMECA(t, 6*24*time.Hour, func(chType string, ident Identifier, token, expectedKeyAuth string) error {
		if chType != "http-01" {
			return fmt.Errorf("unexpected challenge %s", chType)
		}
		resp, err := http.Get(stagingSrv.URL + "/.well-known/acme-challenge/" + token)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if strings.TrimSpace(string(body)) != expectedKeyAuth {
			return fmt.Errorf("keyAuth mismatch")
		}
		return nil
	})
	mgr1, err := NewACMEManager(ACMEConfig{
		Hosts:        []string{"203.0.113.20"},
		DirectoryURL: stagingCA.srv.URL + "/directory",
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	stagingSrv = httptest.NewServer(mgr1.HTTPHandler())
	defer stagingSrv.Close()

	if err := mgr1.EnsureCert(context.Background()); err != nil {
		t.Fatalf("staging EnsureCert failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, certBundleFile)); err != nil {
		t.Fatalf("expected atomic %s to exist: %v", certBundleFile, err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "cert.pem")); !os.IsNotExist(err) {
		t.Fatalf("expected legacy cert.pem to not exist, err=%v", err)
	}

	// Same directory must reuse the cached bundle without hitting the CA.
	mgrSame, err := NewACMEManager(ACMEConfig{
		Hosts:        []string{"203.0.113.20"},
		DirectoryURL: stagingCA.srv.URL + "/directory",
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mgrSame.CurrentCertificate() == nil || mgrSame.NeedsRenewal() {
		t.Fatal("expected same-directory restart to reuse cached certificate")
	}

	// Switching to a different CA directory (e.g. staging -> production) must reject the cached cert immediately.
	var prodSrv *httptest.Server
	prodCA := newMockACMECA(t, 6*24*time.Hour, func(chType string, ident Identifier, token, expectedKeyAuth string) error {
		resp, err := http.Get(prodSrv.URL + "/.well-known/acme-challenge/" + token)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if strings.TrimSpace(string(body)) != expectedKeyAuth {
			return fmt.Errorf("keyAuth mismatch")
		}
		return nil
	})
	mgrProd, err := NewACMEManager(ACMEConfig{
		Hosts:        []string{"203.0.113.20"},
		DirectoryURL: prodCA.srv.URL + "/directory",
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mgrProd.CurrentCertificate() != nil || !mgrProd.NeedsRenewal() {
		t.Fatal("expected directory switch to ignore previous CA cached certificate")
	}
	prodSrv = httptest.NewServer(mgrProd.HTTPHandler())
	defer prodSrv.Close()
	if err := mgrProd.EnsureCert(context.Background()); err != nil {
		t.Fatalf("prod EnsureCert failed: %v", err)
	}
	if mgrProd.CurrentCertificate() == nil {
		t.Fatal("expected production certificate to be installed")
	}
}

func TestACMEPreferHTTP01WhenBothEnabled(t *testing.T) {
	var httpSrv *httptest.Server
	var seenChallenge string
	ca := newMockACMECA(t, 6*24*time.Hour, func(chType string, ident Identifier, token, expectedKeyAuth string) error {
		seenChallenge = chType
		if chType != "http-01" {
			return fmt.Errorf("expected http-01, got %s", chType)
		}
		resp, err := http.Get(httpSrv.URL + "/.well-known/acme-challenge/" + token)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if strings.TrimSpace(string(body)) != expectedKeyAuth {
			return fmt.Errorf("keyAuth mismatch")
		}
		return nil
	})

	mgr, err := NewACMEManager(ACMEConfig{
		Hosts:           []string{"203.0.113.30"},
		DirectoryURL:    ca.srv.URL + "/directory",
		CacheDir:        filepath.Join(t.TempDir(), "acme-pref-http"),
		EnableHTTP01:    true,
		EnableTLSALPN01: true,
		PreferHTTP01:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv = httptest.NewServer(mgr.HTTPHandler())
	defer httpSrv.Close()

	if err := mgr.EnsureCert(context.Background()); err != nil {
		t.Fatalf("EnsureCert with PreferHTTP01 failed: %v", err)
	}
	if seenChallenge != "http-01" {
		t.Fatalf("challenge used = %q, want http-01", seenChallenge)
	}
}

func TestACMEIgnoresLegacySplitCertFilesAfterAccountUpdate(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "acme-legacy")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Simulate an old staging cert.pem/key.pem left on disk alongside an account.json
	// that was already updated to the production directory before issuance failed.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(5 * 24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("203.0.113.40")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	metaBytes, _ := json.Marshal(accountMeta{
		DirectoryURL: LetsEncryptProduction,
		AccountURL:   "https://acme-v02.api.letsencrypt.org/acme/acct/1",
	})
	if err := os.WriteFile(filepath.Join(cacheDir, "account.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewACMEManager(ACMEConfig{
		Hosts:        []string{"203.0.113.40"},
		DirectoryURL: LetsEncryptProduction,
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mgr.CurrentCertificate() != nil || !mgr.NeedsRenewal() {
		t.Fatal("expected legacy cert.pem/key.pem without cert-bundle.json to be ignored so fresh issuance occurs")
	}
}

func TestFileReloaderRejectsFutureAndExpiredCertificates(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	baseNow := time.Now().UTC().Truncate(time.Second)
	writeCert := func(serial int64, notBefore, notAfter time.Time, modTime time.Time) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kder, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(certPath, modTime, modTime)
		_ = os.Chtimes(keyPath, modTime, modTime)
	}

	// Start with a valid certificate (serial 100).
	writeCert(100, baseNow.Add(-time.Hour), baseNow.Add(24*time.Hour), baseNow)
	rel, err := NewFileReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewFileReloader: %v", err)
	}
	curNow := baseNow
	rel.nowFn = func() time.Time { return curNow }

	// Future certificate (NotBefore = +1h) must be rejected while keeping serial 100 live.
	writeCert(200, baseNow.Add(time.Hour), baseNow.Add(48*time.Hour), baseNow.Add(2*time.Second))
	if reloaded, err := rel.ReloadIfChanged(); err == nil || reloaded || !strings.Contains(err.Error(), "not valid before") {
		t.Fatalf("expected NotBefore rejection, got reloaded=%v err=%v", reloaded, err)
	}
	if got, _ := rel.GetCertificate(nil); got.Leaf.SerialNumber.Int64() != 100 {
		t.Fatalf("serial after future cert rejection = %v, want 100", got.Leaf.SerialNumber)
	}

	// Once the clock passes NotBefore, the previously rejected file must load cleanly on the next check.
	curNow = baseNow.Add(65 * time.Minute)
	if reloaded, err := rel.ReloadIfChanged(); err != nil || !reloaded {
		t.Fatalf("expected future cert to load once valid, got reloaded=%v err=%v", reloaded, err)
	}
	if got, _ := rel.GetCertificate(nil); got.Leaf.SerialNumber.Int64() != 200 {
		t.Fatalf("serial after NotBefore elapsed = %v, want 200", got.Leaf.SerialNumber)
	}

	// Expired certificate must be rejected while keeping serial 200 live.
	writeCert(300, baseNow.Add(-48*time.Hour), baseNow.Add(-time.Hour), baseNow.Add(4*time.Second))
	if reloaded, err := rel.ReloadIfChanged(); err == nil || reloaded || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected NotAfter rejection, got reloaded=%v err=%v", reloaded, err)
	}
	if got, _ := rel.GetCertificate(nil); got.Leaf.SerialNumber.Int64() != 200 {
		t.Fatalf("serial after expired cert rejection = %v, want 200", got.Leaf.SerialNumber)
	}
}

func TestACMEValidatesNotBeforeNotAfterAndPreservesOldCertOnInvalidRenewal(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca := newMockACMECA(t, 48*time.Hour, func(string, Identifier, string, string) error {
		return nil
	})
	ca.notBeforeFn = func(time.Time) time.Time { return fixedNow.Add(-time.Hour) }
	ca.notAfterFn = func(time.Time) time.Time { return fixedNow.Add(48 * time.Hour) }

	cacheDir := filepath.Join(t.TempDir(), "acme-window")
	dirURL := ca.srv.URL + "/directory"
	mgr, err := NewACMEManager(ACMEConfig{
		Hosts:        []string{"vpn.example.test"},
		Email:        "ops@example.test",
		DirectoryURL: dirURL,
		CacheDir:     cacheDir,
		EnableHTTP01: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.nowFn = func() time.Time { return fixedNow }

	// 1. Issue valid initial certificate.
	if err := mgr.EnsureCert(context.Background()); err != nil {
		t.Fatalf("initial EnsureCert failed: %v", err)
	}
	oldCert, err := mgr.getCertificate(&tls.ClientHelloInfo{ServerName: "vpn.example.test"})
	if err != nil || oldCert == nil || oldCert.Leaf == nil {
		t.Fatalf("expected valid initial cert, got cert=%v err=%v", oldCert, err)
	}
	oldSerial := oldCert.Leaf.SerialNumber
	oldBundle, err := os.ReadFile(filepath.Join(cacheDir, certBundleFile))
	if err != nil {
		t.Fatal(err)
	}

	// 2. Renewal receiving a not-yet-valid cert (NotBefore = fixedNow + 2h) MUST fail
	// and preserve oldSerial both in memory and in cert-bundle.json on disk.
	ca.mu.Lock()
	ca.notBeforeFn = func(time.Time) time.Time { return fixedNow.Add(2 * time.Hour) }
	ca.notAfterFn = func(time.Time) time.Time { return fixedNow.Add(72 * time.Hour) }
	ca.mu.Unlock()
	if err := mgr.ObtainCert(context.Background()); err == nil || !strings.Contains(err.Error(), "not valid before") {
		t.Fatalf("expected NotBefore rejection on renewal, got %v", err)
	}
	if cur, _ := mgr.getCertificate(&tls.ClientHelloInfo{ServerName: "vpn.example.test"}); cur.Leaf.SerialNumber.Cmp(oldSerial) != 0 {
		t.Fatalf("memory cert was replaced by not-yet-valid cert: serial=%v want=%v", cur.Leaf.SerialNumber, oldSerial)
	}
	if gotBundle, _ := os.ReadFile(filepath.Join(cacheDir, certBundleFile)); !bytes.Equal(gotBundle, oldBundle) {
		t.Fatal("cert-bundle.json on disk was overwritten by not-yet-valid cert")
	}

	// 3. Renewal receiving an already-expired cert MUST fail and preserve oldSerial.
	ca.mu.Lock()
	ca.notBeforeFn = func(time.Time) time.Time { return fixedNow.Add(-48 * time.Hour) }
	ca.notAfterFn = func(time.Time) time.Time { return fixedNow.Add(-time.Minute) }
	ca.mu.Unlock()
	if err := mgr.ObtainCert(context.Background()); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired rejection on renewal, got %v", err)
	}
	if cur, _ := mgr.getCertificate(&tls.ClientHelloInfo{ServerName: "vpn.example.test"}); cur.Leaf.SerialNumber.Cmp(oldSerial) != 0 {
		t.Fatalf("memory cert was replaced by expired cert: serial=%v want=%v", cur.Leaf.SerialNumber, oldSerial)
	}

	// 4. loadCachedCert rejects both not-yet-valid and expired bundles when clock is outside [NotBefore, NotAfter).
	mgrFuture := &ACMEManager{
		cfg:   ACMEConfig{DirectoryURL: dirURL, CacheDir: cacheDir},
		ids:   mgr.ids,
		nowFn: func() time.Time { return fixedNow.Add(-2 * time.Hour) }, // before NotBefore (-1h)
	}
	if err := mgrFuture.loadCachedCert(); err == nil || !strings.Contains(err.Error(), "not valid before") {
		t.Fatalf("expected loadCachedCert to reject not-yet-valid cache, got %v", err)
	}
	mgrExpired := &ACMEManager{
		cfg:   ACMEConfig{DirectoryURL: dirURL, CacheDir: cacheDir},
		ids:   mgr.ids,
		nowFn: func() time.Time { return fixedNow.Add(49 * time.Hour) }, // after NotAfter (+48h)
	}
	if err := mgrExpired.loadCachedCert(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected loadCachedCert to reject expired cache, got %v", err)
	}
}
