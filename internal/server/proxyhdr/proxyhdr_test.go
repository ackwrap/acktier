package proxyhdr_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/server/proxyhdr"
)

func TestParseTrustedProxies(t *testing.T) {
	for _, empty := range []string{"", "   ", "\t\n"} {
		tp, err := proxyhdr.ParseTrustedProxies(empty)
		if err != nil || tp != nil {
			t.Fatalf("ParseTrustedProxies(%q) = (%v, %v), want (nil, nil)", empty, tp, err)
		}
		if tp.Enabled() || tp.TrustsAddr("127.0.0.1:80") || tp.TrustsIP(netip.MustParseAddr("127.0.0.1")) || tp.String() != "" {
			t.Fatalf("nil TrustedProxies methods did not behave safely")
		}
	}

	loop, err := proxyhdr.ParseTrustedProxies(" LOOPBACK ")
	if err != nil {
		t.Fatal(err)
	}
	if !loop.Enabled() || loop.String() != "127.0.0.1/32,::1/128" {
		t.Fatalf("loopback = %q, want 127.0.0.1/32,::1/128", loop.String())
	}
	if !loop.TrustsAddr("127.0.0.1:54321") || !loop.TrustsAddr("[::1]:54321") || !loop.TrustsAddr("[::ffff:127.0.0.1]:80") {
		t.Fatalf("expected loopback addresses to be trusted")
	}
	if loop.TrustsAddr("127.0.0.2:54321") || loop.TrustsAddr("10.0.0.1:80") {
		t.Fatalf("unexpected address trusted by loopback preset")
	}

	priv, err := proxyhdr.ParseTrustedProxies("Private")
	if err != nil {
		t.Fatal(err)
	}
	const wantPrivate = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"
	if priv.String() != wantPrivate {
		t.Fatalf("private = %q, want %q", priv.String(), wantPrivate)
	}
	for _, trusted := range []string{"127.0.0.9:1234", "::1", "10.255.0.1:80", "172.31.4.5:80", "192.168.50.1", "fd12:3456::1"} {
		if !priv.TrustsAddr(trusted) {
			t.Errorf("expected %q to be trusted by private preset", trusted)
		}
	}
	for _, untrusted := range []string{"8.8.8.8:53", "172.32.0.1:80", "2001:db8::1"} {
		if priv.TrustsAddr(untrusted) {
			t.Errorf("expected %q NOT to be trusted by private preset", untrusted)
		}
	}

	mixed, err := proxyhdr.ParseTrustedProxies("::ffff:203.0.113.5, ::ffff:198.51.100.99/120, 2001:db8::1234/64")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := mixed.String(), "203.0.113.5/32,198.51.100.0/24,2001:db8::/64"; got != want {
		t.Fatalf("mixed = %q, want %q", got, want)
	}

	fromPrefixes := proxyhdr.NewTrustedProxies([]netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/8"),
		netip.MustParsePrefix("::ffff:127.0.0.1/128"),
		netip.MustParsePrefix("127.0.0.1/32"),
	})
	if got, want := fromPrefixes.String(), "10.0.0.0/8,127.0.0.1/32"; got != want {
		t.Fatalf("NewTrustedProxies = %q, want %q", got, want)
	}

	for _, bad := range []string{
		",",
		"127.0.0.1,",
		"fe80::1%eth0",
		"fe80::1%eth0/64",
		"not-an-ip",
		"192.0.2.1/33",
		"example.com",
	} {
		if _, err := proxyhdr.ParseTrustedProxies(bad); err == nil {
			t.Errorf("ParseTrustedProxies(%q) succeeded, want error", bad)
		}
	}
}

func TestResolveUntrustedPeerIgnoresSpoofedHeaders(t *testing.T) {
	tp, err := proxyhdr.ParseTrustedProxies("loopback")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://backend.local/admin/", nil)
	r.RemoteAddr = "203.0.113.50:41234"
	r.Header.Set("Forwarded", `for=1.2.3.4;proto=https;host=spoofed.example`)
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "spoofed.example")
	r.Header.Set("CF-Connecting-IP", "1.2.3.4")
	r.Header.Set("X-Real-IP", "1.2.3.4")
	r.Header.Set("X-Forwarded-Ssl", "on")

	info := proxyhdr.Resolve(r, tp)
	if info.ViaTrustedProxy || info.DirectLoopback || info.HTTPS {
		t.Fatalf("unexpected flags for untrusted peer: %+v", info)
	}
	if info.ClientIP != "203.0.113.50" || info.Host != "backend.local" {
		t.Fatalf("unexpected ClientIP/Host for untrusted peer: %+v", info)
	}
}

func TestResolveRightmostUntrustedAndFallbacks(t *testing.T) {
	tp, err := proxyhdr.ParseTrustedProxies("loopback, 10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}

	// Attacker prepends 8.8.8.8; edge CDN (10.0.0.5, trusted) saw 198.51.100.10; local Nginx (127.0.0.1) saw 10.0.0.5.
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api", nil)
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Add("X-Forwarded-For", "8.8.8.8, unknown")
	r.Header.Add("X-Forwarded-For", "198.51.100.10, 10.0.0.5, _hidden")
	r.Header.Set("X-Forwarded-Proto", "https, http")
	r.Header.Set("X-Forwarded-Host", "vpn.example.com:8443, internal.local")

	info := proxyhdr.Resolve(r, tp)
	if !info.ViaTrustedProxy || !info.DirectLoopback || !info.HTTPS {
		t.Fatalf("unexpected flags: %+v", info)
	}
	if info.ClientIP != "198.51.100.10" {
		t.Fatalf("ClientIP = %q, want 198.51.100.10", info.ClientIP)
	}
	if info.Host != "vpn.example.com:8443" {
		t.Fatalf("Host = %q, want vpn.example.com:8443", info.Host)
	}

	// All hops in X-Forwarded-For are trusted -> pick leftmost valid IP.
	rAllTrusted := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rAllTrusted.RemoteAddr = "127.0.0.1:50001"
	rAllTrusted.Header.Set("X-Forwarded-For", "unknown, 10.1.1.25, 10.0.0.2")
	if got := proxyhdr.Resolve(rAllTrusted, tp).ClientIP; got != "10.1.1.25" {
		t.Fatalf("all-trusted chain ClientIP = %q, want 10.1.1.25", got)
	}

	// RFC 7239 Forwarded with IPv6:port, quotes, and obfuscated nodes.
	rFwd := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rFwd.RemoteAddr = "[::1]:60000"
	rFwd.Header.Set("Forwarded", `for=8.8.8.8, for="[2001:db8:cafe::17]:4711";proto=https;host="mesh.example.com", for=10.0.0.2;proto=http, for="_hidden"`)
	infoFwd := proxyhdr.Resolve(rFwd, tp)
	if infoFwd.ClientIP != "2001:db8:cafe::17" || !infoFwd.HTTPS || infoFwd.Host != "mesh.example.com" {
		t.Fatalf("RFC 7239 Forwarded mismatch: %+v", infoFwd)
	}

	// CF-Connecting-IP and X-Real-IP fallbacks when XFF has no valid IP.
	rCF := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rCF.RemoteAddr = "127.0.0.1:60001"
	rCF.Header.Set("X-Forwarded-For", "unknown, _hidden")
	rCF.Header.Set("CF-Connecting-IP", "::ffff:198.51.100.77")
	rCF.Header.Set("X-Real-IP", "198.51.100.88")
	if got := proxyhdr.Resolve(rCF, tp).ClientIP; got != "198.51.100.77" {
		t.Fatalf("CF-Connecting-IP fallback = %q, want 198.51.100.77", got)
	}

	rReal := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rReal.RemoteAddr = "127.0.0.1:60002"
	rReal.Header.Set("CF-Connecting-IP", "not-an-ip")
	rReal.Header.Set("X-Real-IP", "198.51.100.88")
	if got := proxyhdr.Resolve(rReal, tp).ClientIP; got != "198.51.100.88" {
		t.Fatalf("X-Real-IP fallback = %q, want 198.51.100.88", got)
	}
}

func TestResolveProtoAndHostValidation(t *testing.T) {
	tp, _ := proxyhdr.ParseTrustedProxies("loopback")

	// Explicit X-Forwarded-Proto: http MUST NOT be overridden by X-Forwarded-Ssl: on.
	rPlain := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rPlain.RemoteAddr = "127.0.0.1:12345"
	rPlain.Header.Set("X-Forwarded-Proto", "http")
	rPlain.Header.Set("X-Forwarded-Ssl", "on")
	rPlain.Header.Set("Front-End-Https", "on")
	if proxyhdr.Resolve(rPlain, tp).HTTPS {
		t.Fatalf("explicit X-Forwarded-Proto: http must keep HTTPS=false")
	}

	// X-Forwarded-Ssl: on works when X-Forwarded-Proto is absent.
	rSSL := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rSSL.RemoteAddr = "127.0.0.1:12345"
	rSSL.Header.Set("X-Forwarded-Ssl", "on")
	if !proxyhdr.Resolve(rSSL, tp).HTTPS {
		t.Fatalf("expected X-Forwarded-Ssl: on to set HTTPS=true")
	}

	// Malformed X-Forwarded-Host values fall back to r.Host.
	for _, badHost := range []string{
		"evil.com/path",
		`evil.com\path`,
		"user@evil.com",
		"evil.com extra",
		"evil.com\x00",
	} {
		r := httptest.NewRequest(http.MethodGet, "http://safe.local/", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("X-Forwarded-Host", badHost)
		if got := proxyhdr.Resolve(r, tp).Host; got != "safe.local" {
			t.Errorf("bad host %q accepted as %q, want safe.local", badHost, got)
		}
	}
}

func TestGuardPlaintextBackend(t *testing.T) {
	tp, _ := proxyhdr.ParseTrustedProxies("10.0.0.1")
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	guardNoLoop := proxyhdr.GuardPlaintextBackend(tp, false, okHandler)
	guardWithLoop := proxyhdr.GuardPlaintextBackend(tp, true, okHandler)

	// 1. Direct TLS always allowed.
	rTLS := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	rTLS.RemoteAddr = "203.0.113.9:443"
	rTLS.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	guardNoLoop.ServeHTTP(w, rTLS)
	if w.Code != http.StatusNoContent {
		t.Fatalf("TLS request rejected: %d", w.Code)
	}

	// 2. Trusted proxy plaintext allowed.
	rProxy := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	rProxy.RemoteAddr = "10.0.0.1:55555"
	w = httptest.NewRecorder()
	guardNoLoop.ServeHTTP(w, rProxy)
	if w.Code != http.StatusNoContent {
		t.Fatalf("trusted proxy plaintext rejected: %d", w.Code)
	}

	// 3. Direct loopback blocked when allowDirectLoopback=false, allowed when true.
	rLoop := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	rLoop.RemoteAddr = "127.0.0.1:55555"
	w = httptest.NewRecorder()
	guardNoLoop.ServeHTTP(w, rLoop)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "direct plaintext access denied; use HTTPS or a configured trusted proxy") {
		t.Fatalf("loopback with allowDirectLoopback=false: code=%d body=%q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	guardWithLoop.ServeHTTP(w, rLoop)
	if w.Code != http.StatusNoContent {
		t.Fatalf("loopback with allowDirectLoopback=true rejected: %d", w.Code)
	}
}
