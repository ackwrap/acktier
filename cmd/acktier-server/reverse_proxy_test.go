package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ackwrap/acktier/internal/server/proxyhdr"
)

func TestParsePublicURL(t *testing.T) {
	validCases := []struct {
		raw        string
		wantScheme string
		wantHost   string
		wantPort   string
		wantTLS    bool
	}{
		{
			raw:        "https://vpn.example.com",
			wantScheme: "https",
			wantHost:   "vpn.example.com",
			wantPort:   "443",
			wantTLS:    true,
		},
		{
			raw:        "https://vpn.example.com/",
			wantScheme: "https",
			wantHost:   "vpn.example.com",
			wantPort:   "443",
			wantTLS:    true,
		},
		{
			raw:        "https://vpn.example.com:8443",
			wantScheme: "https",
			wantHost:   "vpn.example.com",
			wantPort:   "8443",
			wantTLS:    true,
		},
		{
			raw:        "http://vpn.example.com",
			wantScheme: "http",
			wantHost:   "vpn.example.com",
			wantPort:   "80",
			wantTLS:    false,
		},
		{
			raw:        "http://vpn.example.com:8080/",
			wantScheme: "http",
			wantHost:   "vpn.example.com",
			wantPort:   "8080",
			wantTLS:    false,
		},
		{
			raw:        "  HTTPS://[2001:db8::1]  ",
			wantScheme: "https",
			wantHost:   "2001:db8::1",
			wantPort:   "443",
			wantTLS:    true,
		},
		{
			raw:        "https://[2001:db8::1]:9443",
			wantScheme: "https",
			wantHost:   "2001:db8::1",
			wantPort:   "9443",
			wantTLS:    true,
		},
	}

	for _, tc := range validCases {
		scheme, host, port, useTLS, err := parsePublicURL(tc.raw)
		if err != nil {
			t.Fatalf("parsePublicURL(%q) unexpected error: %v", tc.raw, err)
		}
		if scheme != tc.wantScheme || host != tc.wantHost || port != tc.wantPort || useTLS != tc.wantTLS {
			t.Fatalf("parsePublicURL(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				tc.raw, scheme, host, port, useTLS, tc.wantScheme, tc.wantHost, tc.wantPort, tc.wantTLS)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"vpn.example.com",
		"vpn.example.com:443",
		"ws://vpn.example.com",
		"wss://vpn.example.com",
		"ftp://vpn.example.com",
		"https:vpn.example.com",
		"https://",
		"https://:8443",
		"https://user:secret@vpn.example.com",
		"https://vpn.example.com/subpath",
		"https://vpn.example.com/admin/",
		"https://vpn.example.com?token=1",
		"https://vpn.example.com?",
		"https://vpn.example.com#frag",
		"https://vpn.example.com#",
		"https://vpn.example.com:",
		"https://[2001:db8::1]:",
		"https://vpn.example.com:0",
		"https://vpn.example.com:65536",
		"https://vpn.example.com:abc",
	}
	for _, raw := range invalidCases {
		if scheme, host, port, useTLS, err := parsePublicURL(raw); err == nil {
			t.Fatalf("parsePublicURL(%q) unexpectedly succeeded: (%q, %q, %q, %v)", raw, scheme, host, port, useTLS)
		}
	}
}

func TestResolveExternalEndpoints(t *testing.T) {
	t.Run("default without public-url", func(t *testing.T) {
		got, err := resolveExternalEndpoints(externalEndpointOptions{
			publicHost: "203.0.113.10",
			listenPort: "8080",
			listenTLS:  false,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.publicBaseURL != "" || got.publicHost != "203.0.113.10" ||
			got.relayAddr != "203.0.113.10:8080" || got.relayUseTLS ||
			got.stunHost != "203.0.113.10" || got.stunAltHost != "203.0.113.10" {
			t.Fatalf("unexpected endpoints: %+v", got)
		}
	})

	t.Run("https public-url default 443", func(t *testing.T) {
		got, err := resolveExternalEndpoints(externalEndpointOptions{
			publicURL:  "https://vpn.example.com",
			publicHost: "127.0.0.1",
			listenPort: "8080",
			listenTLS:  false,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.publicBaseURL != "https://vpn.example.com" ||
			got.publicHost != "vpn.example.com" ||
			got.relayAddr != "vpn.example.com:443" || !got.relayUseTLS ||
			got.stunHost != "vpn.example.com" || got.stunAltHost != "vpn.example.com" {
			t.Fatalf("unexpected endpoints: %+v", got)
		}
	})

	t.Run("https public-url custom port 8443", func(t *testing.T) {
		got, err := resolveExternalEndpoints(externalEndpointOptions{
			publicURL:  "https://vpn.example.com:8443",
			publicHost: "127.0.0.1",
			listenPort: "8080",
			listenTLS:  false,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.publicBaseURL != "https://vpn.example.com:8443" ||
			got.relayAddr != "vpn.example.com:8443" || !got.relayUseTLS {
			t.Fatalf("unexpected endpoints: %+v", got)
		}
	})

	t.Run("stun-public-host separated from reverse proxy domain", func(t *testing.T) {
		got, err := resolveExternalEndpoints(externalEndpointOptions{
			publicURL:      "https://vpn.example.com",
			publicHost:     "127.0.0.1",
			stunPublicHost: "124.221.167.73",
			listenPort:     "8080",
			listenTLS:      false,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.publicHost != "vpn.example.com" ||
			got.relayAddr != "vpn.example.com:443" || !got.relayUseTLS ||
			got.stunHost != "124.221.167.73" || got.stunAltHost != "124.221.167.73" {
			t.Fatalf("unexpected endpoints: %+v", got)
		}
	})

	t.Run("stun-public-host with distinct stun-alt-public-host", func(t *testing.T) {
		got, err := resolveExternalEndpoints(externalEndpointOptions{
			publicURL:         "https://vpn.example.com",
			publicHost:        "127.0.0.1",
			stunPublicHost:    "124.221.167.73",
			stunAltPublicHost: "124.221.167.74",
			listenPort:        "8080",
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.stunHost != "124.221.167.73" || got.stunAltHost != "124.221.167.74" {
			t.Fatalf("unexpected STUN hosts: %+v", got)
		}
	})

	t.Run("public-url combined with explicit public-host routes STUN to public-host", func(t *testing.T) {
		got, err := resolveExternalEndpoints(externalEndpointOptions{
			publicURL:          "https://vpn.example.com",
			publicHost:         "124.221.167.73",
			explicitPublicHost: true,
			listenPort:         "8080",
			listenTLS:          false,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.relayAddr != "vpn.example.com:443" || !got.relayUseTLS ||
			got.stunHost != "124.221.167.73" || got.stunAltHost != "124.221.167.73" {
			t.Fatalf("unexpected endpoints: %+v", got)
		}
	})

	t.Run("invalid public-url rejected", func(t *testing.T) {
		if _, err := resolveExternalEndpoints(externalEndpointOptions{
			publicURL:  "https://vpn.example.com/proxy?bad=1",
			publicHost: "127.0.0.1",
			listenPort: "8080",
		}); err == nil {
			t.Fatal("expected invalid public-url to fail")
		}
	})
}

func TestValidateReverseProxyListeners(t *testing.T) {
	emptyTP, err := proxyhdr.ParseTrustedProxies("")
	if err != nil {
		t.Fatalf("ParseTrustedProxies empty: %v", err)
	}
	trustedTP, err := proxyhdr.ParseTrustedProxies("172.16.0.0/12,127.0.0.1")
	if err != nil {
		t.Fatalf("ParseTrustedProxies CIDR: %v", err)
	}

	// 1. Default loopback listeners allowed without TLS or trusted proxies.
	pol, err := validateReverseProxyListeners("127.0.0.1:8080", "127.0.0.1:8081", false, false, emptyTP)
	if err != nil {
		t.Fatalf("expected loopback listeners to be allowed, got %v", err)
	}
	if pol.shareAdminListener || !pol.hasSeparateAdmin || pol.guardNodePlaintext || pol.guardAdminPlaintext {
		t.Fatalf("unexpected loopback policy: %+v", pol)
	}

	// 2. Loopback shared listener (-admin-listen=same) allowed without TLS or trusted proxies.
	pol, err = validateReverseProxyListeners("127.0.0.1:8080", "same", false, false, emptyTP)
	if err != nil {
		t.Fatalf("expected loopback -admin-listen=same to be allowed, got %v", err)
	}
	if !pol.shareAdminListener || pol.hasSeparateAdmin || pol.guardNodePlaintext {
		t.Fatalf("unexpected loopback shared policy: %+v", pol)
	}

	// 3. Non-loopback separate admin listener rejected without TLS unless tp.Enabled(), even with -insecure-http.
	if _, err := validateReverseProxyListeners("127.0.0.1:8080", "0.0.0.0:8081", false, false, emptyTP); err == nil {
		t.Fatal("expected non-loopback plaintext admin listener without trusted proxies to fail")
	}
	if _, err := validateReverseProxyListeners("127.0.0.1:8080", "0.0.0.0:8081", false, true, emptyTP); err == nil {
		t.Fatal("expected -insecure-http to never permit non-loopback plaintext admin listener without trusted proxies")
	}
	pol, err = validateReverseProxyListeners("127.0.0.1:8080", "0.0.0.0:8081", false, false, trustedTP)
	if err != nil || !pol.guardAdminPlaintext {
		t.Fatalf("expected non-loopback admin listener with trusted proxies to succeed with guard: pol=%+v err=%v", pol, err)
	}

	// 4. -admin-listen=same on non-loopback 0.0.0.0 rejected without TLS unless tp.Enabled(), even with -insecure-http.
	if _, err := validateReverseProxyListeners("0.0.0.0:8080", "same", false, false, emptyTP); err == nil {
		t.Fatal("expected non-loopback plaintext -admin-listen=same without trusted proxies to fail")
	}
	if _, err := validateReverseProxyListeners("0.0.0.0:8080", "same", false, true, emptyTP); err == nil {
		t.Fatal("expected non-loopback plaintext -admin-listen=same with -insecure-http and no trusted proxies to fail")
	}
	pol, err = validateReverseProxyListeners("0.0.0.0:8080", "same", false, true, trustedTP)
	if err != nil || !pol.shareAdminListener || !pol.guardNodePlaintext {
		t.Fatalf("expected non-loopback -admin-listen=same with trusted proxies to succeed and enforce guard: pol=%+v err=%v", pol, err)
	}
	pol, err = validateReverseProxyListeners("0.0.0.0:8443", "same", true, false, emptyTP)
	if err != nil || !pol.shareAdminListener || pol.guardNodePlaintext {
		t.Fatalf("expected TLS -admin-listen=same to succeed without plaintext guard: pol=%+v err=%v", pol, err)
	}

	// 5. Non-loopback node listener (without shared admin) allowed via tp.Enabled() (guarded) or -insecure-http (unguarded).
	if _, err := validateReverseProxyListeners("0.0.0.0:8080", "127.0.0.1:8081", false, false, emptyTP); err == nil {
		t.Fatal("expected non-loopback plaintext node listener without -trusted-proxies or -insecure-http to fail")
	}
	pol, err = validateReverseProxyListeners("0.0.0.0:8080", "127.0.0.1:8081", false, false, trustedTP)
	if err != nil || !pol.guardNodePlaintext || pol.guardAdminPlaintext {
		t.Fatalf("expected non-loopback node listener with trusted proxies to guard node only: pol=%+v err=%v", pol, err)
	}
	pol, err = validateReverseProxyListeners("0.0.0.0:8080", "127.0.0.1:8081", false, true, emptyTP)
	if err != nil || pol.guardNodePlaintext {
		t.Fatalf("expected non-loopback node listener with -insecure-http to succeed without guard: pol=%+v err=%v", pol, err)
	}

	// 6. Equal -listen and -admin-listen rejected with -admin-listen=same hint.
	if _, err := validateReverseProxyListeners("127.0.0.1:8080", "127.0.0.1:8080", false, false, emptyTP); err == nil || !strings.Contains(err.Error(), "-admin-listen=same") {
		t.Fatalf("expected equal address error mentioning -admin-listen=same, got %v", err)
	}
}

type stubHandlerSource struct{}

func (stubHandlerSource) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("node"))
	})
}

func (stubHandlerSource) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("admin"))
	})
}

func (stubHandlerSource) CombinedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("combined"))
	})
}

func TestBuildServerHandlersAndBanner(t *testing.T) {
	tp, err := proxyhdr.ParseTrustedProxies("172.18.0.2")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := validateReverseProxyListeners("0.0.0.0:8080", "same", false, false, tp)
	if err != nil {
		t.Fatal(err)
	}
	nodeH, adminH := buildServerHandlers(stubHandlerSource{}, pol, tp)
	if nodeH == nil || adminH != nil {
		t.Fatalf("expected shared node handler only, got node=%v admin=%v", nodeH, adminH)
	}

	// Untrusted direct non-loopback client must be blocked by GuardPlaintextBackend.
	untrustedReq := httptest.NewRequest(http.MethodGet, "http://vpn.example.com/admin/", nil)
	untrustedReq.RemoteAddr = "198.51.100.25:54321"
	untrustedRec := httptest.NewRecorder()
	nodeH.ServeHTTP(untrustedRec, untrustedReq)
	if untrustedRec.Code == http.StatusOK {
		t.Fatalf("expected untrusted non-loopback plaintext request to be blocked, got 200 (%s)", untrustedRec.Body.String())
	}

	// Trusted reverse proxy client must reach CombinedHandler.
	trustedReq := httptest.NewRequest(http.MethodGet, "http://vpn.example.com/admin/", nil)
	trustedReq.RemoteAddr = "172.18.0.2:41234"
	trustedRec := httptest.NewRecorder()
	nodeH.ServeHTTP(trustedRec, trustedReq)
	if trustedRec.Code != http.StatusOK || trustedRec.Body.String() != "combined" {
		t.Fatalf("expected trusted proxy request to reach combined handler, got %d (%s)", trustedRec.Code, trustedRec.Body.String())
	}

	if got := formatAdminConsoleBanner(pol, "http", "0.0.0.0:8080", ""); got != "shared on node listener (http://0.0.0.0:8080/admin/)" {
		t.Fatalf("unexpected local shared banner: %q", got)
	}
	if got := formatAdminConsoleBanner(pol, "http", "0.0.0.0:8080", "https://vpn.example.com"); got != "shared on node listener (https://vpn.example.com/admin/)" {
		t.Fatalf("unexpected external shared banner: %q", got)
	}
}
