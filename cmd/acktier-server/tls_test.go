package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupServerTLSValidation(t *testing.T) {
	if _, err := setupServerTLS(tlsOptions{
		certFile:  "a.crt",
		keyFile:   "a.key",
		acmeHosts: "124.221.167.73",
	}); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected mutual-exclusion error, got %v", err)
	}

	if _, err := setupServerTLS(tlsOptions{
		acmeHosts:  "124.221.167.73",
		listenAddr: "0.0.0.0:8080",
		adminAddr:  "0.0.0.0:8081",
	}); err == nil || !strings.Contains(err.Error(), "requires a publicly reachable ACME challenge listener") {
		t.Fatalf("expected missing challenge listener error, got %v", err)
	}

	setup, err := setupServerTLS(tlsOptions{
		acmeHosts:  "124.221.167.73,2402:4e00::1",
		listenAddr: "0.0.0.0:443",
		adminAddr:  "127.0.0.1:8081",
		dataPath:   filepath.Join(t.TempDir(), "server.sqlite"),
	})
	if err != nil {
		t.Fatalf("expected port 443 TLS-ALPN-01 setup to succeed, got %v", err)
	}
	defer setup.close()
	if !setup.enabled || setup.acmeMgr == nil || setup.acmeMgr.Profile() != "shortlived" {
		t.Fatalf("unexpected ACME setup: enabled=%v mgr=%v", setup.enabled, setup.acmeMgr)
	}
	if !strings.Contains(setup.summary, "tls-alpn-01@:443") {
		t.Fatalf("unexpected summary: %s", setup.summary)
	}

	// Loopback-only :443 must NOT count as a public TLS-ALPN-01 listener.
	if _, err := setupServerTLS(tlsOptions{
		acmeHosts:  "124.221.167.73",
		listenAddr: "0.0.0.0:15662",
		adminAddr:  "127.0.0.1:443",
		dataPath:   filepath.Join(t.TempDir(), "server.sqlite"),
	}); err == nil || !strings.Contains(err.Error(), "requires a publicly reachable ACME challenge listener") {
		t.Fatalf("expected loopback :443 to be rejected without -acme-http, got %v", err)
	}

	// Loopback :443 paired with explicit -acme-http must use HTTP-01 without enabling TLS-ALPN-01.
	httpSetup, err := setupServerTLS(tlsOptions{
		acmeHosts:    "124.221.167.73",
		listenAddr:   "0.0.0.0:15662",
		adminAddr:    "127.0.0.1:443",
		acmeHTTPAddr: "127.0.0.1:0",
		dataPath:     filepath.Join(t.TempDir(), "server.sqlite"),
	})
	if err != nil {
		t.Fatalf("expected explicit -acme-http with loopback :443 to succeed, got %v", err)
	}
	defer httpSetup.close()
	if strings.Contains(httpSetup.summary, "tls-alpn-01") || !strings.Contains(httpSetup.summary, "http-01@") {
		t.Fatalf("expected HTTP-01 only summary, got %s", httpSetup.summary)
	}
}
