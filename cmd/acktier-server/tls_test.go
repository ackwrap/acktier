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
	}); err == nil || !strings.Contains(err.Error(), "requires an ACME challenge listener") {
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
}
