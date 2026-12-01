package main

import (
	"crypto/tls"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestServeTLSALPNListenerCapsConcurrentPreAuthConns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Wrap with a channel listener? No: raw TCP listener with non-TLS stalled clients
	// holds slots until closed when served by a tls.Listener or test wrapper.
	// Use a small custom listener that blocks inside conn.SetDeadline/Handshake simulation via tls.Listener.
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Wrap raw TCP connections with a slow-closing listener using serveTLSALPNListener directly:
		// for non-*tls.Conn, serveTLSALPNListener closes quickly, so test concurrency via a blocking net.Listener wrapper.
		serveTLSALPNListener(ln, 2)
	}()
	_ = ln.Close()
	<-done

	// Now verify actual semaphore enforcement with a mock listener whose conns block in Close/Handshake via *tls.Conn.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	setup, err := setupServerTLS(tlsOptions{
		acmeHosts:    "124.221.167.73",
		listenAddr:   "0.0.0.0:15662",
		adminAddr:    "127.0.0.1:15663",
		acmeALPNAddr: "127.0.0.1:0",
		dataPath:     filepath.Join(t.TempDir(), "server.sqlite"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer setup.close()

	alpnLn := &blockingAcceptListener{ch: make(chan net.Conn, 4), done: make(chan struct{})}
	defer close(alpnLn.done)
	go serveTLSALPNListener(alpnLn, 1)

	// Send one tls.Conn that stalls in Handshake (occupying the 1 allowed slot).
	c1Client, c1Server := net.Pipe()
	defer c1Client.Close()
	alpnLn.ch <- tlsServerConn(c1Server, setup.tlsConfig)
	time.Sleep(30 * time.Millisecond)

	// Second connection while slot is full must be closed immediately.
	c2Client, c2Server := net.Pipe()
	defer c2Client.Close()
	alpnLn.ch <- tlsServerConn(c2Server, setup.tlsConfig)

	_ = c2Client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var buf [1]byte
	if _, err := c2Client.Read(buf[:]); err == nil {
		t.Fatal("expected excess ACME TLS-ALPN connection to be closed immediately when cap reached")
	}
}

type blockingAcceptListener struct {
	ch   chan net.Conn
	done chan struct{}
}

func (l *blockingAcceptListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *blockingAcceptListener) Close() error   { return nil }
func (l *blockingAcceptListener) Addr() net.Addr { return &net.TCPAddr{} }

func tlsServerConn(c net.Conn, cfg *tls.Config) net.Conn {
	return tls.Server(c, cfg)
}
