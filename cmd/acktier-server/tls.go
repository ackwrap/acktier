package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/server/tlsutil"
)

type tlsOptions struct {
	certFile      string
	keyFile       string
	acmeHosts     string
	acmeEmail     string
	acmeHTTPAddr  string
	acmeALPNAddr  string
	acmeProfile   string
	acmeStaging   bool
	acmeDirectory string
	acmeCacheDir  string
	listenAddr    string
	adminAddr     string
	dataPath      string
}

type serverTLS struct {
	enabled    bool
	summary    string
	tlsConfig  *tls.Config
	reloader   *tlsutil.FileReloader
	acmeMgr    *tlsutil.ACMEManager
	httpSrv    *http.Server
	alpnLn     net.Listener
	cleanupFns []func()
}

func (s *serverTLS) startBackground(ctx context.Context) {
	if s.reloader != nil {
		go s.reloader.Watch(ctx, 15*time.Second)
		watchSIGHUP(ctx, func() {
			if err := s.reloader.Reload(); err != nil {
				log.Printf("[tls] SIGHUP reload failed (keeping current cert): %v", err)
			} else {
				log.Printf("[tls] SIGHUP hot-reloaded certificate")
			}
		})
	}
	if s.acmeMgr != nil {
		go func() {
			if s.acmeMgr.NeedsRenewal() {
				initCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				if err := s.acmeMgr.EnsureCert(initCtx); err != nil {
					log.Printf("[acme] initial certificate issuance failed (background renewal will retry): %v", err)
				}
				cancel()
			}
			s.acmeMgr.Start(ctx)
		}()
	}
}

func (s *serverTLS) close() {
	for _, fn := range s.cleanupFns {
		fn()
	}
}

func isPublicPort443(addr string) bool {
	raw := strings.TrimSpace(addr)
	if raw == "" {
		return false
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || port != "443" {
		return false
	}
	if host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return !ip.IsLoopback()
	}
	return true
}

const maxACMEALPNPreAuthConns = 64

func serveTLSALPNListener(ln net.Listener, maxConcurrent int) {
	if maxConcurrent <= 0 {
		maxConcurrent = maxACMEALPNPreAuthConns
	}
	sem := make(chan struct{}, maxConcurrent)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				<-sem
			}()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
		}(conn)
	}
}

func defaultACMECacheDir(dataPath string) string {
	if strings.TrimSpace(dataPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(dataPath), "acme")
}

func setupServerTLS(opts tlsOptions) (*serverTLS, error) {
	hasStatic := opts.certFile != "" || opts.keyFile != ""
	hasACME := strings.TrimSpace(opts.acmeHosts) != ""
	if hasStatic && hasACME {
		return nil, fmt.Errorf("-acme-hosts cannot be combined with -tls-cert/-tls-key")
	}
	if !hasStatic && !hasACME {
		return &serverTLS{
			enabled:   false,
			tlsConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}, nil
	}

	if hasStatic {
		if opts.certFile == "" || opts.keyFile == "" {
			return nil, fmt.Errorf("both -tls-cert and -tls-key must be provided when TLS is enabled")
		}
		rel, err := tlsutil.NewFileReloader(opts.certFile, opts.keyFile)
		if err != nil {
			return nil, err
		}
		return &serverTLS{
			enabled:   true,
			summary:   fmt.Sprintf("files (%s, hot-reload enabled)", opts.certFile),
			tlsConfig: rel.TLSConfig(),
			reloader:  rel,
		}, nil
	}

	httpAddr := strings.TrimSpace(opts.acmeHTTPAddr)
	alpnAddr := strings.TrimSpace(opts.acmeALPNAddr)
	alpnOnMain := isPublicPort443(opts.listenAddr) || isPublicPort443(opts.adminAddr)
	enableHTTP01 := httpAddr != ""
	enableALPN01 := alpnOnMain || alpnAddr != ""
	preferHTTP01 := enableHTTP01 && alpnAddr == ""
	if !enableHTTP01 && !enableALPN01 {
		return nil, fmt.Errorf("-acme-hosts requires a publicly reachable ACME challenge listener: set -acme-http :80 (HTTP-01), set -acme-tls-alpn :443 (TLS-ALPN-01), or bind -listen/:443 on a non-loopback address")
	}

	dirURL := strings.TrimSpace(opts.acmeDirectory)
	if dirURL == "" {
		if opts.acmeStaging {
			dirURL = tlsutil.LetsEncryptStaging
		} else {
			dirURL = tlsutil.LetsEncryptProduction
		}
	}
	cacheDir := strings.TrimSpace(opts.acmeCacheDir)
	if cacheDir == "" {
		cacheDir = defaultACMECacheDir(opts.dataPath)
	}

	mgr, err := tlsutil.NewACMEManager(tlsutil.ACMEConfig{
		Hosts:           []string{opts.acmeHosts},
		Email:           opts.acmeEmail,
		DirectoryURL:    dirURL,
		Profile:         opts.acmeProfile,
		CacheDir:        cacheDir,
		EnableHTTP01:    enableHTTP01,
		EnableTLSALPN01: enableALPN01,
		PreferHTTP01:    preferHTTP01,
	})
	if err != nil {
		return nil, err
	}

	res := &serverTLS{
		enabled:   true,
		tlsConfig: mgr.TLSConfig(),
		acmeMgr:   mgr,
	}

	challenges := make([]string, 0, 2)
	if enableHTTP01 {
		ln, err := net.Listen("tcp", httpAddr)
		if err != nil {
			res.close()
			return nil, fmt.Errorf("bind ACME HTTP-01 listener %s: %w", httpAddr, err)
		}
		srv := &http.Server{
			Handler:           mgr.HTTPHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       15 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		res.httpSrv = srv
		res.cleanupFns = append(res.cleanupFns, func() { _ = srv.Close() })
		go func() {
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				log.Printf("[acme] HTTP-01 server error: %v", err)
			}
		}()
		challenges = append(challenges, "http-01@"+ln.Addr().String())
	}

	if alpnAddr != "" {
		alpnCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{tlsutil.ALPNProto},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				subCfg, err := mgr.TLSConfig().GetConfigForClient(hello)
				if err != nil || subCfg == nil {
					return nil, fmt.Errorf("non-ACME connection on dedicated TLS-ALPN-01 listener")
				}
				return subCfg.GetCertificate(hello)
			},
		}
		ln, err := tls.Listen("tcp", alpnAddr, alpnCfg)
		if err != nil {
			res.close()
			return nil, fmt.Errorf("bind ACME TLS-ALPN-01 listener %s: %w", alpnAddr, err)
		}
		res.alpnLn = ln
		res.cleanupFns = append(res.cleanupFns, func() { _ = ln.Close() })
		go serveTLSALPNListener(ln, maxACMEALPNPreAuthConns)
		challenges = append(challenges, "tls-alpn-01@"+ln.Addr().String())
	} else if alpnOnMain {
		challenges = append(challenges, "tls-alpn-01@:443")
	}

	profileLabel := mgr.Profile()
	if profileLabel == "" {
		profileLabel = "default"
	}
	res.summary = fmt.Sprintf("ACME (%s, profile=%s, challenge=%s, cache=%s)",
		strings.TrimSpace(opts.acmeHosts), profileLabel, strings.Join(challenges, "+"), cacheDir)
	return res, nil
}
