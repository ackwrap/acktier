package control

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"strings"

	"github.com/ackwrap/acktier/internal/server/proxyhdr"
)

type proxyInfoContextKey struct{}

func (s *Server) requestInfo(r *http.Request) proxyhdr.RequestInfo {
	if info, ok := r.Context().Value(proxyInfoContextKey{}).(proxyhdr.RequestInfo); ok {
		return info
	}
	var tp *proxyhdr.TrustedProxies
	if s != nil {
		tp = s.cfg.TrustedProxies
	}
	return proxyhdr.Resolve(r, tp)
}

func (s *Server) clientIP(r *http.Request) string {
	return s.requestInfo(r).ClientIP
}

func (s *Server) wrapNodeProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := s.requestInfo(r)
		ctx := context.WithValue(r.Context(), proxyInfoContextKey{}, info)
		if info.ViaTrustedProxy && info.Host != "" && info.Host != r.Host {
			r2 := r.Clone(ctx)
			r2.Host = info.Host
			next.ServeHTTP(w, r2)
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) wrapAdminProxy(protected http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setAdminHeaders(w)
		info := s.requestInfo(r)
		if !s.adminTransportOK(r, info) {
			http.Error(w, "Web management requires HTTPS or local loopback HTTP", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), proxyInfoContextKey{}, info)
		targetReq := r.WithContext(ctx)
		if info.ViaTrustedProxy {
			r2 := r.Clone(ctx)
			if info.Host != "" {
				r2.Host = info.Host
			}
			if info.HTTPS && r2.TLS == nil {
				r2.TLS = &tls.ConnectionState{}
			}
			targetReq = r2
		}
		if targetReq.TLS != nil &&
			targetReq.Method != http.MethodGet &&
			targetReq.Method != http.MethodHead &&
			targetReq.Method != http.MethodOptions {
			if origin := strings.TrimSpace(targetReq.Header.Get("Origin")); origin != "" &&
				!strings.HasPrefix(strings.ToLower(origin), "https://") {
				http.Error(w, "cross-origin scheme downgrade blocked", http.StatusForbidden)
				return
			}
		}
		protected.ServeHTTP(w, targetReq)
	})
}

// adminTransportOK enforces secure transport for the Web console and signed
// management APIs:
//  1. Direct TLS (r.TLS != nil).
//  2. HTTPS terminated at a configured trusted reverse proxy (info.ViaTrustedProxy && info.HTTPS).
//  3. Direct local loopback HTTP with a loopback Host header and no plaintext proxy proto headers.
func (s *Server) adminTransportOK(r *http.Request, info proxyhdr.RequestInfo) bool {
	if r.TLS != nil {
		return true
	}
	if info.ViaTrustedProxy && info.HTTPS {
		return true
	}
	return info.DirectLoopback &&
		!hasPlainHTTPForwardedProto(r) &&
		isLoopbackHost(r.Host) &&
		(!info.ViaTrustedProxy || isLoopbackHost(info.Host))
}

func isLoopbackHost(hostport string) bool {
	host := (&url.URL{Host: hostport}).Hostname()
	return strings.EqualFold(host, "localhost") || isLoopbackIP(host)
}

func hasPlainHTTPForwardedProto(r *http.Request) bool {
	for _, raw := range r.Header.Values("X-Forwarded-Proto") {
		first, _, _ := strings.Cut(raw, ",")
		if tok := strings.TrimSpace(first); tok != "" && !strings.EqualFold(tok, "https") {
			return true
		}
	}
	for _, raw := range r.Header.Values("Forwarded") {
		for elem := range strings.SplitSeq(raw, ",") {
			for pair := range strings.SplitSeq(elem, ";") {
				k, v, ok := strings.Cut(pair, "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "proto") {
					continue
				}
				v = strings.Trim(strings.TrimSpace(v), `"`)
				if v != "" && !strings.EqualFold(v, "https") {
					return true
				}
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "off") ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("Front-End-Https")), "off") {
		return true
	}
	return false
}

// CombinedHandler serves both AdminHandler() and Handler() on a single HTTP listener
// for single-port reverse-proxy deployments (-admin-listen=same).
func (s *Server) CombinedHandler() http.Handler {
	adminHandler := s.AdminHandler()
	nodeHandler := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/" || p == "/admin" || strings.HasPrefix(p, "/admin/") || s.isCombinedAdminAPIPath(p) {
			adminHandler.ServeHTTP(w, r)
			return
		}
		nodeHandler.ServeHTTP(w, r)
	})
}

func (s *Server) isCombinedAdminAPIPath(p string) bool {
	if !strings.HasPrefix(p, "/api/v1/admin/") {
		return false
	}
	if s.cfg.RequireOwner || s.cfg.AdminToken == "" {
		return true
	}
	return p == "/api/v1/admin/challenge" || strings.HasPrefix(p, "/api/v1/admin/policy/")
}
