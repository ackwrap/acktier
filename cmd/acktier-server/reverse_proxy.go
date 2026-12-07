package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/ackwrap/acktier/internal/server/proxyhdr"
)

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func parsePublicURL(raw string) (scheme, host, port string, useTLS bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", "", false, errors.New("public URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", "", false, fmt.Errorf("parse public URL: %w", err)
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", "", "", false, fmt.Errorf("unsupported -public-url scheme %q (must be http or https)", u.Scheme)
	}
	if u.Opaque != "" {
		return "", "", "", false, errors.New("-public-url must include //host")
	}
	if u.User != nil {
		return "", "", "", false, errors.New("-public-url must not include user credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(trimmed, "?") {
		return "", "", "", false, errors.New("-public-url must not include query parameters")
	}
	if u.Fragment != "" || strings.Contains(trimmed, "#") {
		return "", "", "", false, errors.New("-public-url must not include a URL fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", "", "", false, fmt.Errorf("-public-url must not include a URL path (%q)", u.Path)
	}
	if _, p, splitErr := net.SplitHostPort(u.Host); splitErr == nil && p == "" {
		return "", "", "", false, errors.New("-public-url has an empty port after ':'")
	}
	host = strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", "", "", false, errors.New("-public-url is missing a hostname")
	}
	rawPort := u.Port()
	if rawPort == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		portNum, convErr := strconv.Atoi(rawPort)
		if convErr != nil || portNum < 1 || portNum > 65535 {
			return "", "", "", false, fmt.Errorf("-public-url has invalid port %q (must be 1..65535)", rawPort)
		}
		port = strconv.Itoa(portNum)
	}
	useTLS = scheme == "https"
	return scheme, host, port, useTLS, nil
}

func formatPublicBaseURL(scheme, host, port string) string {
	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if defaultPort {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("%s://[%s]", scheme, host)
		}
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port))
}

type externalEndpointOptions struct {
	publicURL          string
	publicHost         string
	explicitPublicHost bool
	stunPublicHost     string
	stunAltPublicHost  string
	listenPort         string
	listenTLS          bool
}

type externalEndpoints struct {
	publicBaseURL string
	publicHost    string
	relayAddr     string
	relayUseTLS   bool
	stunHost      string
	stunAltHost   string
}

func resolveExternalEndpoints(opts externalEndpointOptions) (externalEndpoints, error) {
	advPublicHost := strings.TrimSpace(opts.publicHost)
	var (
		publicBaseURL string
		advRelayAddr  string
		relayUseTLS   bool
	)
	hasPublicURL := strings.TrimSpace(opts.publicURL) != ""
	if hasPublicURL {
		scheme, host, port, urlTLS, err := parsePublicURL(opts.publicURL)
		if err != nil {
			return externalEndpoints{}, err
		}
		publicBaseURL = formatPublicBaseURL(scheme, host, port)
		advRelayAddr = net.JoinHostPort(host, port)
		relayUseTLS = urlTLS
		if !opts.explicitPublicHost {
			advPublicHost = host
		}
	} else {
		if opts.listenPort != "" {
			advRelayAddr = net.JoinHostPort(advPublicHost, opts.listenPort)
		}
		relayUseTLS = opts.listenTLS
	}

	var stunHost string
	switch {
	case strings.TrimSpace(opts.stunPublicHost) != "":
		stunHost = strings.TrimSpace(opts.stunPublicHost)
	case hasPublicURL && opts.explicitPublicHost:
		stunHost = strings.TrimSpace(opts.publicHost)
	default:
		stunHost = advPublicHost
	}

	stunAltHost := strings.TrimSpace(opts.stunAltPublicHost)
	if stunAltHost == "" {
		stunAltHost = stunHost
	}

	return externalEndpoints{
		publicBaseURL: publicBaseURL,
		publicHost:    advPublicHost,
		relayAddr:     advRelayAddr,
		relayUseTLS:   relayUseTLS,
		stunHost:      stunHost,
		stunAltHost:   stunAltHost,
	}, nil
}

type listenerPolicy struct {
	shareAdminListener  bool
	hasSeparateAdmin    bool
	adminListenAddr     string
	guardNodePlaintext  bool
	guardAdminPlaintext bool
}

func validateReverseProxyListeners(listenAddr, adminListenAddr string, useTLS, insecureHTTP bool, tp *proxyhdr.TrustedProxies) (listenerPolicy, error) {
	tpEnabled := tp != nil && tp.Enabled()
	trimmedListen := strings.TrimSpace(listenAddr)
	trimmedAdmin := strings.TrimSpace(adminListenAddr)
	shareAdmin := strings.EqualFold(trimmedAdmin, "same")
	nodeNonLoopbackPlain := !useTLS && !isLoopbackListenAddr(trimmedListen)

	if shareAdmin {
		policy := listenerPolicy{shareAdminListener: true}
		if nodeNonLoopbackPlain {
			if !tpEnabled {
				return listenerPolicy{}, fmt.Errorf(
					"refusing to serve shared Web management (-admin-listen=same) on non-loopback %s without TLS or -trusted-proxies (-insecure-http never enables remote plaintext Web admin); configure -trusted-proxies, enable TLS (-tls-cert/-tls-key or -acme-hosts), or bind 127.0.0.1",
					trimmedListen,
				)
			}
			policy.guardNodePlaintext = true
		}
		return policy, nil
	}

	policy := listenerPolicy{
		hasSeparateAdmin: trimmedAdmin != "",
		adminListenAddr:  trimmedAdmin,
	}
	if nodeNonLoopbackPlain {
		if !tpEnabled && !insecureHTTP {
			return listenerPolicy{}, fmt.Errorf(
				"refusing to serve plaintext HTTP/Relay on non-loopback %s; provide -tls-cert/-tls-key or -acme-hosts, configure -trusted-proxies behind a reverse proxy, bind 127.0.0.1, or pass -insecure-http for isolated lab testing",
				trimmedListen,
			)
		}
		if !insecureHTTP && tpEnabled {
			policy.guardNodePlaintext = true
		}
	}
	if policy.hasSeparateAdmin {
		if strings.EqualFold(trimmedAdmin, trimmedListen) {
			return listenerPolicy{}, fmt.Errorf(
				"-admin-listen (%s) must use a separate address/port from node -listen (%s); use -admin-listen=same to share the node listener",
				trimmedAdmin, trimmedListen,
			)
		}
		// Never allow -insecure-http on the node port to expose remote plaintext Web management!
		if !useTLS && !isLoopbackListenAddr(trimmedAdmin) {
			if !tpEnabled {
				return listenerPolicy{}, fmt.Errorf(
					"refusing to serve Web management on non-loopback %s without TLS; bind 127.0.0.1 (e.g. via SSH tunnel), configure -trusted-proxies behind a reverse proxy, or configure -tls-cert/-tls-key or -acme-hosts",
					trimmedAdmin,
				)
			}
			policy.guardAdminPlaintext = true
		}
	}
	return policy, nil
}

type controlHandlerSource interface {
	Handler() http.Handler
	AdminHandler() http.Handler
	CombinedHandler() http.Handler
}

func buildServerHandlers(ctrl controlHandlerSource, policy listenerPolicy, tp *proxyhdr.TrustedProxies) (nodeHandler, adminHandler http.Handler) {
	if policy.shareAdminListener {
		nodeHandler = ctrl.CombinedHandler()
		if policy.guardNodePlaintext {
			nodeHandler = proxyhdr.GuardPlaintextBackend(tp, true, nodeHandler)
		}
		return nodeHandler, nil
	}
	nodeHandler = ctrl.Handler()
	if policy.guardNodePlaintext {
		nodeHandler = proxyhdr.GuardPlaintextBackend(tp, true, nodeHandler)
	}
	if policy.hasSeparateAdmin {
		adminHandler = ctrl.AdminHandler()
		if policy.guardAdminPlaintext {
			adminHandler = proxyhdr.GuardPlaintextBackend(tp, true, adminHandler)
		}
	}
	return nodeHandler, adminHandler
}

func formatAdminConsoleBanner(policy listenerPolicy, scheme, listenAddr, publicBaseURL string) string {
	if policy.shareAdminListener {
		if publicBaseURL != "" {
			return fmt.Sprintf("shared on node listener (%s/admin/)", strings.TrimRight(publicBaseURL, "/"))
		}
		return fmt.Sprintf("shared on node listener (%s://%s/admin/)", scheme, strings.TrimSpace(listenAddr))
	}
	if policy.hasSeparateAdmin {
		return fmt.Sprintf("%s://%s/admin/", scheme, policy.adminListenAddr)
	}
	return "disabled (-admin-listen=)"
}
