package acknet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	socks5Version       = 0x05
	socks5MethodNoAuth  = 0x00
	socks5MethodUserPwd = 0x02
	socks5MethodNoMatch = 0xFF
)

// SOCKS5Options configures listener scope and client access control for the SDK SOCKS5 proxy.
type SOCKS5Options struct {
	// AllowRemote permits binding or serving on non-loopback addresses when at least
	// one explicit access control (Authenticate or AllowClient) is also configured.
	AllowRemote bool
	// Authenticate enables RFC 1929 username/password (method 0x02) authentication
	// and disables unauthenticated no-auth (method 0x00) access.
	Authenticate func(username, password string) bool
	// AllowClient optionally restricts which client addresses may use the proxy.
	AllowClient func(remoteAddr net.Addr) bool
}

// ServeSOCKS5 accepts RFC 1928 SOCKS5 TCP CONNECT requests on a loopback listener
// and proxies them into the AckTier mesh (including remote MagicDNS resolution via ATYP=0x03).
// For non-loopback listeners, use ServeSOCKS5WithOptions with explicit access control.
func (s *Server) ServeSOCKS5(ln net.Listener) error {
	return s.ServeSOCKS5WithOptions(ln, SOCKS5Options{})
}

// ServeSOCKS5WithOptions serves SOCKS5 requests on ln enforcing loopback scope and
// any configured RFC 1929 authentication or client allowlist.
func (s *Server) ServeSOCKS5WithOptions(ln net.Listener, opts SOCKS5Options) error {
	if ln == nil {
		return errors.New("socks5 listener is required")
	}
	if err := validateSOCKS5ListenerAddr(ln.Addr(), opts); err != nil {
		return err
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleSOCKS5Conn(conn, opts)
	}
}

// ListenSOCKS5 binds a local loopback TCP port (e.g. "127.0.0.1:1080" or "[::1]:1080")
// and starts a background SOCKS5 proxy into AckTier. Non-loopback bind addresses are rejected;
// use ListenSOCKS5WithOptions with explicit authentication or client access control instead.
func (s *Server) ListenSOCKS5(localBindAddr string) (net.Listener, error) {
	return s.ListenSOCKS5WithOptions(localBindAddr, SOCKS5Options{})
}

// ListenSOCKS5WithOptions binds a TCP listener and starts a background SOCKS5 proxy
// using opts. Non-loopback binds require opts.AllowRemote and explicit Authenticate or AllowClient.
func (s *Server) ListenSOCKS5WithOptions(bindAddr string, opts SOCKS5Options) (net.Listener, error) {
	if err := validateSOCKS5BindAddr(bindAddr, opts); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	if err := validateSOCKS5ListenerAddr(ln.Addr(), opts); err != nil {
		_ = ln.Close()
		return nil, err
	}
	go func() { _ = s.ServeSOCKS5WithOptions(ln, opts) }()
	return ln, nil
}

func validateSOCKS5BindAddr(bindAddr string, opts SOCKS5Options) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil {
		return fmt.Errorf("invalid socks5 bind address %q: %w", bindAddr, err)
	}
	if isLoopbackBindHost(host) {
		return nil
	}
	return requireRemoteAccessControl(bindAddr, opts)
}

func validateSOCKS5ListenerAddr(addr net.Addr, opts SOCKS5Options) error {
	if addr == nil {
		return nil
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return nil
	}
	if tcpAddr.IP != nil && tcpAddr.IP.IsLoopback() {
		return nil
	}
	return requireRemoteAccessControl(addr.String(), opts)
}

func isLoopbackBindHost(host string) bool {
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if host == "" {
		return false // Wildcard ":port" binds all interfaces.
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func requireRemoteAccessControl(addr string, opts SOCKS5Options) error {
	if !opts.AllowRemote {
		return fmt.Errorf("socks5 refuses non-loopback address %q without SOCKS5Options{AllowRemote: true} and explicit access control", addr)
	}
	if opts.Authenticate == nil && opts.AllowClient == nil {
		return fmt.Errorf("socks5 remote listener %q requires Authenticate or AllowClient access control", addr)
	}
	return nil
}

func (s *Server) handleSOCKS5Conn(c net.Conn, opts SOCKS5Options) {
	defer c.Close()
	if !opts.AllowRemote {
		if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil && !tcpAddr.IP.IsLoopback() {
			return
		}
	}
	if opts.AllowClient != nil && !opts.AllowClient(c.RemoteAddr()) {
		return
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Greeting: VER(1)=0x05, NMETHODS(1), METHODS(...)
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != socks5Version || hdr[1] == 0 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	if opts.Authenticate != nil {
		if !slices.Contains(methods, socks5MethodUserPwd) {
			_, _ = c.Write([]byte{socks5Version, socks5MethodNoMatch})
			return
		}
		if _, err := c.Write([]byte{socks5Version, socks5MethodUserPwd}); err != nil {
			return
		}
		if !handleSOCKS5UserPassAuth(c, opts.Authenticate) {
			return
		}
	} else {
		if !slices.Contains(methods, socks5MethodNoAuth) {
			_, _ = c.Write([]byte{socks5Version, socks5MethodNoMatch})
			return
		}
		if _, err := c.Write([]byte{socks5Version, socks5MethodNoAuth}); err != nil {
			return
		}
	}

	// 2. Request: VER(1)=0x05, CMD(1)=0x01(CONNECT), RSV(1), ATYP(1)
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != socks5Version || req[1] != 0x01 {
		_, _ = c.Write([]byte{socks5Version, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip4 [4]byte
		if _, err := io.ReadFull(c, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03: // Domain name (MagicDNS friendly!)
		var nLen [1]byte
		if _, err := io.ReadFull(c, nLen[:]); err != nil {
			return
		}
		dom := make([]byte, int(nLen[0]))
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		var ip6 [16]byte
		if _, err := io.ReadFull(c, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_, _ = c.Write([]byte{socks5Version, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remote, err := s.Dial(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte{socks5Version, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	// Success reply
	if _, err := c.Write([]byte{socks5Version, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, c)
		_ = remote.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, remote)
		_ = c.Close()
		done <- struct{}{}
	}()
	<-done
}

// handleSOCKS5UserPassAuth implements RFC 1929 username/password subnegotiation.
func handleSOCKS5UserPassAuth(c net.Conn, auth func(username, password string) bool) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x01 {
		return false
	}
	uname := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, uname); err != nil {
		return false
	}
	var pLen [1]byte
	if _, err := io.ReadFull(c, pLen[:]); err != nil {
		return false
	}
	passwd := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(c, passwd); err != nil {
		return false
	}
	if !auth(string(uname), string(passwd)) {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err == nil
}
