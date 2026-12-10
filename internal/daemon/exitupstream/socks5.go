package exitupstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version    = 0x05
	authNone         = 0x00
	authUserPass     = 0x02
	authNoAcceptable = 0xff
	userPassVersion  = 0x01
	userPassOK       = 0x00

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	defaultHandshakeTimeout = 15 * time.Second
	dnsAttemptTimeout       = 3 * time.Second
	maxDNSMessageSize       = 65535
	maxSOCKS5UDPHeader      = 4 + 1 + 255 + 2
)

var defaultDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// DialFunc dials an outbound network connection on the host.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// ProxySpec describes a single SOCKS5 upstream proxy and optional feed metadata.
type ProxySpec struct {
	RawURL    string // canonical socks5://[user:pass@]host:port
	Addr      string // host:port
	Username  string
	Password  string
	NodeName  string // optional metadata from sub2proxy
	NodeUID   string
	BindType  string
	Status    string
	PoolName  string
	GroupName string
	ExitIP    string
	Country   string
	LatencyMS int
}

// ParseProxyURL parses and validates a socks5:// or socks5h:// proxy URL.
func ParseProxyURL(raw string) (ProxySpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ProxySpec{}, errors.New("proxy URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ProxySpec{}, errors.New("invalid proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return ProxySpec{}, fmt.Errorf("unsupported proxy scheme %q (expected socks5 or socks5h)", u.Scheme)
	}
	if u.Path != "" && u.Path != "/" {
		return ProxySpec{}, errors.New("proxy URL must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return ProxySpec{}, errors.New("proxy URL must not include query parameters or fragments")
	}
	host := u.Hostname()
	if host == "" {
		return ProxySpec{}, errors.New("proxy URL missing host")
	}
	portStr := u.Port()
	if portStr == "" {
		return ProxySpec{}, errors.New("proxy URL missing port")
	}
	port, err := parsePortStrict(portStr, false)
	if err != nil {
		return ProxySpec{}, fmt.Errorf("invalid proxy port: %w", err)
	}

	var username, password string
	var canonicalUser *url.Userinfo
	if u.User != nil {
		username = u.User.Username()
		var hasPass bool
		password, hasPass = u.User.Password()
		if len(username) > 255 {
			return ProxySpec{}, errors.New("SOCKS5 username exceeds 255 bytes")
		}
		if len(password) > 255 {
			return ProxySpec{}, errors.New("SOCKS5 password exceeds 255 bytes")
		}
		if username != "" || hasPass {
			if hasPass {
				canonicalUser = url.UserPassword(username, password)
			} else {
				canonicalUser = url.User(username)
			}
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	canonical := (&url.URL{
		Scheme: "socks5",
		User:   canonicalUser,
		Host:   addr,
	}).String()

	return ProxySpec{
		RawURL:   canonical,
		Addr:     addr,
		Username: username,
		Password: password,
	}, nil
}

// RedactedURL returns socks5://host:port or socks5://***@host:port without leaking credentials.
func (p ProxySpec) RedactedURL() string {
	addr := p.Addr
	hasAuth := p.Username != "" || p.Password != ""
	if addr == "" && p.RawURL != "" {
		if parsed, err := ParseProxyURL(p.RawURL); err == nil {
			addr = parsed.Addr
			hasAuth = parsed.Username != "" || parsed.Password != ""
		} else if u, err := url.Parse(strings.TrimSpace(p.RawURL)); err == nil && u.Host != "" {
			addr = u.Host
			hasAuth = u.User != nil
		}
	}
	if addr == "" {
		return ""
	}
	if hasAuth {
		return "socks5://***@" + addr
	}
	return "socks5://" + addr
}

func (p ProxySpec) hasAuth() bool {
	return p.Username != "" || p.Password != ""
}

func parsePortStrict(portStr string, allowZero bool) (uint16, error) {
	if portStr == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, errors.New("port must be numeric")
		}
	}
	v, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, errors.New("port out of range")
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	if v < minPort || v > 65535 {
		return 0, fmt.Errorf("port must be between %d and 65535", minPort)
	}
	return uint16(v), nil
}

func defaultDial(baseDial DialFunc) DialFunc {
	if baseDial != nil {
		return baseDial
	}
	return (&net.Dialer{}).DialContext
}

// DialTCP opens a TCP connection to targetAddr through the SOCKS5 proxy using CMD=CONNECT.
func DialTCP(ctx context.Context, baseDial DialFunc, spec ProxySpec, targetAddr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if spec.Addr == "" {
		return nil, errors.New("SOCKS5 proxy address is empty")
	}
	if _, err := encodeSOCKS5Addr(nil, targetAddr, false); err != nil {
		return nil, fmt.Errorf("invalid target address: %w", err)
	}

	dial := defaultDial(baseDial)
	conn, err := dial(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 proxy %s: %w", spec.RedactedURL(), err)
	}

	if err := applyHandshakeDeadline(ctx, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})

	_, _, err = socks5Handshake(conn, spec, cmdConnect, targetAddr)
	if !stopCancel() {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT via %s: %w", spec.RedactedURL(), err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// DialUDP opens a SOCKS5 UDP ASSOCIATE session and returns a connected net.Conn
// that transparently encapsulates and decapsulates RFC 1928 UDP datagrams for targetAddr.
func DialUDP(ctx context.Context, baseDial DialFunc, spec ProxySpec, targetAddr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if spec.Addr == "" {
		return nil, errors.New("SOCKS5 proxy address is empty")
	}
	udpHeader, err := buildSOCKS5UDPHeader(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid UDP target address: %w", err)
	}

	dial := defaultDial(baseDial)
	ctrlConn, err := dial(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 proxy %s: %w", spec.RedactedURL(), err)
	}

	if err := applyHandshakeDeadline(ctx, ctrlConn); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = ctrlConn.Close()
	})

	assocAddr := "0.0.0.0:0"
	if ip, ok := remoteIP(ctrlConn.RemoteAddr()); ok && ip.Is6() {
		assocAddr = "[::]:0"
	}
	bndHost, bndPort, err := socks5Handshake(ctrlConn, spec, cmdUDPAssociate, assocAddr)
	if !stopCancel() {
		_ = ctrlConn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE via %s: %w", spec.RedactedURL(), err)
	}
	_ = ctrlConn.SetDeadline(time.Time{})

	if bndPort == 0 {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE via %s returned zero relay port", spec.RedactedURL())
	}
	relayHost := resolveUDPRelayHost(bndHost, ctrlConn.RemoteAddr(), spec.Addr)
	relayAddr := net.JoinHostPort(relayHost, strconv.Itoa(int(bndPort)))

	udpConn, err := dial(ctx, "udp", relayAddr)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("dial SOCKS5 UDP relay %s: %w", relayAddr, err)
	}

	c := &socks5UDPConn{
		ctrlConn:   ctrlConn,
		udpConn:    udpConn,
		header:     udpHeader,
		targetAddr: udpTargetAddr(targetAddr),
	}
	go c.watchControl()
	return c, nil
}

func applyHandshakeDeadline(ctx context.Context, conn net.Conn) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetDeadline(deadline)
	}
	return conn.SetDeadline(time.Now().Add(defaultHandshakeTimeout))
}

func socks5Handshake(conn net.Conn, spec ProxySpec, cmd byte, targetAddr string) (string, uint16, error) {
	// 1. Method negotiation.
	var greeting []byte
	if spec.hasAuth() {
		greeting = []byte{socks5Version, 2, authNone, authUserPass}
	} else {
		greeting = []byte{socks5Version, 1, authNone}
	}
	if _, err := conn.Write(greeting); err != nil {
		return "", 0, fmt.Errorf("write greeting: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return "", 0, fmt.Errorf("read method selection: %w", err)
	}
	if methodResp[0] != socks5Version {
		return "", 0, fmt.Errorf("unexpected SOCKS version %d", methodResp[0])
	}

	switch methodResp[1] {
	case authNone:
	case authUserPass:
		if !spec.hasAuth() {
			return "", 0, errors.New("proxy requires username/password authentication")
		}
		if err := socks5AuthUserPass(conn, spec.Username, spec.Password); err != nil {
			return "", 0, err
		}
	case authNoAcceptable:
		return "", 0, errors.New("no acceptable authentication method")
	default:
		return "", 0, fmt.Errorf("unsupported authentication method 0x%02x", methodResp[1])
	}

	// 2. Command request.
	req := make([]byte, 0, 3+maxSOCKS5UDPHeader)
	req = append(req, socks5Version, cmd, 0x00)
	req, err := encodeSOCKS5Addr(req, targetAddr, cmd == cmdUDPAssociate)
	if err != nil {
		return "", 0, err
	}
	if _, err := conn.Write(req); err != nil {
		return "", 0, fmt.Errorf("write request: %w", err)
	}

	// 3. Command reply (always read variable-length BND.ADDR + BND.PORT on success).
	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", 0, fmt.Errorf("read reply header: %w", err)
	}
	if hdr[0] != socks5Version {
		return "", 0, fmt.Errorf("unexpected SOCKS reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return "", 0, fmt.Errorf("request rejected: %s (0x%02x)", socks5ReplyText(hdr[1]), hdr[1])
	}

	bndHost, bndPort, err := readSOCKS5Addr(conn)
	if err != nil {
		return "", 0, fmt.Errorf("read reply bind address: %w", err)
	}
	return bndHost, bndPort, nil
}

func socks5AuthUserPass(conn net.Conn, username, password string) error {
	if len(username) > 255 || len(password) > 255 {
		return errors.New("SOCKS5 credentials exceed 255 bytes")
	}
	buf := make([]byte, 0, 3+len(username)+len(password))
	buf = append(buf, userPassVersion, byte(len(username)))
	buf = append(buf, username...)
	buf = append(buf, byte(len(password)))
	buf = append(buf, password...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("write auth request: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("read auth reply: %w", err)
	}
	if resp[0] != userPassVersion {
		return fmt.Errorf("unexpected SOCKS5 auth version %d", resp[0])
	}
	if resp[1] != userPassOK {
		return errors.New("SOCKS5 username/password authentication failed")
	}
	return nil
}

func encodeSOCKS5Addr(dst []byte, targetAddr string, allowZeroPort bool) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, errors.New("empty target host")
	}
	port, err := parsePortStrict(portStr, allowZeroPort)
	if err != nil {
		return nil, err
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			dst = append(dst, atypIPv4)
			dst = append(dst, a4[:]...)
		} else {
			a16 := ip.As16()
			dst = append(dst, atypIPv6)
			dst = append(dst, a16[:]...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("domain name exceeds 255 bytes")
		}
		dst = append(dst, atypDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	return binary.BigEndian.AppendUint16(dst, port), nil
}

func readSOCKS5Addr(r io.Reader) (string, uint16, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", 0, err
	}
	var host string
	switch atyp[0] {
	case atypIPv4:
		var addr [4]byte
		if _, err := io.ReadFull(r, addr[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(addr).String()
	case atypIPv6:
		var addr [16]byte
		if _, err := io.ReadFull(r, addr[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(addr).String()
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		domain := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	default:
		return "", 0, fmt.Errorf("unsupported address type 0x%02x", atyp[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), nil
}

func buildSOCKS5UDPHeader(targetAddr string) ([]byte, error) {
	hdr := make([]byte, 3, 3+maxSOCKS5UDPHeader)
	return encodeSOCKS5Addr(hdr, targetAddr, false)
}

func unwrapSOCKS5UDPPacket(pkt []byte) ([]byte, bool) {
	if len(pkt) < 4 {
		return nil, false
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
		return nil, false
	}
	var headerLen int
	switch pkt[3] {
	case atypIPv4:
		headerLen = 4 + 4 + 2
	case atypIPv6:
		headerLen = 4 + 16 + 2
	case atypDomain:
		if len(pkt) < 5 {
			return nil, false
		}
		headerLen = 4 + 1 + int(pkt[4]) + 2
	default:
		return nil, false
	}
	if len(pkt) < headerLen {
		return nil, false
	}
	return pkt[headerLen:], true
}

func resolveUDPRelayHost(bndHost string, ctrlRemote net.Addr, proxyAddr string) string {
	if bndHost != "" {
		if ip, err := netip.ParseAddr(bndHost); err != nil || !ip.IsUnspecified() {
			return bndHost
		}
	}
	if ip, ok := remoteIP(ctrlRemote); ok {
		return ip.String()
	}
	if host, _, err := net.SplitHostPort(proxyAddr); err == nil && host != "" {
		return host
	}
	return bndHost
}

func remoteIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
			return ip.Unmap(), true
		}
	}
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(udpAddr.IP); ok {
			return ip.Unmap(), true
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}

type udpTargetAddr string

func (a udpTargetAddr) Network() string { return "udp" }
func (a udpTargetAddr) String() string  { return string(a) }

type socks5UDPConn struct {
	ctrlConn   net.Conn
	udpConn    net.Conn
	header     []byte
	targetAddr net.Addr

	closeOnce sync.Once
	closeErr  error
}

func (c *socks5UDPConn) watchControl() {
	var buf [1]byte
	for {
		if _, err := c.ctrlConn.Read(buf[:]); err != nil {
			_ = c.Close()
			return
		}
	}
}

func (c *socks5UDPConn) Read(buf []byte) (int, error) {
	rawSize := len(buf) + maxSOCKS5UDPHeader
	if rawSize > maxDNSMessageSize {
		rawSize = maxDNSMessageSize
	}
	raw := make([]byte, rawSize)
	for {
		n, err := c.udpConn.Read(raw)
		if err != nil {
			return 0, err
		}
		payload, ok := unwrapSOCKS5UDPPacket(raw[:n])
		if !ok {
			continue
		}
		return copy(buf, payload), nil
	}
}

func (c *socks5UDPConn) Write(payload []byte) (int, error) {
	pkt := make([]byte, len(c.header)+len(payload))
	copy(pkt, c.header)
	copy(pkt[len(c.header):], payload)
	n, err := c.udpConn.Write(pkt)
	if err != nil {
		return 0, err
	}
	if n < len(c.header) {
		return 0, io.ErrShortWrite
	}
	return n - len(c.header), nil
}

func (c *socks5UDPConn) Close() error {
	c.closeOnce.Do(func() {
		errUDP := c.udpConn.Close()
		errCtrl := c.ctrlConn.Close()
		if errUDP != nil {
			c.closeErr = errUDP
		} else {
			c.closeErr = errCtrl
		}
	})
	return c.closeErr
}

func (c *socks5UDPConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *socks5UDPConn) RemoteAddr() net.Addr               { return c.targetAddr }
func (c *socks5UDPConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *socks5UDPConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *socks5UDPConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }

// ExchangeDNS resolves a raw DNS wire query through the SOCKS5 proxy.
// It tries UDP over UDP ASSOCIATE first, falling back to RFC 1035 TCP DNS
// over CONNECT whenever UDP fails or the response has the TC (truncated) flag set.
func ExchangeDNS(ctx context.Context, baseDial DialFunc, spec ProxySpec, query []byte, dnsServers []string) ([]byte, error) {
	if len(query) < 12 || len(query) > maxDNSMessageSize {
		return nil, errors.New("invalid DNS query length")
	}
	servers := dnsServers
	if len(servers) == 0 {
		servers = defaultDNSServers
	}

	var lastErr error
	for _, rawServer := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ns, err := normalizeDNSServer(rawServer)
		if err != nil {
			lastErr = err
			continue
		}

		reply, truncated, err := exchangeDNSUDP(ctx, baseDial, spec, query, ns)
		if err == nil && !truncated {
			return reply, nil
		}
		if err != nil {
			lastErr = err
		}

		reply, err = exchangeDNSTCP(ctx, baseDial, spec, query, ns)
		if err == nil {
			return reply, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS servers available")
	}
	return nil, lastErr
}

func exchangeDNSUDP(ctx context.Context, baseDial DialFunc, spec ProxySpec, query []byte, ns string) (reply []byte, truncated bool, err error) {
	attemptCtx, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
	defer cancel()

	conn, err := DialUDP(attemptCtx, baseDial, spec, ns)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	if deadline, ok := attemptCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(attemptCtx, func() { _ = conn.Close() })
	defer stop()

	if _, err := conn.Write(query); err != nil {
		return nil, false, err
	}
	buf := make([]byte, maxDNSMessageSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, false, err
	}
	resp := buf[:n]
	if !validDNSReplyHeader(query, resp) {
		return nil, false, errors.New("invalid DNS UDP response header")
	}
	if resp[2]&0x02 != 0 {
		return resp, true, nil
	}
	return resp, false, nil
}

func exchangeDNSTCP(ctx context.Context, baseDial DialFunc, spec ProxySpec, query []byte, ns string) ([]byte, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
	defer cancel()

	conn, err := DialTCP(attemptCtx, baseDial, spec, ns)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := attemptCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(attemptCtx, func() { _ = conn.Close() })
	defer stop()

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > maxDNSMessageSize {
		return nil, fmt.Errorf("invalid DNS TCP response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if !validDNSReplyHeader(query, resp) {
		return nil, errors.New("invalid DNS TCP response header")
	}
	return resp, nil
}

func validDNSReplyHeader(query, reply []byte) bool {
	if len(query) < 12 || len(reply) < 12 {
		return false
	}
	return reply[0] == query[0] && reply[1] == query[1] && reply[2]&0x80 != 0
}

func normalizeDNSServer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("DNS server address is empty")
	}
	if strings.ContainsAny(trimmed, " \t\r\n/") || strings.Contains(trimmed, "://") {
		return "", fmt.Errorf("invalid DNS server %q", trimmed)
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), 53).String(), nil
	}
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" {
			return "", fmt.Errorf("DNS server %q missing host", trimmed)
		}
		port, err := parsePortStrict(portStr, false)
		if err != nil {
			return "", fmt.Errorf("invalid DNS server port in %q: %w", trimmed, err)
		}
		return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
	}
	// Bare hostname without port (reject bracketed IPv6 without port or stray colons).
	if strings.Contains(trimmed, ":") {
		return "", fmt.Errorf("invalid DNS server %q", trimmed)
	}
	return net.JoinHostPort(trimmed, "53"), nil
}
