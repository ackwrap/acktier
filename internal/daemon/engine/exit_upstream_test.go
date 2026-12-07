package engine

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
)

type testSOCKS5Proxy struct {
	addr     string
	username string
	password string
	tcpHits  atomic.Int64
	udpHits  atomic.Int64
	ln       net.Listener
	udpConn  *net.UDPConn
}

func startTestSOCKS5Proxy(t *testing.T, username, password string) *testSOCKS5Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 tcp: %v", err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("resolve socks5 udp: %v", err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("listen socks5 udp: %v", err)
	}
	p := &testSOCKS5Proxy{
		addr:     ln.Addr().String(),
		username: username,
		password: password,
		ln:       ln,
		udpConn:  udpConn,
	}
	t.Cleanup(func() {
		_ = ln.Close()
		_ = udpConn.Close()
	})

	go p.serveUDP()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handleConn(c)
		}
	}()
	return p
}

func (p *testSOCKS5Proxy) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	if p.username != "" || p.password != "" {
		_, _ = c.Write([]byte{0x05, 0x02})
		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(c, authHdr); err != nil {
			return
		}
		uBuf := make([]byte, int(authHdr[1]))
		if _, err := io.ReadFull(c, uBuf); err != nil {
			return
		}
		pLen := make([]byte, 1)
		if _, err := io.ReadFull(c, pLen); err != nil {
			return
		}
		pBuf := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(c, pBuf); err != nil {
			return
		}
		if string(uBuf) != p.username || string(pBuf) != p.password {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 {
		return
	}
	targetAddr, err := readTestSOCKS5Addr(c, req[3])
	if err != nil {
		return
	}

	switch req[1] {
	case 0x01: // CONNECT
		p.tcpHits.Add(1)
		up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		_ = c.SetDeadline(time.Time{})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done

	case 0x03: // UDP ASSOCIATE
		p.udpHits.Add(1)
		ua := p.udpConn.LocalAddr().(*net.UDPAddr)
		ip4 := ua.IP.To4()
		reply := []byte{0x05, 0x00, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(ua.Port >> 8), byte(ua.Port)}
		_, _ = c.Write(reply)
		_ = c.SetDeadline(time.Time{})
		_, _ = io.Copy(io.Discard, c)
	}
}

func readTestSOCKS5Addr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		buf := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
	case 0x04:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	default:
		return "", io.ErrUnexpectedEOF
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(r, portBuf); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf)))), nil
}

func (p *testSOCKS5Proxy) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := p.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 || buf[3] != 0x01 {
			continue
		}
		dstIP := net.IP(buf[4:8])
		dstPort := int(binary.BigEndian.Uint16(buf[8:10]))
		payload := append([]byte(nil), buf[10:n]...)
		go func(dst *net.UDPAddr, cli *net.UDPAddr, body []byte) {
			up, err := net.DialUDP("udp", nil, dst)
			if err != nil {
				return
			}
			defer up.Close()
			_ = up.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := up.Write(body); err != nil {
				return
			}
			resp := make([]byte, 65535)
			rn, err := up.Read(resp)
			if err != nil {
				return
			}
			ip4 := dst.IP.To4()
			out := make([]byte, 10+rn)
			out[3] = 0x01
			copy(out[4:8], ip4)
			binary.BigEndian.PutUint16(out[8:10], uint16(dst.Port))
			copy(out[10:], resp[:rn])
			_, _ = p.udpConn.WriteToUDP(out, cli)
		}(&net.UDPAddr{IP: dstIP, Port: dstPort}, clientAddr, payload)
	}
}

func startTestTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTestUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func startTestMockDNS(t *testing.T, answerIP [4]byte) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			hits.Add(1)
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[:n]...)
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
			resp = append(resp,
				0xc0, 0x0c, // pointer to QNAME
				0x00, 0x01, // TYPE A
				0x00, 0x01, // CLASS IN
				0x00, 0x00, 0x00, 0x3c, // TTL 60
				0x00, 0x04, // RDLENGTH 4
				answerIP[0], answerIP[1], answerIP[2], answerIP[3],
			)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), &hits
}

func buildSampleDNSQuery(id uint16) []byte {
	q := []byte{
		byte(id >> 8), byte(id),
		0x01, 0x00, // RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // QTYPE A
		0x00, 0x01, // QCLASS IN
	}
	return q
}

func newTestExitUpstreamEngine(t *testing.T, statePath string, optsFn func(*Options)) (*Engine, error) {
	t.Helper()
	stMgr, err := state.LoadOrCreate(statePath)
	if err != nil {
		return nil, err
	}
	dev := tun.NewMemoryDevice("acktier-eu-test", 1420)
	opts := Options{
		State:          stMgr,
		TUN:            dev,
		ExitForwarding: kernelforward.ModeUserspace,
	}
	if optsFn != nil {
		optsFn(&opts)
	}
	eng, err := New(opts)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	return eng, nil
}

func TestExitUpstreamTCPUDPDNSAndRotate(t *testing.T) {
	proxy1 := startTestSOCKS5Proxy(t, "", "")
	proxy2 := startTestSOCKS5Proxy(t, "", "")
	tcpEcho := startTestTCPEcho(t)
	udpEcho := startTestUDPEcho(t)
	dnsAddr, dnsHits := startTestMockDNS(t, [4]byte{203, 0, 113, 42})

	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"entries": []map[string]any{
				{
					"socks5_url": "socks5://" + proxy1.addr,
					"node_name":  "US-Node-01",
					"pool_name":  "default",
					"exit_ip":    "198.51.100.1",
					"country":    "US",
				},
				{
					"socks5_url": "socks5://" + proxy2.addr,
					"node_name":  "JP-Node-02",
					"pool_name":  "default",
					"exit_ip":    "198.51.100.2",
					"country":    "JP",
				},
			},
		})
	}))
	defer feedSrv.Close()

	eng, err := newTestExitUpstreamEngine(t, filepath.Join(t.TempDir(), "state.json"), nil)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	defer eng.Close()

	ctx := context.Background()
	st, err := eng.SetExitUpstream(ctx, exitupstream.Config{
		Sub2ProxyURL: feedSrv.URL,
		Mode:         exitupstream.ModeRandom,
		DNSServers:   []string{dnsAddr},
	})
	if err != nil {
		t.Fatalf("SetExitUpstream failed: %v", err)
	}
	if !st.Enabled || st.PoolSize != 2 || st.ActiveProxy == "" || st.ActiveNodeName == "" {
		t.Fatalf("unexpected status after SetExitUpstream: %+v", st)
	}
	full := eng.Status()
	if full.ExitUpstream == nil || !full.ExitUpstream.Enabled || full.ExitUpstream.ActiveProxy != st.ActiveProxy {
		t.Fatalf("Status().ExitUpstream mismatch: %+v", full.ExitUpstream)
	}

	// 1. TCP via SOCKS5 CONNECT.
	c, err := eng.dialGatewayTCP(ctx, "tcp", tcpEcho)
	if err != nil {
		t.Fatalf("dialGatewayTCP via SOCKS5 failed: %v", err)
	}
	_, _ = c.Write([]byte("hello-tcp"))
	buf := make([]byte, 9)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello-tcp" {
		t.Fatalf("tcp echo mismatch: got=%q err=%v", string(buf), err)
	}
	_ = c.Close()

	firstProxy := proxy1
	secondProxy := proxy2
	if st.ActiveProxy == "socks5://"+proxy2.addr {
		firstProxy, secondProxy = proxy2, proxy1
	}
	if firstProxy.tcpHits.Load() != 1 || secondProxy.tcpHits.Load() != 0 {
		t.Fatalf("expected TCP hit on active proxy only: first=%d second=%d", firstProxy.tcpHits.Load(), secondProxy.tcpHits.Load())
	}

	// 2. UDP via SOCKS5 UDP ASSOCIATE.
	uc, err := eng.dialGatewayUDP(ctx, "udp", udpEcho)
	if err != nil {
		t.Fatalf("dialGatewayUDP via SOCKS5 failed: %v", err)
	}
	_ = uc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uc.Write([]byte("hello-udp")); err != nil {
		t.Fatalf("udp write failed: %v", err)
	}
	ubuf := make([]byte, 32)
	n, err := uc.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "hello-udp" {
		t.Fatalf("udp echo mismatch: got=%q err=%v", string(ubuf[:n]), err)
	}
	_ = uc.Close()
	if firstProxy.udpHits.Load() < 1 {
		t.Fatalf("expected UDP ASSOCIATE hit on active proxy, got %d", firstProxy.udpHits.Load())
	}

	// 3. Exit DNS via SOCKS5 (zero leak).
	reply, err := eng.resolveOnExit(ctx, buildSampleDNSQuery(0x1234))
	if err != nil {
		t.Fatalf("resolveOnExit via SOCKS5 failed: %v", err)
	}
	if len(reply) < 4 || string(reply[len(reply)-4:]) != string([]byte{203, 0, 113, 42}) {
		t.Fatalf("unexpected DNS reply from SOCKS5 upstream: %x", reply)
	}
	if dnsHits.Load() != 1 {
		t.Fatalf("expected mock DNS server hit via SOCKS5, got %d", dnsHits.Load())
	}

	// 4. Rotate switches to the other proxy in the 2-proxy pool.
	rot, err := eng.RotateExitUpstream(ctx)
	if err != nil {
		t.Fatalf("RotateExitUpstream failed: %v", err)
	}
	if rot.ActiveProxy == st.ActiveProxy {
		t.Fatalf("expected RotateExitUpstream to switch away from %q, stayed %q", st.ActiveProxy, rot.ActiveProxy)
	}
	c2, err := eng.dialGatewayTCP(ctx, "tcp", tcpEcho)
	if err != nil {
		t.Fatalf("dialGatewayTCP after rotate failed: %v", err)
	}
	_ = c2.Close()
	if secondProxy.tcpHits.Load() != 1 {
		t.Fatalf("expected rotated TCP dial to hit second proxy, hits=%d", secondProxy.tcpHits.Load())
	}

	// 5. Clear upstream restores direct exit dialing.
	cleared, err := eng.SetExitUpstream(ctx, exitupstream.Config{})
	if err != nil {
		t.Fatalf("clear exit upstream failed: %v", err)
	}
	if cleared.Enabled {
		t.Fatalf("expected disabled status after clear: %+v", cleared)
	}
	if eng.Status().ExitUpstream != nil {
		t.Fatalf("expected Status().ExitUpstream nil after clear, got %+v", eng.Status().ExitUpstream)
	}
	beforeP1, beforeP2 := proxy1.tcpHits.Load(), proxy2.tcpHits.Load()
	directConn, err := eng.dialGatewayTCP(ctx, "tcp", tcpEcho)
	if err != nil {
		t.Fatalf("direct dialGatewayTCP after clear failed: %v", err)
	}
	_, _ = directConn.Write([]byte("direct"))
	dbuf := make([]byte, 6)
	if _, err := io.ReadFull(directConn, dbuf); err != nil || string(dbuf) != "direct" {
		t.Fatalf("direct tcp echo mismatch: got=%q err=%v", string(dbuf), err)
	}
	_ = directConn.Close()
	if proxy1.tcpHits.Load() != beforeP1 || proxy2.tcpHits.Load() != beforeP2 {
		t.Fatalf("expected direct dial to bypass SOCKS5 after clear")
	}
}

func TestExitUpstreamPersistenceAndRestart(t *testing.T) {
	proxy := startTestSOCKS5Proxy(t, "user1", "topsecret99")
	tcpEcho := startTestTCPEcho(t)
	statePath := filepath.Join(t.TempDir(), "persist-state.json")

	eng1, err := newTestExitUpstreamEngine(t, statePath, nil)
	if err != nil {
		t.Fatalf("new engine 1: %v", err)
	}
	st, err := eng1.SetExitUpstream(context.Background(), exitupstream.Config{
		Proxies: []string{"socks5://user1:topsecret99@" + proxy.addr},
		Mode:    exitupstream.ModeRandom,
	})
	if err != nil {
		_ = eng1.Close()
		t.Fatalf("SetExitUpstream: %v", err)
	}
	if strings.Contains(st.ActiveProxy, "topsecret99") || len(st.Proxies) != 1 || strings.Contains(st.Proxies[0], "topsecret99") {
		_ = eng1.Close()
		t.Fatalf("password leaked in status: %+v", st)
	}
	if _, err := eng1.SetExitUpstream(t.Context(), exitupstream.Config{
		Proxies: st.Proxies, DNSServers: []string{"192.0.2.53:53"},
	}); err != nil {
		_ = eng1.Close()
		t.Fatalf("edit DNS using the redacted status: %v", err)
	}
	_ = eng1.Close()

	// Restart a fresh Engine from the same state file and verify restoration.
	eng2, err := newTestExitUpstreamEngine(t, statePath, nil)
	if err != nil {
		t.Fatalf("new engine 2: %v", err)
	}
	defer eng2.Close()

	restored := eng2.ExitUpstreamStatus()
	if !restored.Enabled || restored.ActiveProxy != "socks5://***@"+proxy.addr {
		t.Fatalf("expected persisted upstream restored, got %+v", restored)
	}
	if len(restored.DNSServers) != 1 || restored.DNSServers[0] != "192.0.2.53:53" {
		t.Fatalf("DNS edit was not persisted: %+v", restored)
	}
	c, err := eng2.dialGatewayTCP(context.Background(), "tcp", tcpEcho)
	if err != nil {
		t.Fatalf("dialGatewayTCP after restart failed: %v", err)
	}
	_ = c.Close()
	if proxy.tcpHits.Load() != 1 {
		t.Fatalf("expected persisted authenticated SOCKS5 proxy to be used after restart, hits=%d", proxy.tcpHits.Load())
	}

	// Verify unreachable persisted sub2proxy URL does not crash daemon startup.
	badStatePath := filepath.Join(t.TempDir(), "unreachable-sub2proxy.json")
	stMgr, err := state.LoadOrCreate(badStatePath)
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if err := stMgr.Update(func(s *state.ConfigState) {
		s.ExitUpstream = &state.ExitUpstreamState{
			Sub2ProxyURL: "http://127.0.0.1:1",
			Mode:         exitupstream.ModeRandom,
		}
	}); err != nil {
		t.Fatalf("persist unreachable sub2proxy: %v", err)
	}
	eng3, err := newTestExitUpstreamEngine(t, badStatePath, nil)
	if err != nil {
		t.Fatalf("expected unreachable persisted sub2proxy not to crash startup, got: %v", err)
	}
	defer eng3.Close()
	st3 := eng3.ExitUpstreamStatus()
	if !st3.Enabled || st3.LastError == "" {
		t.Fatalf("expected restored unreachable sub2proxy to stay enabled with LastError, got %+v", st3)
	}
	if _, err := eng3.dialGatewayTCP(t.Context(), "tcp", tcpEcho); !errors.Is(err, exitupstream.ErrNoProxy) {
		t.Fatalf("empty pool allowed direct TCP or returned wrong error: %v", err)
	}
	if _, err := eng3.dialGatewayUDP(t.Context(), "udp", tcpEcho); !errors.Is(err, exitupstream.ErrNoProxy) {
		t.Fatalf("empty pool allowed direct UDP or returned wrong error: %v", err)
	}
	if _, err := eng3.resolveOnExit(t.Context(), buildSampleDNSQuery(1)); !errors.Is(err, exitupstream.ErrNoProxy) {
		t.Fatalf("empty pool allowed direct DNS or returned wrong error: %v", err)
	}
}

func TestExitUpstreamFailedClearAndSubnetDial(t *testing.T) {
	var called string
	record := func(_ context.Context, _, addr string) (net.Conn, error) {
		called = addr
		return nil, errors.New("recorded dial")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	eng, err := newTestExitUpstreamEngine(t, path, func(o *Options) {
		o.GatewayTCPDial, o.GatewayUDPDial = record, record
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	const proxy = "127.0.0.1:1080"
	_, err = eng.SetExitUpstream(t.Context(), exitupstream.Config{Proxies: []string{"socks5://" + proxy}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = eng.RotateExitUpstream(t.Context()); err == nil {
		t.Fatal("single proxy rotation reported success")
	}
	// Replace only the disposable state file with a directory so the atomic write fails.
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := eng.SetExitUpstream(t.Context(), exitupstream.Config{})
	if err == nil || !st.Enabled || eng.stateMgr.Get().ExitUpstream == nil {
		t.Fatalf("failed clear changed state: %+v %v", st, err)
	}
	eng.selfApprovedRoutes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48"),
	}
	for dst, want := range map[string]string{
		"192.0.2.2:80": "192.0.2.2:80", "[2001:db8:1::2]:80": "[2001:db8:1::2]:80",
		"203.0.113.2:80": proxy, "[2001:db8:2::2]:80": proxy,
	} {
		for _, network := range []string{"tcp", "udp"} {
			called = ""
			if network == "tcp" {
				_, _ = eng.dialGatewayTCP(t.Context(), network, dst)
			} else {
				_, _ = eng.dialGatewayUDP(t.Context(), network, dst)
			}
			if called != want {
				t.Fatalf("%s to %s dialed %q, want %q", network, dst, called, want)
			}
		}
	}
}

func TestExitUpstreamKernelModeRejection(t *testing.T) {
	proxy := startTestSOCKS5Proxy(t, "", "")

	// 1. Startup with ModeKernel + explicit ExitUpstream must fail with a clear error.
	_, err := newTestExitUpstreamEngine(t, filepath.Join(t.TempDir(), "k1.json"), func(o *Options) {
		o.ExitForwarding = kernelforward.ModeKernel
		o.ExitUpstream = &exitupstream.Config{
			Proxies: []string{"socks5://" + proxy.addr},
		}
	})
	if err == nil || !strings.Contains(err.Error(), "cannot use kernel forwarding") {
		t.Fatalf("expected kernel forwarding conflict error on startup, got %v", err)
	}

	// 2. Live SetExitUpstream when engine forwardingMode is ModeKernel must also fail.
	eng, err := newTestExitUpstreamEngine(t, filepath.Join(t.TempDir(), "k2.json"), nil)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	defer eng.Close()
	eng.forwardingMode = kernelforward.ModeKernel
	if _, err := eng.SetExitUpstream(context.Background(), exitupstream.Config{
		Proxies: []string{"socks5://" + proxy.addr},
	}); err == nil || !strings.Contains(err.Error(), "cannot use kernel forwarding") {
		t.Fatalf("expected kernel forwarding conflict error on live SetExitUpstream, got %v", err)
	}
}
