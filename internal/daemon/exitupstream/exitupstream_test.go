package exitupstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseProxyURLAndRedaction(t *testing.T) {
	spec, err := ParseProxyURL("SOCKS5H://alice:s3cr3t@127.0.0.1:1080")
	if err != nil {
		t.Fatalf("ParseProxyURL failed: %v", err)
	}
	if spec.Addr != "127.0.0.1:1080" || spec.Username != "alice" || spec.Password != "s3cr3t" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	if got := spec.RedactedURL(); got != "socks5://***@127.0.0.1:1080" {
		t.Fatalf("RedactedURL = %q, want socks5://***@127.0.0.1:1080", got)
	}
	if strings.Contains(spec.RedactedURL(), "alice") || strings.Contains(spec.RedactedURL(), "s3cr3t") {
		t.Fatalf("RedactedURL leaked credentials: %q", spec.RedactedURL())
	}

	noAuth, err := ParseProxyURL("socks5://[::1]:1081")
	if err != nil {
		t.Fatalf("ParseProxyURL IPv6 failed: %v", err)
	}
	if got := noAuth.RedactedURL(); got != "socks5://[::1]:1081" {
		t.Fatalf("RedactedURL IPv6 = %q", got)
	}

	badCases := []string{
		"",
		"http://127.0.0.1:8080",
		"socks5://127.0.0.1",
		"socks5://127.0.0.1:0",
		"socks5://127.0.0.1:70000",
		"socks5://alice:topsecret@" + "127.0.0.1:99999",
		"socks5://" + strings.Repeat("a", 256) + ":pass@127.0.0.1:1080",
		"socks5://user:" + strings.Repeat("b", 256) + "@127.0.0.1:1080",
	}
	for _, raw := range badCases {
		if _, err := ParseProxyURL(raw); err == nil {
			t.Errorf("expected error for %q", raw)
		} else if strings.Contains(err.Error(), "topsecret") {
			t.Errorf("ParseProxyURL error leaked password: %v", err)
		}
	}
}

func TestSOCKS5TCPConnect(t *testing.T) {
	echoAddr := startTCPEchoServer(t)

	t.Run("no-auth", func(t *testing.T) {
		srv := startMockSOCKS5(t, mockSOCKS5Options{})
		spec, err := ParseProxyURL(srv.URL())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := DialTCP(context.Background(), nil, spec, echoAddr)
		if err != nil {
			t.Fatalf("DialTCP failed: %v", err)
		}
		defer conn.Close()

		want := []byte("hello-socks5-tcp")
		if _, err := conn.Write(want); err != nil {
			t.Fatalf("write: %v", err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("echo = %q, want %q", got, want)
		}
	})

	t.Run("user-pass-auth-and-rejection", func(t *testing.T) {
		srv := startMockSOCKS5(t, mockSOCKS5Options{username: "bob", password: "secret-password"})
		spec, err := ParseProxyURL(srv.URL())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := DialTCP(context.Background(), nil, spec, echoAddr)
		if err != nil {
			t.Fatalf("DialTCP auth failed: %v", err)
		}
		_ = conn.Close()

		wrongSpec, err := ParseProxyURL(fmt.Sprintf("socks5://bob:wrong-secret@%s", srv.Addr()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = DialTCP(context.Background(), nil, wrongSpec, echoAddr)
		if err == nil {
			t.Fatal("expected auth failure with wrong password")
		}
		if strings.Contains(err.Error(), "wrong-secret") || strings.Contains(err.Error(), "bob") {
			t.Fatalf("auth failure leaked credentials: %v", err)
		}
	})

	t.Run("hung-proxy-context-cancel", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- c
			}
		}()

		spec, _ := ParseProxyURL("socks5://" + ln.Addr().String())
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err = DialTCP(ctx, nil, spec, echoAddr)
		if err == nil {
			t.Fatal("expected timeout on hung proxy")
		}
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	})
}

func TestSOCKS5UDPAssociateAndTeardown(t *testing.T) {
	udpEcho := startUDPEchoServer(t)
	srv := startMockSOCKS5(t, mockSOCKS5Options{
		username:           "u1",
		password:           "p1",
		udpBindUnspecified: true, // exercises 0.0.0.0 -> proxy remote IP substitution
	})
	srv.injectBadUDPPkt.Store(true)

	spec, err := ParseProxyURL(srv.URL())
	if err != nil {
		t.Fatal(err)
	}

	baseGoroutines := runtime.NumGoroutine()
	conn, err := DialUDP(context.Background(), nil, spec, udpEcho)
	if err != nil {
		t.Fatalf("DialUDP failed: %v", err)
	}

	want := []byte("hello-socks5-udp-datagram")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("UDP echo = %q, want %q", buf[:n], want)
	}

	// Verify TCP control close unblocks Read cleanly without goroutine leak.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	readErrCh := make(chan error, 1)
	go func() {
		_, rErr := conn.Read(buf)
		readErrCh <- rErr
	}()
	time.Sleep(30 * time.Millisecond)
	srv.CloseAllControlConns()

	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected error after TCP control close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UDP Read did not unblock after TCP control connection closed")
	}
	_ = conn.Close()

	// Give control watcher goroutine a moment to exit.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestExchangeDNSOverSOCKS5(t *testing.T) {
	t.Run("udp-normal", func(t *testing.T) {
		dnsAddr, udpHits, tcpHits := startMockDNSServer(t, false)
		srv := startMockSOCKS5(t, mockSOCKS5Options{udpBindUnspecified: true})
		spec, _ := ParseProxyURL(srv.URL())

		q := sampleDNSQuery(0x1234)
		resp, err := ExchangeDNS(context.Background(), nil, spec, q, []string{dnsAddr})
		if err != nil {
			t.Fatalf("ExchangeDNS UDP failed: %v", err)
		}
		if resp[len(resp)-1] != 'U' {
			t.Fatalf("expected UDP DNS tag 'U', got %q", resp[len(resp)-1])
		}
		if udpHits.Load() != 1 || tcpHits.Load() != 0 {
			t.Fatalf("hits udp=%d tcp=%d, want 1/0", udpHits.Load(), tcpHits.Load())
		}
	})

	t.Run("tc-truncated-tcp-fallback", func(t *testing.T) {
		dnsAddr, udpHits, tcpHits := startMockDNSServer(t, true)
		srv := startMockSOCKS5(t, mockSOCKS5Options{udpBindUnspecified: true})
		spec, _ := ParseProxyURL(srv.URL())

		q := sampleDNSQuery(0x5678)
		resp, err := ExchangeDNS(context.Background(), nil, spec, q, []string{dnsAddr})
		if err != nil {
			t.Fatalf("ExchangeDNS TC fallback failed: %v", err)
		}
		if resp[len(resp)-1] != 'T' {
			t.Fatalf("expected TCP DNS tag 'T', got %q", resp[len(resp)-1])
		}
		if udpHits.Load() != 1 || tcpHits.Load() != 1 {
			t.Fatalf("hits udp=%d tcp=%d, want 1/1", udpHits.Load(), tcpHits.Load())
		}
	})

	t.Run("udp-disabled-tcp-fallback", func(t *testing.T) {
		dnsAddr, udpHits, tcpHits := startMockDNSServer(t, false)
		srv := startMockSOCKS5(t, mockSOCKS5Options{disableUDP: true})
		spec, _ := ParseProxyURL(srv.URL())

		q := sampleDNSQuery(0x9abc)
		resp, err := ExchangeDNS(context.Background(), nil, spec, q, []string{dnsAddr})
		if err != nil {
			t.Fatalf("ExchangeDNS UDP-disabled fallback failed: %v", err)
		}
		if resp[len(resp)-1] != 'T' {
			t.Fatalf("expected TCP DNS tag 'T', got %q", resp[len(resp)-1])
		}
		if udpHits.Load() != 0 || tcpHits.Load() != 1 {
			t.Fatalf("hits udp=%d tcp=%d, want 0/1", udpHits.Load(), tcpHits.Load())
		}
	})
}

func TestSub2ProxyNormalizeAndFetch(t *testing.T) {
	cases := []struct {
		in       string
		primary  string
		fallback string
	}{
		{
			in:       "auto",
			primary:  "http://127.0.0.1:38470/proxies.json?alive=1",
			fallback: "http://127.0.0.1:38470/proxies.json",
		},
		{
			in:       "127.0.0.1:38470",
			primary:  "http://127.0.0.1:38470/proxies.json?alive=1",
			fallback: "http://127.0.0.1:38470/proxies.json",
		},
		{
			in:       "http://127.0.0.1:38470/proxies.json?pool=pool-美国节点&alive=1",
			primary:  "http://127.0.0.1:38470/proxies.json?pool=pool-美国节点&alive=1",
			fallback: "",
		},
		{
			in:       "http://127.0.0.1:38470/proxies.txt?scheme=socks5&alive=1",
			primary:  "http://127.0.0.1:38470/proxies.txt?scheme=socks5&alive=1",
			fallback: "",
		},
	}
	for _, tc := range cases {
		p, fb, err := NormalizeSub2ProxyURL(tc.in)
		if err != nil {
			t.Fatalf("NormalizeSub2ProxyURL(%q) error: %v", tc.in, err)
		}
		if p != tc.primary || fb != tc.fallback {
			t.Fatalf("NormalizeSub2ProxyURL(%q) = (%q, %q), want (%q, %q)", tc.in, p, fb, tc.primary, tc.fallback)
		}
	}

	var fallbackHit atomic.Bool
	var unicodePoolHit atomic.Bool
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies.json":
			if r.URL.Query().Get("pool") == "pool-美国节点" {
				unicodePoolHit.Store(true)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"entries": []map[string]any{
						{
							"socks5_url": "socks5://user:pass@127.0.0.1:20001",
							"node_name":  "US-01",
							"pool_name":  "pool-美国节点",
							"group_name": "US",
							"exit_ip":    "203.0.113.10",
							"country":    "US",
							"latency_ms": 88,
							"status":     "alive",
						},
					},
				})
				return
			}
			if r.URL.Query().Get("alive") == "1" {
				// Empty alive list triggers fallback to /proxies.json.
				_ = json.NewEncoder(w).Encode(map[string]any{"entries": []any{}})
				return
			}
			fallbackHit.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"entries": []map[string]any{
					{
						"socks5_url": "", // HTTP-only binding must be skipped
						"node_name":  "HTTP-Only",
					},
					{
						"socks5_url": "socks5://alice:topsecret@127.0.0.1:20002",
						"node_name":  "JP-Tokyo-01",
						"pool_name":  "pool-jp",
						"group_name": "Japan",
						"exit_ip":    "198.51.100.22",
						"country":    "JP",
						"latency_ms": 42,
					},
					{
						// Duplicate URL should be deduplicated.
						"socks5_url": "socks5://alice:topsecret@127.0.0.1:20002",
						"node_name":  "JP-Tokyo-01-dup",
					},
				},
			})
		case "/proxies.txt":
			_, _ = io.WriteString(w, "# comment\n\nhttp://127.0.0.1:18080\nsocks5://127.0.0.1:20003\nsocks5h://127.0.0.1:20004\n")
		case "/array-strings.json":
			_, _ = io.WriteString(w, `["socks5://127.0.0.1:20005", "socks5h://127.0.0.1:20005"]`)
		case "/array-objects.json":
			_, _ = io.WriteString(w, `[{"socks5_url":"socks5://127.0.0.1:20006","node_name":"SG-01"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer feedSrv.Close()

	// Root URL triggers /proxies.json?alive=1 -> empty -> fallback /proxies.json.
	specs, err := FetchSub2ProxyPool(context.Background(), feedSrv.Client(), feedSrv.URL)
	if err != nil {
		t.Fatalf("FetchSub2ProxyPool fallback failed: %v", err)
	}
	if !fallbackHit.Load() || len(specs) != 1 {
		t.Fatalf("fallbackHit=%v len=%d, want true/1", fallbackHit.Load(), len(specs))
	}
	if specs[0].NodeName != "JP-Tokyo-01" || specs[0].ExitIP != "198.51.100.22" || specs[0].Country != "JP" || specs[0].LatencyMS != 42 {
		t.Fatalf("unexpected metadata: %+v", specs[0])
	}

	// Explicit path with Unicode query param.
	usSpecs, err := FetchSub2ProxyPool(context.Background(), feedSrv.Client(), feedSrv.URL+"/proxies.json?pool=pool-美国节点&alive=1")
	if err != nil {
		t.Fatalf("FetchSub2ProxyPool unicode pool failed: %v", err)
	}
	if !unicodePoolHit.Load() || len(usSpecs) != 1 || usSpecs[0].PoolName != "pool-美国节点" {
		t.Fatalf("unexpected unicode pool specs: %+v", usSpecs)
	}

	// Plain text feed.
	txtSpecs, err := FetchSub2ProxyPool(context.Background(), feedSrv.Client(), feedSrv.URL+"/proxies.txt?scheme=socks5&alive=1")
	if err != nil || len(txtSpecs) != 2 {
		t.Fatalf("text feed = %d, err=%v", len(txtSpecs), err)
	}

	// Array formats.
	arrStrSpecs, err := FetchSub2ProxyPool(context.Background(), feedSrv.Client(), feedSrv.URL+"/array-strings.json")
	if err != nil || len(arrStrSpecs) != 1 {
		t.Fatalf("array strings = %d, err=%v", len(arrStrSpecs), err)
	}
	arrObjSpecs, err := FetchSub2ProxyPool(context.Background(), feedSrv.Client(), feedSrv.URL+"/array-objects.json")
	if err != nil || len(arrObjSpecs) != 1 || arrObjSpecs[0].NodeName != "SG-01" {
		t.Fatalf("array objects = %+v, err=%v", arrObjSpecs, err)
	}

	// Connection refused error helper message.
	wrapped := wrapSub2ProxyFetchError("http://127.0.0.1:38470/proxies.json?alive=1", errors.New("connect: connection refused"))
	if !strings.Contains(wrapped.Error(), "HTTP Feed API") || !strings.Contains(wrapped.Error(), "sub2proxy") {
		t.Fatalf("expected helpful HTTP Feed API hint, got: %v", wrapped)
	}
}

func TestManagerRotateFailoverPerFlowAndRace(t *testing.T) {
	echoTCP := startTCPEchoServer(t)
	echoUDP := startUDPEchoServer(t)
	dnsAddr, _, _ := startMockDNSServer(t, false)

	s1 := startMockSOCKS5(t, mockSOCKS5Options{username: "u1", password: "pw1", udpBindUnspecified: true})
	s2 := startMockSOCKS5(t, mockSOCKS5Options{username: "u2", password: "pw2", udpBindUnspecified: true})
	s3 := startMockSOCKS5(t, mockSOCKS5Options{udpBindUnspecified: true})

	// 1. Disabled manager delegates directly to baseDial and returns ErrDisabled for DNS/Rotate.
	mgr := NewManager(nil, nil)
	defer mgr.Close()
	if mgr.Enabled() {
		t.Fatal("new manager should be inactive")
	}
	if _, err := mgr.Rotate(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Rotate while disabled = %v, want ErrDisabled", err)
	}
	if _, err := mgr.ExchangeDNS(context.Background(), sampleDNSQuery(1)); !errors.Is(err, ErrDisabled) {
		t.Fatalf("ExchangeDNS while disabled = %v, want ErrDisabled", err)
	}
	directConn, err := mgr.DialTCP(context.Background(), "tcp", echoTCP)
	if err != nil {
		t.Fatalf("disabled DialTCP direct fallback failed: %v", err)
	}
	_ = directConn.Close()

	// 2. Rotate always switches active proxy when len(pool) > 1 and redacts secrets in Status().
	st, err := mgr.Configure(context.Background(), Config{
		Proxies:    []string{s1.URL(), s2.URL()},
		Mode:       ModeRandom,
		DNSServers: []string{dnsAddr},
	})
	if err != nil {
		t.Fatalf("Configure static failed: %v", err)
	}
	if !st.Enabled || st.PoolSize != 2 || strings.Contains(st.ActiveProxy, "pw1") || strings.Contains(st.ActiveProxy, "pw2") {
		t.Fatalf("unexpected status or leaked secret: %+v", st)
	}
	prev := st.ActiveProxy
	for i := 0; i < 20; i++ {
		nextSt, err := mgr.Rotate(context.Background())
		if err != nil {
			t.Fatalf("Rotate #%d failed: %v", i, err)
		}
		if nextSt.ActiveProxy == prev {
			t.Fatalf("Rotate #%d did not switch proxy (stayed %q)", i, prev)
		}
		prev = nextSt.ActiveProxy
	}

	// 3. Automatic random failover when active proxy is dead.
	deadProxy := "socks5://" + deadLocalAddr(t)
	st, err = mgr.Configure(context.Background(), Config{
		Proxies:    []string{deadProxy, s3.URL()},
		Mode:       ModeRandom,
		DNSServers: []string{dnsAddr},
	})
	if err != nil {
		t.Fatalf("Configure failover pool failed: %v", err)
	}
	if st.ActiveProxy != deadProxy {
		// Force deadProxy to be active so failover is deterministically exercised.
		st, err = mgr.Rotate(context.Background())
		if err != nil {
			t.Fatalf("Rotate to deadProxy failed: %v", err)
		}
	}
	if st.ActiveProxy != deadProxy {
		t.Fatalf("expected deadProxy active before failover test, got %q", st.ActiveProxy)
	}

	conn, err := mgr.DialTCP(context.Background(), "tcp", echoTCP)
	if err != nil {
		t.Fatalf("DialTCP automatic failover failed: %v", err)
	}
	_ = conn.Close()
	if got := mgr.Status().ActiveProxy; got != s3.URL() {
		t.Fatalf("expected active proxy updated to %q after TCP failover, got %q", s3.URL(), got)
	}

	// Force deadProxy active again and test UDP + DNS failover.
	_, _ = mgr.Rotate(context.Background())
	uConn, err := mgr.DialUDP(context.Background(), "udp", echoUDP)
	if err != nil {
		t.Fatalf("DialUDP automatic failover failed: %v", err)
	}
	_ = uConn.Close()
	if got := mgr.Status().ActiveProxy; got != s3.URL() {
		t.Fatalf("expected active proxy updated to %q after UDP failover, got %q", s3.URL(), got)
	}

	_, _ = mgr.Rotate(context.Background())
	if _, err := mgr.ExchangeDNS(context.Background(), sampleDNSQuery(0x4242)); err != nil {
		t.Fatalf("ExchangeDNS automatic failover failed: %v", err)
	}
	if got := mgr.Status().ActiveProxy; got != s3.URL() {
		t.Fatalf("expected active proxy updated to %q after DNS failover, got %q", s3.URL(), got)
	}

	// 4. per-flow mode distributes connections across proxies randomly.
	s1Before := s1.tcpHits.Load()
	s2Before := s2.tcpHits.Load()
	_, err = mgr.Configure(context.Background(), Config{
		Proxies:    []string{s1.URL(), s2.URL()},
		Mode:       ModePerFlow,
		DNSServers: []string{dnsAddr},
	})
	if err != nil {
		t.Fatalf("Configure per-flow failed: %v", err)
	}
	for i := 0; i < 30; i++ {
		c, err := mgr.DialTCP(context.Background(), "tcp", echoTCP)
		if err != nil {
			t.Fatalf("per-flow DialTCP #%d: %v", i, err)
		}
		_ = c.Close()
	}
	if s1.tcpHits.Load() == s1Before || s2.tcpHits.Load() == s2Before {
		t.Fatalf("per-flow did not distribute across proxies: s1=%d s2=%d",
			s1.tcpHits.Load()-s1Before, s2.tcpHits.Load()-s2Before)
	}

	// 5. sub2proxy background refresh & active eviction handling.
	var feedPhase atomic.Int32
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		phase := feedPhase.Load()
		var entries []map[string]any
		if phase == 0 {
			entries = []map[string]any{
				{"socks5_url": s1.URL(), "node_name": "Node-1", "pool_name": "p1", "group_name": "g1", "exit_ip": "1.1.1.1", "country": "US"},
			}
		} else {
			entries = []map[string]any{
				{"socks5_url": s2.URL(), "node_name": "Node-2", "pool_name": "p2", "group_name": "g2", "exit_ip": "2.2.2.2", "country": "JP"},
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
	}))
	defer feedSrv.Close()

	mgrFeed := NewManager(nil, feedSrv.Client())
	defer mgrFeed.Close()
	st, err = mgrFeed.Configure(context.Background(), Config{
		Sub2ProxyURL:    feedSrv.URL,
		Mode:            ModeRandom,
		DNSServers:      []string{dnsAddr},
		RefreshInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Configure sub2proxy failed: %v", err)
	}
	if st.ActiveNodeName != "Node-1" || st.ActiveExitIP != "1.1.1.1" || st.ActiveCountry != "US" {
		t.Fatalf("unexpected sub2proxy metadata in Status: %+v", st)
	}

	// Evict Node-1 and confirm background refresh switches to Node-2.
	feedPhase.Store(1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgrFeed.Status().ActiveNodeName == "Node-2" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := mgrFeed.Status().ActiveNodeName; got != "Node-2" {
		t.Fatalf("expected active proxy to migrate to Node-2 after eviction, got %q", got)
	}

	// 6. Concurrency / -race stress test.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if c, err := mgr.DialTCP(context.Background(), "tcp", echoTCP); err == nil {
					_ = c.Close()
				}
				if c, err := mgr.DialUDP(context.Background(), "udp", echoUDP); err == nil {
					_ = c.Close()
				}
				_, _ = mgr.ExchangeDNS(context.Background(), sampleDNSQuery(uint16(id*100+j)))
				_ = mgr.Status()
				_ = mgr.Enabled()
				if j%3 == 0 {
					_, _ = mgr.Rotate(context.Background())
				}
			}
		}(i)
	}
	wg.Wait()

	// Disable cleanly via empty Configure.
	st, err = mgr.Configure(context.Background(), Config{})
	if err != nil || st.Enabled || mgr.Enabled() {
		t.Fatalf("expected clean disable, got status=%+v err=%v", st, err)
	}
}

func TestStatusRedactsStaticProxiesAndRestoreRetriesSub2Proxy(t *testing.T) {
	p1 := startMockSOCKS5(t, mockSOCKS5Options{})
	p2 := startMockSOCKS5(t, mockSOCKS5Options{username: "alice", password: "s3cr3t-pass"})

	mgr := NewManager(nil, nil)
	defer mgr.Close()

	st, err := mgr.Configure(context.Background(), Config{
		Proxies: []string{
			"socks5://" + p1.Addr(),
			"socks5://alice:s3cr3t-pass@" + p2.Addr(),
		},
		Mode: ModeRandom,
	})
	if err != nil {
		t.Fatalf("Configure failed: %v", err)
	}
	if len(st.Proxies) != 2 {
		t.Fatalf("expected 2 redacted proxies in Status, got %v", st.Proxies)
	}
	if st.Proxies[0] != "socks5://"+p1.Addr() || st.Proxies[1] != "socks5://***@"+p2.Addr() {
		t.Fatalf("unexpected redacted Status.Proxies: %v", st.Proxies)
	}
	for _, u := range append([]string{st.ActiveProxy}, st.Proxies...) {
		if strings.Contains(u, "s3cr3t-pass") || strings.Contains(u, "alice") {
			t.Fatalf("credentials leaked in Status URL: %q", u)
		}
	}

	// Restore with an initially failing sub2proxy feed should stay enabled and recover on background refresh.
	var ready atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			http.Error(w, "starting up", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"entries":[{"socks5_url":"socks5://` + p1.Addr() + `","node_name":"Recovered-1","exit_ip":"9.9.9.9","country":"JP"}]}`))
	}))
	defer srv.Close()

	mgrRestore := NewManager(nil, srv.Client())
	defer mgrRestore.Close()

	st, err = mgrRestore.Restore(context.Background(), Config{
		Sub2ProxyURL:    srv.URL,
		Mode:            ModeRandom,
		RefreshInterval: 30 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected Restore to return initial fetch error while feed is unavailable")
	}
	if !st.Enabled || st.LastError == "" || st.PoolSize != 0 || !mgrRestore.Enabled() {
		t.Fatalf("unexpected degraded Restore status: %+v", st)
	}
	for _, dial := range []DialFunc{mgrRestore.DialTCP, mgrRestore.DialUDP} {
		if _, err := dial(t.Context(), "unused", "unused"); !errors.Is(err, ErrNoProxy) {
			t.Fatalf("degraded dial: %v", err)
		}
	}
	if _, err := mgrRestore.ExchangeDNS(t.Context(), sampleDNSQuery(1)); !errors.Is(err, ErrNoProxy) {
		t.Fatalf("degraded DNS: %v", err)
	}

	ready.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgrRestore.Status().PoolSize != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if mgrRestore.Status().PoolSize == 0 {
		t.Fatalf("expected Restore background refresh to recover, status=%+v", mgrRestore.Status())
	}
	got := mgrRestore.Status()
	if got.ActiveNodeName != "Recovered-1" || got.LastError != "" || got.PoolSize != 1 {
		t.Fatalf("unexpected recovered status: %+v", got)
	}
}
