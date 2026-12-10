package engine

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

type highLatencyBenchSample struct {
	proto          types.TransportProto
	mode           string
	ttfb           time.Duration
	first8MiB      time.Duration
	first8Mbps     float64
	next24MiB      time.Duration
	next24Mbps     float64
	segMbps        [4]float64
	outerRetrans   uint64
	innerRetrans   uint64
	wireMiB        float64
	avgRxBatchPkts float64
}

func mbpsFor(bytes int, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return (float64(bytes) * 8.0) / d.Seconds() / 1e6
}

// TestHighLatencyExitABBenchmark runs a repeatable 157ms RTT exit download
// benchmark comparing direct TCP and AnyTLS across alternating rounds for
// brand-new HTTPS connections (8 MiB), continuous downloads (32 MiB), reused
// HTTPS connections (3x 8 MiB), and concurrent new connections (4x 8 MiB).
//
// Run with:
//
//	ACKTIER_HIGH_LATENCY_BENCH=1 go test -v -count=1 -run TestHighLatencyExitABBenchmark ./internal/daemon/engine
func TestHighLatencyExitABBenchmark(t *testing.T) {
	if os.Getenv("ACKTIER_HIGH_LATENCY_BENCH") == "" {
		t.Skip("set ACKTIER_HIGH_LATENCY_BENCH=1 to run the 157ms alternating TCP vs AnyTLS exit benchmark")
	}

	rounds := 3
	if raw := os.Getenv("ACKTIER_BENCH_ROUNDS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 {
			rounds = v
		}
	}
	lossRate := 0.0005 // 0.05% outer segment loss (~1-2 outer retransmits per 8-32 MiB burst, matching field baseline)
	if raw := os.Getenv("ACKTIER_BENCH_LOSS"); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= 0 {
			lossRate = v
		}
	}
	linkMbps := 100.0
	if raw := os.Getenv("ACKTIER_BENCH_MBPS"); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v > 0 {
			linkMbps = v
		}
	}
	wanOneWay := 78500 * time.Microsecond // 157 ms RTT between debian-sh and cn2rak
	if raw := os.Getenv("ACKTIER_WAN_MS"); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= 0 {
			wanOneWay = time.Duration(v * 500 * float64(time.Microsecond))
		}
	}
	twoHop := os.Getenv("ACKTIER_BENCH_TWO_HOP") == "1"
	hop2OneWay := 7 * time.Millisecond // 14 ms RTT between cn2rak and ccs
	if twoHop && os.Getenv("ACKTIER_WAN_MS") == "" {
		wanOneWay = 68500 * time.Microsecond // 137 ms hop1 + 14 ms hop2 = 151 ms total RTT
	}
	wanBps := linkMbps * 1e6

	// 1. Incompressible 32 MiB payload + TLS 1.3 HTTPS CDN server on 203.0.113.80:443.
	payload32M := make([]byte, 32*mib)
	_, _ = crand.Read(payload32M)

	cdnStack, err := newSimTCPStack("cdn", 1500, netip.MustParsePrefix("203.0.113.80/24"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cdnStack.Close() })

	exitUplinkStack, err := newSimTCPStack("cn2rak-uplink", 1500, netip.MustParsePrefix("203.0.113.1/24"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exitUplinkStack.Close() })

	cdnRawLn, err := cdnStack.listenTCP(443)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := transport.GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	tlsCfg.MaxVersion = tls.VersionTLS13
	cdnTLSLn := tls.NewListener(cdnRawLn, tlsCfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		size := 8 * mib
		if q := r.URL.Query().Get("bytes"); q != "" {
			if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= len(payload32M) {
				size = n
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload32M[:size])
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(cdnTLSLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	// 2. Ephemeral coordinator.
	stStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := stStore.CreatePreAuthKey("high-lat-bench", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := control.NewServer(control.Config{}, stStore)
	ctrlSrv.SetNodeFlapLimit(0, 0)
	ctrlHTTP := httptestNewServer(t, ctrlSrv.Handler())

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	tmpDir := t.TempDir()

	// 3. Exit node (cn2rak in 1-hop mode, or ccs behind relay cn2rak in 2-hop mode).
	var (
		relayTCPLn  *wanPublicListener
		relayAnyLn  *wanPublicListener
		hop2TCPWAN  *wanStreamProxy
		hop2AnyWAN  *wanStreamProxy
		relayEngine *Engine
		targetName  = "cn2rak"
	)

	exitHub := transport.NewHub()
	rawExitTCPLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawExitAnyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = rawExitTCPLn.Close()
		t.Fatal(err)
	}
	exitPublicIPStr := "198.51.100.2"
	if twoHop {
		exitPublicIPStr = "198.51.100.3"
		targetName = "ccs"
	}
	exitTCPLn := wrapWANPublicListener(rawExitTCPLn, exitPublicIPStr, 41001)
	exitAnyLn := wrapWANPublicListener(rawExitAnyLn, exitPublicIPStr, 41002)
	exitHub.Register(transport.NewTCPDriver(exitTCPLn, nil, nil))
	exitAnyDrv, err := transport.NewAnyTLSDriver(exitAnyLn, nil, nil)
	if err != nil {
		_ = rawExitTCPLn.Close()
		_ = rawExitAnyLn.Close()
		t.Fatal(err)
	}
	exitHub.Register(exitAnyDrv)

	hop1TargetTCP := rawExitTCPLn.Addr().String()
	hop1TargetAny := rawExitAnyLn.Addr().String()
	if twoHop {
		hop2TCPWAN = newWANStreamProxy(t, rawExitTCPLn.Addr().String(), hop2OneWay, 1000*1e6) // 1 Gbps US-West hop
		hop2AnyWAN = newWANStreamProxy(t, rawExitAnyLn.Addr().String(), hop2OneWay, 1000*1e6)

		rawRelayTCPLn, rErr := net.Listen("tcp4", "127.0.0.1:0")
		if rErr != nil {
			t.Fatal(rErr)
		}
		rawRelayAnyLn, rErr := net.Listen("tcp4", "127.0.0.1:0")
		if rErr != nil {
			_ = rawRelayTCPLn.Close()
			t.Fatal(rErr)
		}
		relayTCPLn = wrapWANPublicListener(rawRelayTCPLn, "198.51.100.2", 41001)
		relayAnyLn = wrapWANPublicListener(rawRelayAnyLn, "198.51.100.2", 41002)
		var relayBaseDial net.Dialer
		relayDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
			var pAddr string
			var rem *net.TCPAddr
			switch addr {
			case exitTCPLn.Addr().String():
				pAddr, rem = hop2TCPWAN.Addr(), exitTCPLn.publicAddr
			case exitAnyLn.Addr().String():
				pAddr, rem = hop2AnyWAN.Addr(), exitAnyLn.publicAddr
			default:
				return relayBaseDial.DialContext(dCtx, network, addr)
			}
			c, dErr := relayBaseDial.DialContext(dCtx, network, pAddr)
			if dErr != nil {
				return nil, dErr
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			_, portStr, _ := net.SplitHostPort(c.LocalAddr().String())
			p, _ := strconv.Atoi(portStr)
			return &wanPublicConn{
				Conn:   c,
				local:  &net.TCPAddr{IP: net.ParseIP("198.51.100.2").To4(), Port: p},
				remote: rem,
			}, nil
		}
		relayHub := transport.NewHub()
		relayHub.Register(transport.NewTCPDriver(relayTCPLn, relayDial, nil))
		relayAnyDrv, rErr := transport.NewAnyTLSDriver(relayAnyLn, relayDial, nil)
		if rErr != nil {
			t.Fatal(rErr)
		}
		relayHub.Register(relayAnyDrv)

		relayState, rErr := state.LoadOrCreate(filepath.Join(tmpDir, "cn2rak-relay.json"))
		if rErr != nil {
			t.Fatal(rErr)
		}
		relayEngine, rErr = New(Options{
			State:      relayState,
			TUN:        tun.NewMemoryDevice("cn2rak-relay-tun", tun.DefaultMTU),
			Hub:        relayHub,
			DisableUDP: true,
		})
		if rErr != nil {
			t.Fatal(rErr)
		}
		t.Cleanup(func() { _ = relayEngine.Close() })
		if _, rErr := relayEngine.Up(ctx, UpRequest{
			ServerURL: ctrlHTTP,
			AuthKey:   pak.Key,
			Hostname:  "cn2rak",
			RelayMode: types.RelayModeOn,
			CanRelay:  true,
		}); rErr != nil {
			t.Fatalf("Up(cn2rak relay): %v", rErr)
		}
		hop1TargetTCP = rawRelayTCPLn.Addr().String()
		hop1TargetAny = rawRelayAnyLn.Addr().String()
	}

	tcpWAN := newWANStreamProxy(t, hop1TargetTCP, wanOneWay, wanBps)
	anyWAN := newWANStreamProxy(t, hop1TargetAny, wanOneWay, wanBps)

	exitState, err := state.LoadOrCreate(filepath.Join(tmpDir, targetName+".json"))
	if err != nil {
		t.Fatal(err)
	}
	exitEngine, err := New(Options{
		State:          exitState,
		TUN:            tun.NewMemoryDevice(targetName+"-tun", tun.DefaultMTU),
		Hub:            exitHub,
		GatewayTCPDial: exitUplinkStack.dialTCP,
		DisableUDP:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exitEngine.Close() })

	kf, stopKF := newSimKernelForwarder(tun.DefaultMTU, cdnStack, exitUplinkStack, nil, exitEngine.sendPlainPacketBatchToOverlay)
	t.Cleanup(stopKF)
	exitEngine.kernelGateway = kf
	exitEngine.forwardingMode = kernelforward.ModeKernel

	defaultRoute := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	exitNM, err := exitEngine.Up(ctx, UpRequest{
		ServerURL:        ctrlHTTP,
		AuthKey:          pak.Key,
		Hostname:         targetName,
		RelayMode:        types.RelayModeOn,
		CanRelay:         true,
		AdvertisedRoutes: defaultRoute,
	})
	if err != nil {
		t.Fatalf("Up(%s): %v", targetName, err)
	}
	if _, err := stStore.SetApprovedRoutes(exitNM.Self.ID, defaultRoute); err != nil {
		t.Fatalf("approve exit route: %v", err)
	}

	// 4. Client node debian-sh dialing hop 1 exclusively through the high-latency WAN proxies.
	hop1PublicTCPLn := exitTCPLn
	hop1PublicAnyLn := exitAnyLn
	if twoHop {
		hop1PublicTCPLn = relayTCPLn
		hop1PublicAnyLn = relayAnyLn
	}
	var baseDialer net.Dialer
	wanDial := func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		var proxyAddr string
		var remote *net.TCPAddr
		switch addr {
		case hop1PublicTCPLn.Addr().String():
			proxyAddr = tcpWAN.Addr()
			remote = hop1PublicTCPLn.publicAddr
		case hop1PublicAnyLn.Addr().String():
			proxyAddr = anyWAN.Addr()
			remote = hop1PublicAnyLn.publicAddr
		default:
			return baseDialer.DialContext(dialCtx, network, addr)
		}
		c, err := baseDialer.DialContext(dialCtx, network, proxyAddr)
		if err != nil {
			return nil, err
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		_, portStr, _ := net.SplitHostPort(c.LocalAddr().String())
		p, _ := strconv.Atoi(portStr)
		return &wanPublicConn{
			Conn:   c,
			local:  &net.TCPAddr{IP: net.ParseIP("198.51.100.1").To4(), Port: p},
			remote: remote,
		}, nil
	}
	clientHub := transport.NewHub()
	clientHub.Register(transport.NewTCPDriver(nil, wanDial, nil))
	clientAnyDrv, err := transport.NewAnyTLSDriver(nil, wanDial, nil)
	if err != nil {
		t.Fatal(err)
	}
	clientHub.Register(clientAnyDrv)

	clientTUN, err := newSimClientTUN(tun.DefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientTUN.Close() })

	clientState, err := state.LoadOrCreate(filepath.Join(tmpDir, "debian-sh.json"))
	if err != nil {
		t.Fatal(err)
	}
	useExitTCPProxy := os.Getenv("ACKTIER_BENCH_EXIT_TCP_PROXY") == "1"
	clientEngine, err := New(Options{
		State:        clientState,
		TUN:          clientTUN,
		Hub:          clientHub,
		DisableUDP:   true,
		ExitTCPProxy: useExitTCPProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Enable the same async batch TUN writer pipeline used by Linux *linuxTUN.
	clientEngine.tunWriteCh = make(chan *tunWriteBatch, pipelineQueueDepth)
	clientEngine.tunWriteDone = make(chan struct{})
	go clientEngine.tunWriteLoop(clientTUN)
	t.Cleanup(func() { _ = clientEngine.Close() })

	if _, err := clientEngine.Up(ctx, UpRequest{
		ServerURL: ctrlHTTP,
		AuthKey:   pak.Key,
		Hostname:  "debian-sh",
	}); err != nil {
		t.Fatalf("Up(debian-sh): %v", err)
	}
	if twoHop {
		waitPeers := time.Now().Add(8 * time.Second)
		for time.Now().Before(waitPeers) {
			if len(clientEngine.Status().Peers) >= 2 && len(relayEngine.Status().Peers) >= 2 {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
	if err := clientEngine.SetExitNode(targetName); err != nil {
		t.Fatalf("SetExitNode(%s): %v", targetName, err)
	}

	switchProto := func(proto types.TransportProto) {
		t.Helper()
		wantPath := "direct-" + string(proto)
		if twoHop {
			if err := clientEngine.SetPeerTransport("cn2rak", proto); err != nil {
				t.Fatalf("SetPeerTransport(cn2rak, %s): %v", proto, err)
			}
			if err := clientEngine.SetPeerRelayPath("ccs", "cn2rak", []types.PeerRelayHopSpec{
				{Peer: "cn2rak", Protocol: proto},
				{Peer: "ccs", Protocol: proto},
			}); err != nil {
				t.Fatalf("SetPeerRelayPath(%s): %v", proto, err)
			}
			wantPath = "peer-relay"
		} else {
			if err := clientEngine.SetPeerTransport("cn2rak", proto); err != nil {
				t.Fatalf("SetPeerTransport(%s): %v", proto, err)
			}
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			pingCtx, stop := context.WithTimeout(ctx, 2*time.Second)
			res, err := clientEngine.PingPeer(pingCtx, targetName)
			stop()
			if err == nil && res.Via == wantPath {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s to %s; status=%+v", wantPath, targetName, clientEngine.Status().Peers)
	}

	newHTTPSClient := func() (*http.Client, func()) {
		tr := &http.Transport{
			DialContext:        clientTUN.stack.dialTCP,
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
			MaxIdleConnsPerHost: 8,
		}
		cli := &http.Client{Transport: tr, Timeout: 60 * time.Second}
		return cli, tr.CloseIdleConnections
	}

	measureDownload := func(cli *http.Client, totalBytes int) (ttfb, first8, next24 time.Duration, segMbps [4]float64) {
		t.Helper()
		reqURL := (&url.URL{
			Scheme:   "https",
			Host:     "203.0.113.80:443",
			Path:     "/download",
			RawQuery: "bytes=" + strconv.Itoa(totalBytes),
		}).String()
		start := time.Now()
		resp, err := cli.Get(reqURL)
		if err != nil {
			t.Fatalf("GET %s: %v", reqURL, err)
		}
		defer resp.Body.Close()

		buf := make([]byte, 64<<10)
		readTotal := 0
		segIndex := 0
		segStart := start
		var t8 time.Time
		for readTotal < totalBytes {
			n, rErr := resp.Body.Read(buf)
			now := time.Now()
			if n > 0 {
				if readTotal == 0 {
					ttfb = now.Sub(start)
				}
				prev := readTotal
				readTotal += n
				for segIndex < 4 && prev < (segIndex+1)*8*mib && readTotal >= (segIndex+1)*8*mib {
					segDur := now.Sub(segStart)
					segMbps[segIndex] = mbpsFor(8*mib, segDur)
					if segIndex == 0 {
						first8 = now.Sub(start)
						t8 = now
					}
					segStart = now
					segIndex++
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				t.Fatalf("read body (%d/%d): %v", readTotal, totalBytes, rErr)
			}
		}
		if readTotal != totalBytes {
			t.Fatalf("short download: got %d want %d", readTotal, totalBytes)
		}
		if totalBytes > 8*mib && !t8.IsZero() {
			next24 = time.Since(t8)
		}
		return ttfb, first8, next24, segMbps
	}

	runTrial := func(proto types.TransportProto, seed uint64, mode string) highLatencyBenchSample {
		switchProto(proto)
		tcpWAN.reseed(lossRate, seed)
		anyWAN.reseed(lossRate, seed)

		innerBefore := clientTUN.stack.retransmits() + cdnStack.retransmits()
		bBefore := clientTUN.rxBatches.Load()
		pBefore := clientTUN.rxPackets.Load()

		var s highLatencyBenchSample
		s.proto = proto
		s.mode = mode

		switch mode {
		case "new-8MiB":
			cli, cleanup := newHTTPSClient()
			ttfb, first8, _, segs := measureDownload(cli, 8*mib)
			cleanup()
			s.ttfb = ttfb
			s.first8MiB = first8
			s.first8Mbps = mbpsFor(8*mib, first8)
			s.segMbps = segs
		case "continuous-32MiB":
			cli, cleanup := newHTTPSClient()
			ttfb, first8, next24, segs := measureDownload(cli, 32*mib)
			cleanup()
			s.ttfb = ttfb
			s.first8MiB = first8
			s.first8Mbps = mbpsFor(8*mib, first8)
			s.next24MiB = next24
			s.next24Mbps = mbpsFor(24*mib, next24)
			s.segMbps = segs
		case "reused-3x8MiB":
			cli, cleanup := newHTTPSClient()
			_, firstNew, _, _ := measureDownload(cli, 8*mib)
			ttfb2, reuse1, _, _ := measureDownload(cli, 8*mib)
			_, reuse2, _, _ := measureDownload(cli, 8*mib)
			cleanup()
			s.ttfb = ttfb2
			s.first8MiB = firstNew
			s.first8Mbps = mbpsFor(8*mib, firstNew)
			s.next24MiB = reuse1 + reuse2
			s.next24Mbps = mbpsFor(16*mib, reuse1+reuse2)
			s.segMbps = [4]float64{mbpsFor(8*mib, firstNew), mbpsFor(8*mib, reuse1), mbpsFor(8*mib, reuse2), 0}
		case "concurrent-4x8MiB":
			const workers = 4
			var wg sync.WaitGroup
			var ttfbs [workers]time.Duration
			var durs [workers]time.Duration
			wallStart := time.Now()
			for i := range workers {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					cli, cleanup := newHTTPSClient()
					defer cleanup()
					ttfb, d, _, _ := measureDownload(cli, 8*mib)
					ttfbs[idx] = ttfb
					durs[idx] = d
				}(i)
			}
			wg.Wait()
			wallDur := time.Since(wallStart)
			var sumTTFB time.Duration
			for i := range workers {
				sumTTFB += ttfbs[i]
				s.segMbps[i] = mbpsFor(8*mib, durs[i])
			}
			s.ttfb = sumTTFB / workers
			s.first8MiB = wallDur
			s.first8Mbps = mbpsFor(workers*8*mib, wallDur)
		case "bulk32M+new8M":
			var wg sync.WaitGroup
			var bulkDur time.Duration
			wg.Add(1)
			go func() {
				defer wg.Done()
				cli, cleanup := newHTTPSClient()
				defer cleanup()
				_, first8, next24, _ := measureDownload(cli, 32*mib)
				bulkDur = first8 + next24
			}()
			// Let the 32 MiB download get underway before opening a brand-new 8 MiB connection.
			time.Sleep(350 * time.Millisecond)
			cliNew, cleanupNew := newHTTPSClient()
			ttfbNew, durNew, _, _ := measureDownload(cliNew, 8*mib)
			cleanupNew()
			wg.Wait()
			s.ttfb = ttfbNew
			s.first8MiB = durNew
			s.first8Mbps = mbpsFor(8*mib, durNew)
			s.next24MiB = bulkDur
			s.next24Mbps = mbpsFor(32*mib, bulkDur)
			s.segMbps = [4]float64{s.first8Mbps, s.next24Mbps, 0, 0}
		}

		if proto == types.ProtoTCP {
			s.outerRetrans = tcpWAN.outerRetrans.Load()
			s.wireMiB = float64(tcpWAN.wireBytes.Load()) / float64(mib)
		} else {
			s.outerRetrans = anyWAN.outerRetrans.Load()
			s.wireMiB = float64(anyWAN.wireBytes.Load()) / float64(mib)
		}
		s.innerRetrans = (clientTUN.stack.retransmits() + cdnStack.retransmits()) - innerBefore
		batches := clientTUN.rxBatches.Load() - bBefore
		pkts := clientTUN.rxPackets.Load() - pBefore
		if batches > 0 {
			s.avgRxBatchPkts = float64(pkts) / float64(batches)
		}
		return s
	}

	modes := []string{"new-8MiB", "continuous-32MiB", "reused-3x8MiB", "concurrent-4x8MiB", "bulk32M+new8M"}
	if raw := os.Getenv("ACKTIER_BENCH_MODES"); raw != "" {
		modes = strings.Split(raw, ",")
	}
	var samples []highLatencyBenchSample
	t.Logf("=== 157ms RTT High-Latency Exit Benchmark (exitTCPProxy=%v, WAN=%.1f Mbps, loss=%.3f%%, rounds=%d) ===", useExitTCPProxy, linkMbps, lossRate*100, rounds)
	for r := 0; r < rounds; r++ {
		order := []types.TransportProto{types.ProtoTCP, types.ProtoAnyTLS}
		if r%2 == 1 {
			order = []types.TransportProto{types.ProtoAnyTLS, types.ProtoTCP}
		}
		for _, mode := range modes {
			seed := uint64(1000 + r*17)
			for _, proto := range order {
				sample := runTrial(proto, seed, mode)
				samples = append(samples, sample)
				t.Logf("[round %d] %-7s %-17s | TTFB=%6.1fms | 1st/agg=%5.2f Mbps (%4.2fs) | tail=%5.2f Mbps | segs=[%.1f, %.1f, %.1f, %.1f] | retrans(outer=%d, inner=%d) | wire=%.2fMiB | avgRxBatch=%.2f",
					r+1, sample.proto, sample.mode,
					float64(sample.ttfb.Microseconds())/1000.0,
					sample.first8Mbps, sample.first8MiB.Seconds(),
					sample.next24Mbps,
					sample.segMbps[0], sample.segMbps[1], sample.segMbps[2], sample.segMbps[3],
					sample.outerRetrans, sample.innerRetrans,
					sample.wireMiB, sample.avgRxBatchPkts,
				)
			}
		}
	}

	for _, mode := range modes {
		for _, proto := range []types.TransportProto{types.ProtoTCP, types.ProtoAnyTLS} {
			var n float64
			var sumTTFB, sumFirst, sumTail, sumBatch, sumWire float64
			var sumOuterR, sumInnerR uint64
			for _, s := range samples {
				if s.mode == mode && s.proto == proto {
					n++
					sumTTFB += float64(s.ttfb.Microseconds()) / 1000.0
					sumFirst += s.first8Mbps
					sumTail += s.next24Mbps
					sumBatch += s.avgRxBatchPkts
					sumWire += s.wireMiB
					sumOuterR += s.outerRetrans
					sumInnerR += s.innerRetrans
				}
			}
			if n > 0 {
				t.Logf("[MEAN] %-7s %-17s | TTFB=%6.1fms | 1st/agg=%5.2f Mbps | tail=%5.2f Mbps | totalRetrans(outer=%d, inner=%d) | wire=%.2fMiB | avgRxBatch=%.2f",
					proto, mode, sumTTFB/n, sumFirst/n, sumTail/n, sumOuterR, sumInnerR, sumWire/n, sumBatch/n)
			}
		}
	}
}
