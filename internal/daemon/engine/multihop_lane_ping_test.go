package engine

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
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

// sharedBottleneckWANProxy simulates a single shared physical WAN link (e.g. a
// 48.5 Mbps residential downlink with one-way propagation delay) shared across
// all underlying TCP/AnyTLS connections, tracking per-connection return bytes.
type sharedBottleneckWANProxy struct {
	targetAddr string
	oneWay     time.Duration
	downBps    float64
	ln         net.Listener

	downMu     sync.Mutex
	downTxFree time.Time

	accepts         atomic.Int32
	connReturnBytes sync.Map // connIndex(int32) -> *atomic.Uint64
}

func newSharedBottleneckWANProxy(t *testing.T, targetAddr string, oneWay time.Duration, downBps float64) *sharedBottleneckWANProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &sharedBottleneckWANProxy{
		targetAddr: targetAddr,
		oneWay:     oneWay,
		downBps:    downBps,
		ln:         ln,
	}
	go p.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *sharedBottleneckWANProxy) Addr() string { return p.ln.Addr().String() }

func (p *sharedBottleneckWANProxy) activeDownloadConns(minBytes uint64) (totalConns int, carryingBulk int) {
	total := int(p.accepts.Load())
	carrying := 0
	for idx := 1; idx <= total; idx++ {
		if v, ok := p.connReturnBytes.Load(int32(idx)); ok {
			if v.(*atomic.Uint64).Load() >= minBytes {
				carrying++
			}
		}
	}
	return total, carrying
}

func (p *sharedBottleneckWANProxy) acceptLoop() {
	for {
		cConn, err := p.ln.Accept()
		if err != nil {
			return
		}
		sConn, err := net.DialTimeout("tcp4", p.targetAddr, 4*time.Second)
		if err != nil {
			_ = cConn.Close()
			continue
		}
		if tc, ok := cConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		if tc, ok := sConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		idx := p.accepts.Add(1)
		counter := new(atomic.Uint64)
		p.connReturnBytes.Store(idx, counter)
		go p.pipeHalf(sConn, cConn, false, nil)
		go p.pipeHalf(cConn, sConn, true, counter)
	}
}

func (p *sharedBottleneckWANProxy) pipeHalf(dst, src net.Conn, downstream bool, byteCounter *atomic.Uint64) {
	type delayedChunk struct {
		at   time.Time
		data []byte
	}
	ch := make(chan delayedChunk, 512)
	go func() {
		defer func() {
			if tc, ok := dst.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			} else {
				_ = dst.Close()
			}
		}()
		for item := range ch {
			if wait := time.Until(item.at); wait > 0 {
				time.Sleep(wait)
			}
			if _, err := dst.Write(item.data); err != nil {
				_ = src.Close()
				return
			}
		}
	}()

	// Small 16 KiB slices mirror NIC/BQL packet pacing so concurrent sockets
	// interleave fairly on the shared physical bottleneck instead of 1 socket
	// monopolizing the wire in multi-megabyte chunks.
	buf := make([]byte, 16<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if byteCounter != nil {
				byteCounter.Add(uint64(n))
			}
			now := time.Now()
			txEnd := now
			var sleepBackpressure time.Duration
			if downstream && p.downBps > 0 {
				ser := time.Duration(float64(n*8) / p.downBps * float64(time.Second))
				p.downMu.Lock()
				if p.downTxFree.After(now) {
					txEnd = p.downTxFree
				}
				txEnd = txEnd.Add(ser)
				p.downTxFree = txEnd
				// Tight ~20 ms NIC/BQL physical queue before pushing TCP backpressure
				// back onto the sender socket.
				if backlog := txEnd.Sub(now) - 20*time.Millisecond; backlog > 0 {
					sleepBackpressure = backlog
				}
				p.downMu.Unlock()
			}
			if sleepBackpressure > 0 {
				time.Sleep(sleepBackpressure)
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			ch <- delayedChunk{at: txEnd.Add(p.oneWay), data: cp}
		}
		if err != nil {
			close(ch)
			return
		}
	}
}

// TestTwoHopAnyTLSMultiLaneDownloadKeepsPingLow reproduces the field topology
// debian-sh (behind NAT) -> cn2rak (relay) -> ccs (exit node) with 151 ms base
// RTT and a shared 48.5 Mbps downlink bottleneck. It verifies that:
//  1. Concurrent HTTPS downloads automatically scale multiple underlying AnyTLS
//     connections on both hops AND split return download traffic across lanes;
//  2. Concurrent PingPeer("ccs") probes take the dedicated Fast Lane + relay
//     priority queue without timeouts and keep median RTT at or below 235 ms.
func TestTwoHopAnyTLSMultiLaneDownloadKeepsPingLow(t *testing.T) {
	const (
		hop1OneWay   = 68500 * time.Microsecond // 137 ms RTT sh <-> cn2rak
		hop2OneWay   = 7 * time.Millisecond     // 14 ms RTT cn2rak <-> ccs (total base RTT = 151 ms)
		downlinkBps  = 48.5 * 1e6               // 48.5 Mbps shared bottleneck
		numDownloads = 4
		perFlowBytes = 3 * mib
	)

	payload := make([]byte, perFlowBytes)
	_, _ = crand.Read(payload)

	cdnStack, err := newSimTCPStack("cdn", 1500, netip.MustParsePrefix("203.0.113.80/24"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cdnStack.Close() })

	exitUplinkStack, err := newSimTCPStack("ccs-uplink", 1500, netip.MustParsePrefix("203.0.113.1/24"))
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
	mux := http.NewServeMux()
	mux.HandleFunc("/download", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(tls.NewListener(cdnRawLn, tlsCfg)) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	stStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := stStore.CreatePreAuthKey("lane-ping-e2e", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := control.NewServer(control.Config{}, stStore)
	ctrlSrv.SetNodeFlapLimit(0, 0)
	ctrlHTTP := httptestNewServer(t, ctrlSrv.Handler())

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	tmpDir := t.TempDir()

	// Exit node ccs (198.51.100.3:41002).
	rawExitAnyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitAnyLn := wrapWANPublicListener(rawExitAnyLn, "198.51.100.3", 41002)
	exitHub := transport.NewHub()
	exitAnyDrv, err := transport.NewAnyTLSDriver(exitAnyLn, nil, nil)
	if err != nil {
		_ = rawExitAnyLn.Close()
		t.Fatal(err)
	}
	exitHub.Register(exitAnyDrv)

	// Hop 2: 1 Gbps datacenter link between cn2rak and ccs.
	hop2AnyWAN := newSharedBottleneckWANProxy(t, rawExitAnyLn.Addr().String(), hop2OneWay, 1000*1e6)

	// Relay node cn2rak (198.51.100.2:41002).
	rawRelayAnyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAnyLn := wrapWANPublicListener(rawRelayAnyLn, "198.51.100.2", 41002)
	var relayDialer net.Dialer
	relayDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		if addr != exitAnyLn.Addr().String() {
			return relayDialer.DialContext(dCtx, network, addr)
		}
		c, dErr := relayDialer.DialContext(dCtx, network, hop2AnyWAN.Addr())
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
			remote: exitAnyLn.publicAddr,
		}, nil
	}
	relayHub := transport.NewHub()
	relayAnyDrv, err := transport.NewAnyTLSDriver(relayAnyLn, relayDial, nil)
	if err != nil {
		t.Fatal(err)
	}
	relayHub.Register(relayAnyDrv)

	relayState, err := state.LoadOrCreate(filepath.Join(tmpDir, "cn2rak.json"))
	if err != nil {
		t.Fatal(err)
	}
	relayEngine, err := New(Options{
		State:      relayState,
		TUN:        tun.NewMemoryDevice("cn2rak-tun", tun.DefaultMTU),
		Hub:        relayHub,
		DisableUDP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relayEngine.Close() })
	if _, err := relayEngine.Up(ctx, UpRequest{
		ServerURL: ctrlHTTP,
		AuthKey:   pak.Key,
		Hostname:  "cn2rak",
		RelayMode: types.RelayModeOn,
		CanRelay:  true,
	}); err != nil {
		t.Fatalf("Up(cn2rak): %v", err)
	}

	exitState, err := state.LoadOrCreate(filepath.Join(tmpDir, "ccs.json"))
	if err != nil {
		t.Fatal(err)
	}
	exitEngine, err := New(Options{
		State:          exitState,
		TUN:            tun.NewMemoryDevice("ccs-tun", tun.DefaultMTU),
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
		Hostname:         "ccs",
		RelayMode:        types.RelayModeOn,
		CanRelay:         true,
		AdvertisedRoutes: defaultRoute,
	})
	if err != nil {
		t.Fatalf("Up(ccs): %v", err)
	}
	if _, err := stStore.SetApprovedRoutes(exitNM.Self.ID, defaultRoute); err != nil {
		t.Fatalf("approve exit route: %v", err)
	}

	// Hop 1: shared 48.5 Mbps WAN bottleneck between NATed client sh and cn2rak.
	hop1AnyWAN := newSharedBottleneckWANProxy(t, rawRelayAnyLn.Addr().String(), hop1OneWay, downlinkBps)
	var clientDialer net.Dialer
	clientDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		if addr != relayAnyLn.Addr().String() {
			return clientDialer.DialContext(dCtx, network, addr)
		}
		c, dErr := clientDialer.DialContext(dCtx, network, hop1AnyWAN.Addr())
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
			local:  &net.TCPAddr{IP: net.ParseIP("198.51.100.1").To4(), Port: p},
			remote: relayAnyLn.publicAddr,
		}, nil
	}

	// NATed client: nil listener so cn2rak can NEVER dial sh directly; return
	// splitting must use the inbound AnyTLS lanes initiated by sh!
	clientHub := transport.NewHub()
	clientAnyDrv, err := transport.NewAnyTLSDriver(nil, clientDial, nil)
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
	clientEngine, err := New(Options{
		State:      clientState,
		TUN:        clientTUN,
		Hub:        clientHub,
		DisableUDP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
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

	waitPeers := time.Now().Add(8 * time.Second)
	for time.Now().Before(waitPeers) {
		if len(clientEngine.Status().Peers) >= 2 && len(relayEngine.Status().Peers) >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err := clientEngine.SetExitNode("ccs"); err != nil {
		t.Fatalf("SetExitNode(ccs): %v", err)
	}
	if err := clientEngine.SetPeerTransport("cn2rak", types.ProtoAnyTLS); err != nil {
		t.Fatalf("SetPeerTransport(cn2rak, anytls): %v", err)
	}
	if err := clientEngine.SetPeerRelayPath("ccs", "cn2rak", []types.PeerRelayHopSpec{
		{Peer: "cn2rak", Protocol: types.ProtoAnyTLS},
		{Peer: "ccs", Protocol: types.ProtoAnyTLS},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath(anytls): %v", err)
	}

	var idleRTT float64
	readyDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(readyDeadline) {
		pCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		res, pErr := clientEngine.PingPeer(pCtx, "ccs")
		stop()
		if pErr == nil && res.Via == "peer-relay" {
			idleRTT = res.RTTMillis
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if idleRTT <= 0 {
		t.Fatalf("2-hop AnyTLS route did not come up; status=%+v", clientEngine.Status().Peers)
	}

	// Launch 4 concurrent HTTPS downloads saturating the 48.5 Mbps downlink while
	// sampling PingPeer("ccs") every 120 ms.
	dlDone := make(chan error, numDownloads)
	for i := range numDownloads {
		go func(worker int) {
			tr := &http.Transport{
				DialContext:         clientTUN.stack.dialTCP,
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
				DisableCompression:  true,
				ForceAttemptHTTP2:   false,
				DisableKeepAlives:   true,
				MaxIdleConnsPerHost: 1,
			}
			defer tr.CloseIdleConnections()
			cli := &http.Client{Transport: tr, Timeout: 45 * time.Second}
			resp, gErr := cli.Get("https://203.0.113.80:443/download?flow=" + strconv.Itoa(worker))
			if gErr != nil {
				dlDone <- gErr
				return
			}
			defer resp.Body.Close()
			n, rErr := io.Copy(io.Discard, resp.Body)
			if rErr != nil {
				dlDone <- rErr
				return
			}
			if n != perFlowBytes {
				dlDone <- io.ErrUnexpectedEOF
				return
			}
			dlDone <- nil
		}(i)
	}

	var loadedRTTs []float64
	finished := 0
	pingTicker := time.NewTicker(140 * time.Millisecond)
	defer pingTicker.Stop()

	// Give downloads ~350 ms (~2 RTTs) to enter bulk transfer before sampling loaded RTT.
	warmupUntil := time.Now().Add(350 * time.Millisecond)
	for finished < numDownloads {
		select {
		case dErr := <-dlDone:
			if dErr != nil {
				t.Fatalf("concurrent HTTPS download failed: %v", dErr)
			}
			finished++
		case <-pingTicker.C:
			if time.Now().Before(warmupUntil) || finished >= numDownloads {
				continue
			}
			pCtx, stop := context.WithTimeout(ctx, 2*time.Second)
			res, pErr := clientEngine.PingPeer(pCtx, "ccs")
			stop()
			if pErr != nil {
				t.Fatalf("Ping during concurrent downloads: %v", pErr)
			}
			if res.Via != "peer-relay" {
				t.Fatalf("loaded Ping left the fixed route: %s", res.Via)
			}
			loadedRTTs = append(loadedRTTs, res.RTTMillis)
		case <-ctx.Done():
			t.Fatal("timed out waiting for concurrent 2-hop downloads")
		}
	}

	hop1Total, hop1BulkConns := hop1AnyWAN.activeDownloadConns(128 << 10)
	hop2Total, hop2BulkConns := hop2AnyWAN.activeDownloadConns(128 << 10)
	t.Logf("2-hop AnyTLS 48.5 Mbps loaded summary: idleRTT=%.1fms samples=%d hop1Conns=%d(bulk=%d) hop2Conns=%d(bulk=%d)",
		idleRTT, len(loadedRTTs), hop1Total, hop1BulkConns, hop2Total, hop2BulkConns)

	if hop1Total < transport.DefaultPeerStreamLanes || hop1Total > 8 || hop1BulkConns < 2 {
		t.Fatalf("expected sh<->cn2rak to scale multiple AnyTLS lanes and split return downloads (even behind NAT), got total=%d bulk=%d",
			hop1Total, hop1BulkConns)
	}
	if hop2Total < transport.DefaultPeerStreamLanes || hop2Total > 8 || hop2BulkConns < 2 {
		t.Fatalf("expected cn2rak<->ccs to scale multiple AnyTLS lanes and split return downloads, got total=%d bulk=%d",
			hop2Total, hop2BulkConns)
	}
	if len(loadedRTTs) < 3 {
		t.Fatalf("expected at least 3 loaded Ping samples during download, got %d", len(loadedRTTs))
	}
	slices.Sort(loadedRTTs)
	medianLoaded := loadedRTTs[len(loadedRTTs)/2]
	t.Logf("loaded Ping RTT samples (ms): %v (median=%.1fms, idle=%.1fms)", loadedRTTs, medianLoaded, idleRTT)
	// Base RTT is ~151 ms + ~20 ms simulated NIC BQL queue = ~171 ms. Must stay well
	// below the pre-fix 360+ ms bufferbloat spike!
	if medianLoaded > 235.0 {
		t.Fatalf("median loaded Ping RTT spiked to %.1f ms (idle %.1f ms), expected <= 235 ms", medianLoaded, idleRTT)
	}
}
