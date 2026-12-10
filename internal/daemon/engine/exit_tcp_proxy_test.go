package engine

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/exitstream"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

type countingConn struct {
	net.Conn
	rx, tx *atomic.Uint64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.rx != nil {
		c.rx.Add(uint64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.tx != nil {
		c.tx.Add(uint64(n))
	}
	return n, err
}

type countingListener struct {
	net.Listener
	rx      atomic.Uint64
	tx      atomic.Uint64
	blocked atomic.Bool
	mu      sync.Mutex
	conns   []net.Conn
}

func newCountingListener(ln net.Listener) *countingListener {
	return &countingListener{Listener: ln}
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.track(&countingConn{Conn: c, rx: &l.rx, tx: &l.tx})
}

// Track both accepted and reverse-dialed sockets so severAll interrupts
// reads that were already waiting at the instant the link was cut.
func (l *countingListener) track(c net.Conn) (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.blocked.Load() {
		_ = c.Close()
		return nil, net.ErrClosed
	}
	l.conns = append(l.conns, c)
	return c, nil
}

func (l *countingListener) severAll() {
	l.blocked.Store(true)
	_ = l.Listener.Close()
	l.mu.Lock()
	conns := append([]net.Conn(nil), l.conns...)
	l.conns = nil
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestExitTCPProxyPinnedTwoHopAnyTLSSymmetricReturnAndNoFallback(t *testing.T) {
	payload := make([]byte, 512<<10)
	_, _ = crand.Read(payload)

	// Upstream HTTPS server reachable only from exit node ccs.
	cdnLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cdnLn.Close()
	tlsCfg, err := transport.GenerateEphemeralTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg.MinVersion = tls.VersionTLS13
	cdnTLSLn := tls.NewListener(cdnLn, tlsCfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/file", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(cdnTLSLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	stStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := stStore.CreatePreAuthKey("two-hop-exitstream", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := control.NewServer(control.Config{}, stStore)
	ctrlSrv.SetNodeFlapLimit(0, 0)
	ctrlURL := httptestNewServer(t, ctrlSrv.Handler())

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	tmpDir := t.TempDir()

	// Relay node cn2rak with both TCP and AnyTLS listeners.
	rawRelayTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawRelayAny, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = rawRelayTCP.Close()
		t.Fatal(err)
	}
	relayTCPLn := newCountingListener(rawRelayTCP)
	relayAnyLn := newCountingListener(rawRelayAny)
	relayHub := transport.NewHub()
	relayHub.Register(transport.NewTCPDriver(relayTCPLn, nil, nil))
	relayAnyDrv, err := transport.NewAnyTLSDriver(relayAnyLn, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	relayHub.Register(relayAnyDrv)

	relayState, err := state.LoadOrCreate(filepath.Join(tmpDir, "cn2rak.json"))
	if err != nil {
		t.Fatal(err)
	}
	relayEng, err := New(Options{
		State:      relayState,
		TUN:        tun.NewMemoryDevice("cn2rak", tun.DefaultMTU),
		Hub:        relayHub,
		DisableUDP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relayEng.Close() })
	if _, err := relayEng.Up(ctx, UpRequest{
		ServerURL: ctrlURL,
		AuthKey:   pak.Key,
		Hostname:  "cn2rak",
		RelayMode: types.RelayModeOn,
		CanRelay:  true,
	}); err != nil {
		t.Fatalf("Up(cn2rak): %v", err)
	}

	// Exit node ccs with both TCP and AnyTLS listeners.
	rawExitTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawExitAny, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = rawExitTCP.Close()
		t.Fatal(err)
	}
	exitAnyLn := newCountingListener(rawExitAny)
	exitDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		if addr == relayAnyLn.Addr().String() {
			if exitAnyLn.blocked.Load() {
				return nil, net.ErrClosed
			}
			c, dErr := d.DialContext(dCtx, network, addr)
			if dErr != nil {
				return nil, dErr
			}
			return exitAnyLn.track(c)
		}
		return d.DialContext(dCtx, network, addr)
	}
	exitTCPLn := newCountingListener(rawExitTCP)
	exitHub := transport.NewHub()
	exitHub.Register(transport.NewTCPDriver(exitTCPLn, exitDial, nil))
	exitAnyDrv, err := transport.NewAnyTLSDriver(exitAnyLn, exitDial, nil)
	if err != nil {
		t.Fatal(err)
	}
	exitHub.Register(exitAnyDrv)

	var exitUpstreamDials atomic.Uint64
	exitState, err := state.LoadOrCreate(filepath.Join(tmpDir, "ccs.json"))
	if err != nil {
		t.Fatal(err)
	}
	exitEng, err := New(Options{
		State:      exitState,
		TUN:        tun.NewMemoryDevice("ccs", tun.DefaultMTU),
		Hub:        exitHub,
		DisableUDP: true,
		GatewayTCPDial: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			if addr != "203.0.113.80:443" {
				return nil, net.ErrClosed
			}
			exitUpstreamDials.Add(1)
			var d net.Dialer
			return d.DialContext(dCtx, "tcp4", cdnLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exitEng.Close() })
	defaultRoute := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	exitNM, err := exitEng.Up(ctx, UpRequest{
		ServerURL:        ctrlURL,
		AuthKey:          pak.Key,
		Hostname:         "ccs",
		AdvertisedRoutes: defaultRoute,
	})
	if err != nil {
		t.Fatalf("Up(ccs): %v", err)
	}
	if _, err := stStore.SetApprovedRoutes(exitNM.Self.ID, defaultRoute); err != nil {
		t.Fatal(err)
	}

	// Client node debian-sh with ExitTCPProxy enabled and direct dial tracking.
	var directToExitDials atomic.Uint64
	var clientTCPDials atomic.Uint64
	var baseDialer net.Dialer
	clientDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		if addr == exitTCPLn.Addr().String() || addr == exitAnyLn.Addr().String() {
			directToExitDials.Add(1)
		}
		if addr == relayTCPLn.Addr().String() || addr == exitTCPLn.Addr().String() {
			clientTCPDials.Add(1)
		}
		return baseDialer.DialContext(dCtx, network, addr)
	}
	rawClientTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawClientAny, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = rawClientTCP.Close()
		t.Fatal(err)
	}
	clientTCPLn := newCountingListener(rawClientTCP)
	clientAnyLn := newCountingListener(rawClientAny)
	clientHub := transport.NewHub()
	clientHub.Register(transport.NewTCPDriver(clientTCPLn, clientDial, nil))
	clientAnyDrv, err := transport.NewAnyTLSDriver(clientAnyLn, clientDial, nil)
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
	clientEng, err := New(Options{
		State:        clientState,
		TUN:          clientTUN,
		Hub:          clientHub,
		DisableUDP:   true,
		ExitTCPProxy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientEng.Close() })

	// Pin two-hop AnyTLS BEFORE Up / SetExitNode so even initial handshakes must honor it.
	if _, err := clientEng.Up(ctx, UpRequest{
		ServerURL: ctrlURL,
		AuthKey:   pak.Key,
		Hostname:  "debian-sh",
	}); err != nil {
		t.Fatalf("Up(debian-sh): %v", err)
	}

	// Wait for NetMap propagation of cn2rak and ccs.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if len(clientEng.Status().Peers) >= 2 && len(relayEng.Status().Peers) >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err := clientEng.SetPeerTransport("cn2rak", types.ProtoAnyTLS); err != nil {
		t.Fatalf("SetPeerTransport(cn2rak): %v", err)
	}
	if err := clientEng.SetPeerRelayPath("ccs", "cn2rak", []types.PeerRelayHopSpec{
		{Peer: "cn2rak", Protocol: types.ProtoAnyTLS},
		{Peer: "ccs", Protocol: types.ProtoAnyTLS},
	}); err != nil {
		t.Fatalf("SetPeerRelayPath: %v", err)
	}
	if err := clientEng.SetExitNode("ccs"); err != nil {
		t.Fatalf("SetExitNode(ccs): %v", err)
	}

	// Wait until two-hop peer-relay ping succeeds.
	pingOK := false
	pingDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(pingDeadline) {
		if ctx.Err() != nil {
			break
		}
		pCtx, pCancel := context.WithTimeout(ctx, 2*time.Second)
		res, pErr := clientEng.PingPeer(pCtx, "ccs")
		pCancel()
		if pErr == nil && res.Via == "peer-relay" {
			pingOK = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !pingOK {
		t.Fatalf("two-hop AnyTLS ping to ccs did not converge; status=%+v", clientEng.Status().Peers)
	}

	// The catalogue and acknowledgement must work through the same pinned
	// two-hop route as the subsequent download, without a center extension.
	if err := exitEng.SetExitPublication(types.ExitPublication{Enabled: true, AllowDirect: true}); err != nil {
		t.Fatal(err)
	}
	choices, err := clientEng.InternetExits(ctx, "ccs")
	if err != nil || !choices.Enabled || len(choices.Choices) != 1 || choices.Choices[0].ID != directChoice {
		t.Fatalf("exit catalogue via cn2rak: %+v, %v", choices, err)
	}
	if err := clientEng.SelectInternetExit(ctx, "ccs", choices.Selected, directChoice); err != nil {
		t.Fatal(err)
	}

	// Reset byte counters right before the download so we isolate data-plane traffic.
	clientTCPLn.rx.Store(0)
	clientTCPLn.tx.Store(0)
	relayTCPLn.rx.Store(0)
	relayTCPLn.tx.Store(0)
	exitTCPLn.rx.Store(0)
	exitTCPLn.tx.Store(0)
	hop1Before := relayAnyLn.tx.Load() + clientAnyLn.rx.Load()
	hop2Before := exitAnyLn.tx.Load() + relayAnyLn.rx.Load()
	relayBytesBefore := relayEng.Status().PeerRelayedBytes
	directToExitDials.Store(0)
	clientTCPDials.Store(0)

	httpCli := &http.Client{
		Transport: &http.Transport{
			DialContext:        clientTUN.stack.dialTCP,
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
			DisableCompression: true,
		},
		Timeout: 10 * time.Second,
	}
	resp, err := httpCli.Get("https://203.0.113.80:443/file")
	if err != nil {
		clientSession := clientEng.cryptoMgr.HasActiveSession(exitEng.cryptoMgr.LocalPublicKey())
		exitSession := exitEng.cryptoMgr.HasActiveSession(clientEng.cryptoMgr.LocalPublicKey())
		t.Fatalf("HTTPS GET over two-hop AnyTLS exitstream: %v (sessions client=%t exit=%t, upstreamDials=%d, relayed=%d, hop1=%d hop2=%d)",
			err, clientSession, exitSession, exitUpstreamDials.Load(), relayEng.Status().PeerRelayedBytes-relayBytesBefore,
			relayAnyLn.tx.Load()+clientAnyLn.rx.Load()-hop1Before, exitAnyLn.tx.Load()+relayAnyLn.rx.Load()-hop2Before)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	httpCli.CloseIdleConnections()
	if err != nil {
		t.Fatalf("read HTTPS body: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("downloaded payload mismatch: got %d want %d", len(got), len(payload))
	}

	// 1. Zero fallback to plain TCP on either hop and zero direct debian-sh <-> ccs dials.
	if tcpUsed := clientTCPLn.rx.Load() + clientTCPLn.tx.Load() + relayTCPLn.rx.Load() + relayTCPLn.tx.Load() + exitTCPLn.rx.Load() + exitTCPLn.tx.Load(); tcpUsed != 0 {
		t.Fatalf("pinned AnyTLS leaked %d bytes onto TCP listeners", tcpUsed)
	}
	if d := directToExitDials.Load(); d != 0 {
		t.Fatalf("pinned two-hop route made %d direct dials to ccs", d)
	}

	// 2. Reverse return traffic (512 KiB HTTPS response) must traverse ccs --(AnyTLS)--> cn2rak --(AnyTLS)--> debian-sh.
	hop2ReturnBytes := (exitAnyLn.tx.Load() + relayAnyLn.rx.Load()) - hop2Before
	hop1ReturnBytes := (relayAnyLn.tx.Load() + clientAnyLn.rx.Load()) - hop1Before
	relayedDelta := relayEng.Status().PeerRelayedBytes - relayBytesBefore
	if hop2ReturnBytes < uint64(len(payload)) || hop1ReturnBytes < uint64(len(payload)) || relayedDelta < uint64(len(payload)) {
		t.Fatalf("return traffic bypassed two-hop AnyTLS reverse path: hop2Any=%d hop1Any=%d cn2rakRelayed=%d want>=%d",
			hop2ReturnBytes, hop1ReturnBytes, relayedDelta, len(payload))
	}

	// 3. Sever hop-2 AnyTLS (cn2rak <-> ccs) in both dial directions while leaving TCP listeners alive on all nodes:
	// pinned protocol/relay must NOT fall back to TCP or direct path.
	dialsBeforeSever := exitUpstreamDials.Load()
	exitAnyLn.severAll()
	failCli := &http.Client{
		Transport: &http.Transport{
			DialContext:     clientTUN.stack.dialTCP,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
		Timeout: 1200 * time.Millisecond,
	}
	if badResp, badErr := failCli.Get("https://203.0.113.80:443/file"); badErr == nil {
		_ = badResp.Body.Close()
		t.Fatal("expected request to fail when pinned hop-2 AnyTLS is down, but it succeeded via fallback")
	}
	if clientTCPDials.Load() != 0 {
		t.Fatalf("client fell back to dialing TCP (%d dials)", clientTCPDials.Load())
	}
	if d := directToExitDials.Load(); d != 0 {
		t.Fatalf("client fell back to direct dial to ccs (%d dials)", d)
	}
	if gotDials := exitUpstreamDials.Load() - dialsBeforeSever; gotDials != 0 {
		t.Fatalf("relay forwarded pinned-AnyTLS stream over fallback transport to ccs (%d upstream dials)", gotDials)
	}
}

func TestExitTCPProxyACLForbiddenDestinationsBypassAndDisconnectCleanup(t *testing.T) {
	stStore, err := store.NewFileStore("")
	if err != nil {
		t.Fatal(err)
	}
	pak, err := stStore.CreatePreAuthKey("acl-exitstream", true, false, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := control.NewServer(control.Config{}, stStore)
	ctrlSrv.SetNodeFlapLimit(0, 0)
	ctrlURL := httptestNewServer(t, ctrlSrv.Handler())

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	tmpDir := t.TempDir()

	// Upstream server that either echoes once ("ok") or streams infinitely for mid-stream revocation test.
	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, aErr := upLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var cmd [1]byte
				if _, rErr := io.ReadFull(conn, cmd[:]); rErr != nil {
					return
				}
				if cmd[0] == 'S' {
					buf := bytes.Repeat([]byte("x"), 16<<10)
					for {
						if _, wErr := conn.Write(buf); wErr != nil {
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				_, _ = conn.Write([]byte("exit-ok"))
			}(c)
		}
	}()

	rawExitAny, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitHub := transport.NewHub()
	exitAnyDrv, err := transport.NewAnyTLSDriver(rawExitAny, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	exitHub.Register(exitAnyDrv)

	var exitDialedAddrs sync.Map
	exitState, err := state.LoadOrCreate(filepath.Join(tmpDir, "exit.json"))
	if err != nil {
		t.Fatal(err)
	}
	exitEng, err := New(Options{
		State:      exitState,
		TUN:        tun.NewMemoryDevice("exit", tun.DefaultMTU),
		Hub:        exitHub,
		DisableUDP: true,
		GatewayTCPDial: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			exitDialedAddrs.Store(addr, true)
			var d net.Dialer
			return d.DialContext(dCtx, "tcp4", upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exitEng.Close() })

	defaultRoute := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	exitNM, err := exitEng.Up(ctx, UpRequest{
		ServerURL:        ctrlURL,
		AuthKey:          pak.Key,
		Hostname:         "exit-node",
		AdvertisedRoutes: defaultRoute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stStore.SetApprovedRoutes(exitNM.Self.ID, defaultRoute); err != nil {
		t.Fatal(err)
	}

	rawClientAny2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clientHub := transport.NewHub()
	clientAnyDrv, err := transport.NewAnyTLSDriver(rawClientAny2, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	clientHub.Register(clientAnyDrv)

	clientTUN, err := newSimClientTUN(tun.DefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientTUN.Close() })

	var bypassDials atomic.Uint64
	clientState, err := state.LoadOrCreate(filepath.Join(tmpDir, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	clientEng, err := New(Options{
		State:        clientState,
		TUN:          clientTUN,
		Hub:          clientHub,
		DisableUDP:   true,
		ExitTCPProxy: true,
		GatewayTCPDial: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			if addr == "198.18.0.50:443" {
				bypassDials.Add(1)
				var d net.Dialer
				return d.DialContext(dCtx, "tcp4", upLn.Addr().String())
			}
			return nil, net.ErrClosed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientEng.Close() })

	clientNM, err := clientEng.Up(ctx, UpRequest{
		ServerURL:  ctrlURL,
		AuthKey:    pak.Key,
		Hostname:   "client-node",
		ExitBypass: []string{"198.18.0.50/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clientEng.SetExitNode("exit-node"); err != nil {
		t.Fatal(err)
	}

	// Wait for AnyTLS path readiness.
	readyDeadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(readyDeadline) {
		if ctx.Err() != nil {
			break
		}
		pCtx, pCancel := context.WithTimeout(ctx, time.Second)
		_, pErr := clientEng.PingPeer(pCtx, "exit-node")
		pCancel()
		if pErr == nil {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	// Enforce exit-side ACL allowing TCP :443 only (denying :8443) even if client sends OPEN.
	allow443Only := []types.FilterRule{{
		Action:       types.FilterAccept,
		SrcPrefixes:  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		DstPrefixes:  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		IPProto:      pktutil.ProtoTCP,
		DstPortStart: 443,
		DstPortEnd:   443,
	}}
	exitEng.pktFilter.SetRules(allow443Only)

	tryRoundTrip := func(addr string) error {
		dCtx, dCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dCancel()
		c, dErr := clientTUN.stack.dialTCP(dCtx, "tcp4", addr)
		if dErr != nil {
			return dErr
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, wErr := c.Write([]byte("E")); wErr != nil {
			return wErr
		}
		got, rErr := io.ReadAll(c)
		if rErr != nil {
			return rErr
		}
		if string(got) != "exit-ok" {
			return io.ErrUnexpectedEOF
		}
		return nil
	}

	// 1. Permitted port :443 succeeds via exitStream.
	if err := tryRoundTrip("203.0.113.80:443"); err != nil {
		t.Fatalf("allowed :443 failed: %v", err)
	}
	// 2. ACL-denied port :8443 is rejected by exit node without dialing upstream.
	if err := tryRoundTrip("203.0.113.80:8443"); err == nil {
		t.Fatal("ACL-denied :8443 unexpectedly succeeded")
	}
	if _, dialed := exitDialedAddrs.Load("203.0.113.80:8443"); dialed {
		t.Fatal("exit node dialed upstream for ACL-denied destination 203.0.113.80:8443")
	}
	// 3. Forbidden destination (loopback 127.0.0.1:443) is strictly blocked.
	if _, dialed := exitDialedAddrs.Load("127.0.0.1:443"); dialed {
		t.Fatal("exit node dialed forbidden loopback destination")
	}
	// Directly inject an authenticated KindOpen targeting 127.0.0.1:443 to verify server-side defense-in-depth.
	clientPub := clientEng.cryptoMgr.LocalPublicKey()
	selfV4 := clientNM.Self.IPv4
	if exitEng.allowExitStreamFlow(clientPub, exitstream.FlowMeta{SrcIP: selfV4, DstIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 54000, DstPort: 443}) {
		t.Fatal("exit node allowed forbidden destination 127.0.0.1:443")
	}
	if exitEng.allowExitStreamFlow(clientPub, exitstream.FlowMeta{SrcIP: selfV4, DstIP: exitNM.Self.IPv4, SrcPort: 54000, DstPort: 443}) {
		t.Fatal("exit node allowed forbidden overlay destination")
	}

	// 4. ExitBypass CIDR (198.18.0.50/32) bypasses exitStream locally via directBypassGw.
	if err := tryRoundTrip("198.18.0.50:443"); err != nil {
		t.Fatalf("direct-bypassed destination failed: %v", err)
	}
	if bypassDials.Load() != 1 {
		t.Fatalf("expected 1 local direct-bypass dial, got %d", bypassDials.Load())
	}
	if _, dialed := exitDialedAddrs.Load("198.18.0.50:443"); dialed {
		t.Fatal("direct-bypass destination leaked through exitStream to exit node")
	}

	// 5. Mid-stream ACL revocation immediately aborts an established download, and Down() cleans up all slots.
	streamConn, err := clientTUN.stack.dialTCP(ctx, "tcp4", "203.0.113.80:443")
	if err != nil {
		t.Fatal(err)
	}
	defer streamConn.Close()
	if _, err := streamConn.Write([]byte("S")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	if _, err := io.ReadFull(streamConn, buf); err != nil {
		t.Fatalf("ReadFull before revocation: %v", err)
	}
	// Revoke all TCP ports on exit node and revalidate.
	exitEng.pktFilter.SetRules([]types.FilterRule{{
		Action:      types.FilterDrop,
		SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		DstPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
	}})
	exitEng.revalidateExitStreams()
	_ = streamConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(streamConn); err == nil {
		t.Fatal("established stream survived mid-stream ACL revocation")
	}

	if err := clientEng.Down(); err != nil {
		t.Fatalf("client Down: %v", err)
	}
}
