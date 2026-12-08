package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/server/control"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

// --- Stateful Port-Restricted Cone NAT Fabric ---
// Simulates public UDP internet + private NAT gateways where inbound UDP from R -> NAT(L)
// is DROPPED unless L has previously transmitted an outbound UDP packet to R!

type natInternet struct {
	mu        sync.RWMutex
	publicMap map[string]*natEndpointConn // publicIP:port -> conn
}

func newNATInternet() *natInternet {
	return &natInternet{publicMap: make(map[string]*natEndpointConn)}
}

type natEndpointConn struct {
	inet        *natInternet
	localLAN    *net.UDPAddr
	publicWAN   *net.UDPAddr
	enforceNAT  bool
	allowedMu   sync.RWMutex
	allowedPeer map[string]bool // remote public addr allowed through stateful firewall
	rxCh        chan udpDatagram
	closed      chan struct{}
	once        sync.Once
}

func (ni *natInternet) BindPublicServer(pubAddr string) *natEndpointConn {
	u, _ := net.ResolveUDPAddr("udp", pubAddr)
	c := &natEndpointConn{
		inet:        ni,
		localLAN:    u,
		publicWAN:   u,
		enforceNAT:  false,
		allowedPeer: make(map[string]bool),
		rxCh:        make(chan udpDatagram, 256),
		closed:      make(chan struct{}),
	}
	ni.mu.Lock()
	ni.publicMap[u.String()] = c
	ni.mu.Unlock()
	return c
}

func (ni *natInternet) BindBehindConeNAT(lanAddr, wanMappedAddr string) *natEndpointConn {
	lAddr, _ := net.ResolveUDPAddr("udp", lanAddr)
	wAddr, _ := net.ResolveUDPAddr("udp", wanMappedAddr)
	c := &natEndpointConn{
		inet:        ni,
		localLAN:    lAddr,
		publicWAN:   wAddr,
		enforceNAT:  true,
		allowedPeer: make(map[string]bool),
		rxCh:        make(chan udpDatagram, 256),
		closed:      make(chan struct{}),
	}
	ni.mu.Lock()
	ni.publicMap[wAddr.String()] = c
	ni.mu.Unlock()
	return c
}

func (c *natEndpointConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case dg := <-c.rxCh:
		return copy(p, dg.data), dg.from, nil
	}
}

func (c *natEndpointConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dstAddr := addr.String()
	// Outbound packet opens stateful Port-Restricted Cone NAT pinhole for dstAddr!
	if c.enforceNAT {
		c.allowedMu.Lock()
		c.allowedPeer[dstAddr] = true
		c.allowedMu.Unlock()
	}

	c.inet.mu.RLock()
	dst := c.inet.publicMap[dstAddr]
	c.inet.mu.RUnlock()
	if dst == nil {
		return len(p), nil // Unroutable private LAN IP or non-existent host -> silently dropped
	}

	// Check destination stateful NAT pinhole!
	if dst.enforceNAT {
		dst.allowedMu.RLock()
		permitted := dst.allowedPeer[c.publicWAN.String()]
		dst.allowedMu.RUnlock()
		if !permitted {
			// Blocked by stateful NAT firewall because dst hasn't punched to c.publicWAN yet!
			return len(p), nil
		}
	}

	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case dst.rxCh <- udpDatagram{from: c.publicWAN, data: cp}:
	default:
	}
	return len(p), nil
}

func (c *natEndpointConn) Close() error                       { c.once.Do(func() { close(c.closed) }); return nil }
func (c *natEndpointConn) LocalAddr() net.Addr                { return c.localLAN }
func (c *natEndpointConn) SetDeadline(_ time.Time) error      { return nil }
func (c *natEndpointConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *natEndpointConn) SetWriteDeadline(_ time.Time) error { return nil }

// --- Stream Switch for Multi-Protocol Failover E2E Test ---

type e2eMemAddr string

func (a e2eMemAddr) Network() string { return "tcp" }
func (a e2eMemAddr) String() string  { return string(a) }

type e2ePipeConn struct {
	net.Conn
	l, r net.Addr
}

func (p *e2ePipeConn) LocalAddr() net.Addr  { return p.l }
func (p *e2ePipeConn) RemoteAddr() net.Addr { return p.r }

type e2eListener struct {
	addr   e2eMemAddr
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *e2eListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.accept:
		return c, nil
	}
}
func (l *e2eListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *e2eListener) Addr() net.Addr { return l.addr }

type e2eStreamSwitch struct {
	mu   sync.RWMutex
	lns  map[string]*e2eListener
	port atomic.Uint32
}

func newE2EStreamSwitch() *e2eStreamSwitch {
	s := &e2eStreamSwitch{lns: make(map[string]*e2eListener)}
	s.port.Store(45000)
	return s
}

func (s *e2eStreamSwitch) Listen(addr string) net.Listener {
	l := &e2eListener{addr: e2eMemAddr(addr), accept: make(chan net.Conn, 32), closed: make(chan struct{})}
	s.mu.Lock()
	s.lns[addr] = l
	s.mu.Unlock()
	return l
}

func (s *e2eStreamSwitch) DialFrom(host string) transport.StreamDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		s.mu.RLock()
		l := s.lns[addr]
		s.mu.RUnlock()
		if l == nil {
			return nil, errors.New("refused")
		}
		cAddr := e2eMemAddr(fmt.Sprintf("%s:%d", host, s.port.Add(1)))
		sAddr := e2eMemAddr(addr)
		// A receive callback can reply synchronously. A TCP socket
		// buffers those replies even when both peers write at the same time.
		loopback, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer loopback.Close()
		var dialer net.Dialer
		c, err := dialer.DialContext(ctx, "tcp4", loopback.Addr().String())
		if err != nil {
			return nil, err
		}
		srv, err := loopback.Accept()
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		select {
		case l.accept <- &e2ePipeConn{Conn: srv, l: sAddr, r: cAddr}:
			return &e2ePipeConn{Conn: c, l: cAddr, r: sAddr}, nil
		case <-ctx.Done():
			_ = c.Close()
			_ = srv.Close()
			return nil, ctx.Err()
		}
	}
}

func TestPhase2StatefulNATHolePunchAndAnyTLS(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		testPhase2StatefulNATHolePunchAndAnyTLS(t, false, "ipv4")
	})
	t.Run("signaling-only", func(t *testing.T) {
		testPhase2StatefulNATHolePunchAndAnyTLS(t, true, "ipv4")
	})
	t.Run("ipv6-signaling-only", func(t *testing.T) {
		testPhase2StatefulNATHolePunchAndAnyTLS(t, true, "nat66")
	})
	t.Run("native-ipv6-ingress-firewall", func(t *testing.T) {
		testPhase2StatefulNATHolePunchAndAnyTLS(t, true, "firewall6")
	})
}

func testPhase2StatefulNATHolePunchAndAnyTLS(t *testing.T, disableRelayData bool, underlay string) {
	t.Helper()
	tmp := t.TempDir()
	st, _ := store.NewFileStore("")
	pak, _ := st.CreatePreAuthKey("p2", true, false, nil, time.Hour)

	inet := newNATInternet()
	stunHost := "203.0.113.1"
	lanA, wanA := "10.1.0.2:51820", "198.51.100.10:61001"
	lanB, wanB := "10.2.0.2:51820", "192.0.2.20:62002"
	if underlay != "ipv4" {
		stunHost = "2001:db8:1::1"
		lanA, wanA = "[fd01::2]:51820", "[2001:db8:a::10]:61001"
		lanB, wanB = "[fd02::2]:51820", "[2001:db8:b::20]:62002"
	}
	if underlay == "firewall6" {
		lanA, lanB = wanA, wanB // unchanged GUA and port; only unsolicited ingress is dropped.
	}
	stun1 := inet.BindPublicServer(net.JoinHostPort(stunHost, "3478"))
	defer stun1.Close()
	stun2 := inet.BindPublicServer(net.JoinHostPort(stunHost, "3479"))
	defer stun2.Close()
	go relay.ServeSTUNLoop(stun1)
	go relay.ServeSTUNLoop(stun2)

	config := control.Config{
		AdminToken:       "adm",
		PublicHost:       "203.0.113.1",
		RelayAddr:        "203.0.113.1:8080",
		STUNAddr:         stun1.LocalAddr().String(),
		STUNAltAddr:      stun2.LocalAddr().String(),
		DisableRelayData: disableRelayData,
	}
	if underlay == "firewall6" {
		config.STUNAddr, config.STUNAltAddr = "", ""
	}
	ctrlSrv := control.NewServer(config, st)

	controlHandler := ctrlSrv.Handler()
	handler := controlHandler
	var withholdUDPEndpoints atomic.Bool
	withholdUDPEndpoints.Store(disableRelayData)
	if disableRelayData {
		// Withhold WAN UDP candidates from the NetMap during Scenario 1 so that
		// ordinary discovery cannot complete before the authenticated PunchCoord exchange.
		stripUDPEndpoints := func(eps []types.Endpoint) []types.Endpoint {
			var kept []types.Endpoint
			for _, ep := range eps {
				if !ep.Proto.UsesUDP() {
					kept = append(kept, ep)
				}
			}
			return kept
		}
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if withholdUDPEndpoints.Load() {
				if underlay == "firewall6" && r.URL.Path == "/api/v1/node/register" {
					var body types.RegisterRequest
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					body.Endpoints = stripUDPEndpoints(body.Endpoints)
					payload, err := json.Marshal(body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(payload))
					r.ContentLength = int64(len(payload))
				}
				if r.URL.Path == "/api/v1/node/heartbeat" {
					var body types.HeartbeatRequest
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					body.Endpoints = stripUDPEndpoints(body.Endpoints)
					payload, err := json.Marshal(body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(payload))
					r.ContentLength = int64(len(payload))
				}
			}
			controlHandler.ServeHTTP(w, r)
		})
	}
	httpCli := &http.Client{Transport: &memRoundTripper{handler: handler}}
	relayDial := makeRelayDialer(ctrlSrv.Relay())

	// =========================================================================
	// Scenario 1: Two Nodes Behind Separate Stateful Port-Restricted Cone NATs!
	// Neither can reach the other's private IP (10.1.0.2 / 10.2.0.2), and inbound
	// packets to their WAN NAT ports (198.51.100.10:61001 / 192.0.2.20:62002)
	// are DROPPED until CallMeMaybe triggers simultaneous bidirectional punching!
	// =========================================================================
	stA, _ := state.LoadOrCreate(filepath.Join(tmp, "natA.json"))
	tunA := tun.NewMemoryDevice("ack0", tun.DefaultMTU)
	engA, _ := engine.New(engine.Options{
		State:      stA,
		TUN:        tunA,
		UDPConn:    inet.BindBehindConeNAT(lanA, wanA),
		HTTPClient: httpCli,
		RelayDial:  relayDial,
	})
	defer engA.Close()

	stB, _ := state.LoadOrCreate(filepath.Join(tmp, "natB.json"))
	tunB := tun.NewMemoryDevice("ack0", tun.DefaultMTU)
	engB, _ := engine.New(engine.Options{
		State:      stB,
		TUN:        tunB,
		UDPConn:    inet.BindBehindConeNAT(lanB, wanB),
		HTTPClient: httpCli,
		RelayDial:  relayDial,
	})
	defer engB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	nmA, err := engA.Up(ctx, engine.UpRequest{ServerURL: "http://acktier.test", AuthKey: pak.Key, Hostname: "cone-a"})
	if err != nil {
		t.Fatalf("cone-a Up: %v", err)
	}
	nmB, err := engB.Up(ctx, engine.UpRequest{ServerURL: "http://acktier.test", AuthKey: pak.Key, Hostname: "cone-b"})
	if err != nil {
		t.Fatalf("cone-b Up: %v", err)
	}

	// Wait for Relay connection + NetCheck STUN classification on both nodes
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if engA.Status().RelayConnected && engB.Status().RelayConnected && len(engA.Status().Peers) >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	for _, eng := range []*engine.Engine{engA, engB} {
		status := eng.Status()
		if !status.RelayConnected || status.CenterRelaySignalingOnly != disableRelayData {
			t.Fatalf("unexpected center relay mode: connected=%v signalingOnly=%v", status.RelayConnected, status.CenterRelaySignalingOnly)
		}
	}

	if underlay != "firewall6" {
		for eng, want := range map[*engine.Engine]string{engA: wanA, engB: wanB} {
			report := eng.NetCheck(ctx).NAT
			if (underlay == "ipv4" && report.Mapping != types.NATMappingSameAddress) || report.PublicUDPAddr != want {
				t.Fatalf("expected mapping %s, got %+v", want, report)
			}
		}
	}

	// Send first L3 packet: triggers CallMeMaybe over Relay -> simultaneous UDP hole punch!
	pkt1 := buildDummyIPv4Packet(nmA.Self.IPv4, nmB.Self.IPv4, []byte("punch-and-deliver-1"))
	_ = tunA.InjectOutbound(pkt1)
	// Without the data relay, retry application traffic while NAT traversal runs.
	// Traffic sent before a usable path exists may be dropped.
	var retry <-chan time.Time
	if disableRelayData {
		ticker := time.NewTicker(40 * time.Millisecond)
		defer ticker.Stop()
		retry = ticker.C
	}
waitForData:
	for {
		select {
		case got := <-tunB.ReceiveInbound():
			if !bytes.Equal(got, pkt1) {
				t.Fatalf("corrupted packet 1")
			}
			break waitForData
		case <-retry:
			_ = tunA.InjectOutbound(pkt1)
		case <-ctx.Done():
			t.Fatalf("timeout waiting for initial packet delivery")
		}
	}

	// Wait briefly for CallMeMaybe punch burst Pong to complete, then verify path upgraded to direct-udp!
	upgraded := false
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pr, pErr := engA.PingPeer(ctx, "cone-b")
		if pErr == nil && pr.Via == "direct-udp" {
			upgraded = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !upgraded {
		t.Fatal("expected stateful cone NAT nodes to establish direct-udp")
	}
	if disableRelayData {
		deadline := time.Now().Add(time.Second)
		verified := false
	checkPunch:
		for time.Now().Before(deadline) {
			for _, eng := range []*engine.Engine{engA, engB} {
				for _, peer := range eng.Status().Peers {
					if peer.ActivePath == "direct-udp" && peer.UDPPunch == "verified" {
						verified = true
						break checkPunch
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !verified {
			t.Fatal("expected a live direct-udp path verified by the coordinated punch")
		}
	}

	// =========================================================================
	// Scenario 2: UDP completely blocked -> direct AnyTLS.
	// =========================================================================
	if underlay != "ipv4" {
		return // This case exercises IPv6 UDP traversal only.
	}
	withholdUDPEndpoints.Store(false)
	streamSw := newE2EStreamSwitch()

	newAnyTLSNode := func(hostname, ip string) (*engine.Engine, *tun.MemoryDevice, *types.NetMap) {
		st, err := state.LoadOrCreate(filepath.Join(tmp, hostname+".json"))
		if err != nil {
			t.Fatal(err)
		}
		tunDev := tun.NewMemoryDevice("ack0", tun.DefaultMTU)
		hub := transport.NewHub()
		eng, err := engine.New(engine.Options{
			State: st, TUN: tunDev, Hub: hub, HTTPClient: httpCli, RelayDial: relayDial, DisableUDP: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Close() })
		driver, err := transport.NewAnyTLSDriver(streamSw.Listen(net.JoinHostPort(ip, "8443")), streamSw.DialFrom(ip), eng.OnTransportPacket)
		if err != nil {
			t.Fatal(err)
		}
		hub.Register(driver)
		nm, err := eng.Up(ctx, engine.UpRequest{ServerURL: "http://acktier.test", AuthKey: pak.Key, Hostname: hostname})
		if err != nil {
			t.Fatalf("%s Up: %v", hostname, err)
		}
		return eng, tunDev, nm
	}
	engTLS, tunTLS1, nmTLS1 := newAnyTLSNode("corp-tls-1", "192.0.2.110")
	_, tunTLS2, nmTLS2 := newAnyTLSNode("corp-tls-2", "192.0.2.120")

	// A probe may get a relay reply before the direct path is verified, or run
	// before corp-tls-1's map stream delivers corp-tls-2's initial snapshot.
	tlsCtx, cancelTLS := context.WithTimeout(ctx, 3*time.Second)
	defer cancelTLS()
	var lastPath string
	for {
		attemptCtx, cancelAttempt := context.WithTimeout(tlsCtx, 250*time.Millisecond)
		ping, err := engTLS.PingPeer(attemptCtx, "corp-tls-2")
		cancelAttempt()
		if err == nil {
			lastPath = ping.Via
			if lastPath == "direct-anytls" {
				break
			}
		}
		select {
		case <-tlsCtx.Done():
			t.Fatalf("expected direct-anytls transport when UDP is disabled, last path %q: %v", lastPath, err)
		case <-time.After(25 * time.Millisecond):
		}
	}

	packet := buildDummyIPv4Packet(nmTLS1.Self.IPv4, nmTLS2.Self.IPv4, []byte("direct-anytls"))
	_ = tunTLS1.InjectOutbound(packet)
	select {
	case got := <-tunTLS2.ReceiveInbound():
		if !bytes.Equal(got, packet) {
			t.Fatal("corrupted L3 packet over AnyTLS")
		}
	case <-ctx.Done():
		t.Fatal("timeout waiting for L3 packet over direct AnyTLS")
	}
}
