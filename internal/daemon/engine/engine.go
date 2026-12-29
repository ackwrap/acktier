package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/cnrules"
	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/ctrlproxy"
	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/exitstream"
	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
	"github.com/ackwrap/acktier/internal/daemon/filter"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/mesh"
	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/netstack"
	"github.com/ackwrap/acktier/internal/daemon/rendezvous"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/securehttp"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// Options configures external transports, TLS verification, NAT helpers, and virtual NIC dependencies for Engine.
type Options struct {
	PersistRuntimeDefaults func(RuntimeConfigUpdate) error // Optional host-owned startup settings.
	State                  *state.Manager
	TUN                    tun.Device
	Hub                    *transport.Hub // Optional multi-transport hub (UDP/TCP/HY2/AnyTLS)
	UDPConn                net.PacketConn // Optional single UDP socket (auto-registered in Hub if Hub is nil)
	HTTPClient             *http.Client   // Optional HTTP client for Control Plane
	ControlDial            func(ctx context.Context, network, addr string) (net.Conn, error)
	RelayDial              DialFunc                // Optional stream dialer for Relay Plane
	GatewayTCPDial         netstack.DialStreamFunc // Optional outbound TCP dialer for Subnet Router / Exit Node
	GatewayUDPDial         netstack.DialPacketFunc // Optional outbound UDP dialer for Subnet Router / Exit Node
	ExitDNSQuery           dns.ForwardQuery        // Optional host resolver for Exit Node DNS.
	DirectBypassDNSQuery   dns.ForwardQuery        // Optional host resolver for local Direct-Bypass DNS.
	TLSCAFile              string                  // Optional custom Root CA PEM path for Control & Center Relay TLS verification
	AllowInsecureHTTP      bool                    // Explicitly allow plaintext HTTP/Relay to non-loopback servers (lab testing only)
	LocalAPIAddr           string                  // Optional LocalAPI bind address protected from Gateway SSRF
	DisableUDP             bool                    // Force disable UDP-based direct transports.
	HoldPeerTransport      bool                    // Keep the first direct carrier chosen for outbound traffic to a peer.
	EnableLANDiscovery       bool                    // Broadcast/listen for L2 LAN peer discovery beacons
	EnablePortMap            bool                    // Attempt UPnP IGD / NAT-PMP automatic router port mapping
	EnableNetMonitor         bool                    // Watch host NIC/IP changes for instant roaming notification
	EnablePublicSTUNFallback bool                    // Fall back to polite public RFC 5389 STUN pool when center STUN is absent/unreachable (auto-disabled for loopback control URLs unless PublicSTUNServers is explicitly set)
	PublicSTUNServers        []string                // Optional override list of standard RFC 5389 STUN servers for fallback pool
	BlackholeProbeAfter    time.Duration           // Active-tx unanswered duration before fast probe (default 2.5s)
	BlackholeTimeout       time.Duration           // Active-tx unanswered duration before declaring direct path dead (default 4.5s)
	NetMonitorInterval     time.Duration           // Interface change poll interval (default 1.5s)
	ControlLeaseTTL        time.Duration           // Stale NetMap grace period (0 uses the default; minimum 1m)
	OwnerTrustFile         string                  // Out-of-band public trust configuration.
	RequireOwner           bool                    // Refuse to connect without a pinned owner.
	DeferOwnerCheckUntilUp bool                    // Allow standby daemon startup before owner trust is provisioned; enforce RequireOwner on Up.
	Underlay               *underlay.Network       // Socket routing for the system TUN.
	UnmanagedUnderlay      bool                    // An injected socket/dialer cannot be rebound by the engine.
	ExitForwarding         kernelforward.Mode                                                  // "auto", "userspace", or "kernel" (empty defaults to userspace unless KernelForwarding is set).
	KernelForwarding       bool                                                                // Force Linux kernel forwarding for approved routes served by this node.
	ExitTCPProxy           bool                                                                // Experimental opt-in: terminate outbound exit TCP locally and multiplex streams to the exit node.
	ExitUpstream           *exitupstream.Config                                                // Optional startup exit-node upstream SOCKS5 proxy pool configuration.
	RendezvousProvider     func(rendezvousKey []byte, relays []string) (rendezvous.Provider, error) // Optional signaling provider factory for decentralized mode (defaults to rendezvous.NewMQTTPoolProvider).
}

// UpRequest parameters for bringing up the AckTier overlay network.
type UpRequest struct {
	ServerURL          string                    `json:"serverUrl"`
	AuthKey            string                    `json:"authKey,omitempty"`
	Hostname           string                    `json:"hostname,omitempty"`
	AdvertisedRoutes   []netip.Prefix            `json:"advertisedRoutes,omitempty"`
	ExitNode           string                    `json:"exitNode,omitempty"`
	AllowLANAccess     *bool                     `json:"allowLanAccess,omitempty"`
	BlockDirectBypass  *bool                     `json:"blockDirectBypass,omitempty"`
	ExitNoFallback     *bool                     `json:"exitNoFallback,omitempty"`
	ExitBypass         []string                  `json:"exitBypass,omitempty"`
	ExitBypassDomains  []string                  `json:"exitBypassDomains,omitempty"`
	ExitBypassDNS      []string                  `json:"exitBypassDns,omitempty"`
	RelayMode          types.RelayMode           `json:"relayMode,omitempty"` // "auto" (default) | "on" | "off"
	MaxRelayMbps       float64                   `json:"maxRelayMbps,omitempty"`
	CanRelay           bool                      `json:"canRelay,omitempty"`
	AllowInsecureHTTP  bool                      `json:"allowInsecureHttp,omitempty"`
	OwnerTrustFile     string                    `json:"ownerTrustFile,omitempty"`
	EnrollmentTrust    string                    `json:"enrollmentTrust,omitempty"`    // Public trust JSON for a first join with a plain code.
	TransportListeners *types.TransportListeners `json:"transportListeners,omitempty"` // Optional host-owned addresses for this startup.
	TrustOnFirstUse    bool                      `json:"trustOnFirstUse,omitempty"`    // Pin advertised owner trust over HTTPS on first enrollment.
}

type systemDNSController interface {
	SetResolver(netip.Addr)
	Enable(string) error
	Disable() error
	Refresh() error
}

// Engine coordinates Control Plane sync, E2EE Crypto sessions, Multi-Transport, NAT Traversal, Smart Mesh Relay, and TUN I/O.
type Engine struct {
	exitCenter exitCenterRoutes // Guarded by sessionMu.

	stateMgr                *state.Manager
	tunDev                  tun.Device
	acceptsBorrowed         bool
	hub                     *transport.Hub
	listeners               *listenerBackend
	selector                *transport.Selector
	meshRouter              *mesh.Router
	meshRouteMu             sync.Mutex
	natDetector             *nat.Detector
	portMapper              *nat.PortMapper
	pktFilter               *filter.Engine
	dnsResolver             *dns.Resolver
	systemDNS               systemDNSController // sessionMu
	dnsGateway              *netstack.Gateway
	overlay                 atomic.Pointer[types.Overlay]
	exitDNSQuery            dns.ForwardQuery
	dnsSlots                chan struct{}
	dnsMu                   sync.Mutex
	dnsQueries              map[uint64]*exitDNSWait
	gateway                 *netstack.Gateway
	gatewayBaseDial         func(ctx context.Context, network, address string) (net.Conn, error)
	gatewayTCPDial          netstack.DialStreamFunc
	gatewayUDPDial          netstack.DialPacketFunc
	directBypassDNSExchange             dns.ForwardQuery
	directBypass                        atomic.Pointer[compiledDirectBypass]
	directBypassGwMu                    sync.Mutex
	directBypassGw                      *netstack.Gateway
	syncStrictUnderlayOnBypassIPForTest bool
	icmpSimulation                      echoSimulator
	exitTCPProxy                        bool
	exitStream                          *exitstream.Manager
	exitTCPProxyGwMu                    sync.Mutex
	exitTCPProxyGw                      *netstack.Gateway
	exitTCPProxyPeer                    atomic.Pointer[types.PublicKey]
	exitUpstream                        *exitupstream.Manager
	directory                           exitDirectory
	feedWake                            chan struct{}
	kernelGateway           kernelforward.Forwarder
	kernelPolicy            atomic.Pointer[kernelIngressPolicy]
	forwardingMode          kernelforward.Mode
	exitFlows               exitFlowTracker
	returnPaths             returnPathTable
	peerTransports          atomic.Pointer[map[types.PublicKey]types.TransportProto]
	peerRoutes              atomic.Pointer[map[types.PublicKey][]types.PeerRouteHop]
	holdPeerTransport       bool
	underlay                *underlay.Network
	unmanagedUnderlay       bool
	httpClient              *http.Client
	directControlDial       func(ctx context.Context, network, addr string) (net.Conn, error)
	customHTTP              bool
	customRelayDial         bool
	ctrlProxy               *ctrlproxy.Manager
	ctrlMu                  sync.Mutex
	controlConnectionStatus controlPaths // ctrlMu
	bootstrapRelays         map[types.PublicKey]state.ControlRelayEntry
	bootstrapLastHS         map[types.PublicKey]time.Time
	bootstrapActive         atomic.Bool
	rootCAs                 *x509.CertPool
	allowInsecureHTTP       bool
	localAPIIP              netip.Addr
	localHostIPs            localIPCache
	cryptoMgr               *crypto.Manager
	relayCli                *RelayClient
	disableUDP              bool
	enableLANDiscovery      bool
	enablePortMap           bool
	enableNetMonitor        bool
	enablePublicSTUN        bool
	publicSTUNServers       []string
	netMonInterval          time.Duration
	guardVerifyInterval     time.Duration
	controlLeaseTTL         time.Duration
	persistRuntimeDefaults  func(RuntimeConfigUpdate) error
	requireOwner            bool
	ownerTrust              *owner.Trust
	ownerNetworkID          string
	rendezvousFactory       func(rendezvousKey []byte, relays []string) (rendezvous.Provider, error)
	decentralized           atomic.Pointer[decentralizedRuntime]

	sessionMu          sync.Mutex // Serializes session changes and NetMap installation.
	netRefreshMu       sync.Mutex // Orders monitor and recovery refreshes without blocking control events.
	hostnameMu         sync.Mutex // Serializes concurrent display-name updates.
	sessionEpoch       uint64
	controlCtx         context.Context
	lanCancel          context.CancelFunc
	configuredV4       netip.Prefix    // sessionMu
	configuredV6       netip.Prefix    // sessionMu
	configuredSubnets  []netip.Prefix  // sessionMu, legacy custom device
	exitCaptured       bool            // sessionMu
	ownerRelay         types.RelayNode // sessionMu
	ownerInstalled     *owner.Verified // sessionMu
	mu                 sync.RWMutex
	running            bool
	runCancel          context.CancelFunc
	mapStreamCancel    context.CancelFunc
	networkError       string
	networkWarning     string
	systemExitActive   bool
	controlUntil       atomic.Pointer[time.Time] // Published under sessionMu; nil means the data plane is stopped.
	ownerExpiresAt     time.Time
	activeControlHost  string
	activeControlIP    atomic.Pointer[netip.Addr]
	activeControlAddr  string
	netMap             types.NetMap
	peersByKey         map[types.PublicKey]*peerRuntime
	peersByIP          map[netip.Addr]*peerRuntime
	routeTable         []routeEntry
	exitNodePeer        *peerRuntime
	selfApprovedRoutes  []netip.Prefix
	exitConflictCleared string
	exitConflictPending string

	hbTriggerCh       chan struct{}
	meshProbeTrigger  chan struct{}
	tunWriteCh        chan *tunWriteBatch
	tunWriteDone      chan struct{}
	relayQueues       meshRelayQueues
	peerRelayedFrames atomic.Uint64
	peerRelayedBytes  atomic.Uint64
	meshSeq           atomic.Uint64
	meshCircuits      meshCircuits
	rlMu              sync.Mutex
	rlTokens          float64
	rlLastRefill      time.Time

	stunMu              sync.Mutex
	pendingSTUN         map[[16]byte]stunProbeEntry
	pendingStandardSTUN map[protocol.STUNTransactionID]stunProbeEntry

	pingMu      sync.Mutex
	pingWaiters map[uint64]pingWaiter

	closeOnce      sync.Once
	closedCh       chan struct{}
	nowFn          func() time.Time
	mapRetryJitter func(time.Duration) time.Duration
}

func (e *Engine) now() time.Time {
	if e != nil && e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func loadCertPool(caFile string) (*x509.CertPool, error) {
	if strings.TrimSpace(caFile) == "" {
		return nil, nil // nil instructs crypto/tls to use the OS system root store
	}
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read TLS CA file %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("TLS CA file %s contains no valid PEM certificates", caFile)
	}
	return pool, nil
}

func New(opts Options) (*Engine, error) {
	if opts.State == nil || opts.TUN == nil {
		return nil, errors.New("engine: State and TUN are required")
	}
	leaseTTL := opts.ControlLeaseTTL
	if leaseTTL == 0 {
		leaseTTL = DefaultControlLeaseTTL
	}
	if leaseTTL < controlStreamIdleTimeout {
		return nil, fmt.Errorf("engine: control lease TTL must be at least %s (0 uses the default)", controlStreamIdleTimeout)
	}
	rootPool, err := loadCertPool(opts.TLSCAFile)
	if err != nil {
		return nil, err
	}
	trust, err := opts.State.ConfigureOwner(opts.OwnerTrustFile)
	if err != nil {
		return nil, err
	}
	if opts.RequireOwner && !opts.DeferOwnerCheckUntilUp && trust == nil {
		return nil, errors.New("no owner configured: join an AckTier center first")
	}
	if err := kernelforward.RecoverStale(opts.TUN); err != nil {
		return nil, fmt.Errorf("recover stale kernel forwarding: %w", err)
	}

	st := opts.State.Get()
	physical := opts.Underlay
	if physical == nil {
		if _, system := opts.TUN.(tun.SystemDevice); system {
			physical = underlay.New(opts.TUN.Name())
		}
	}
	dial := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	if physical != nil {
		dial = physical.DialContext
	}
	httpCli := opts.HTTPClient
	directControlDial := dial
	if opts.ControlDial != nil {
		directControlDial = opts.ControlDial
	}
	customHTTP := httpCli != nil
	var defaultControlTransport *http.Transport
	if httpCli == nil {
		defaultControlTransport = &http.Transport{
			DialContext:           directControlDial,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    rootPool,
			},
		}
		httpCli = &http.Client{Transport: defaultControlTransport}
	}

	e := &Engine{
		persistRuntimeDefaults: opts.PersistRuntimeDefaults,
		stateMgr:               opts.State,
		tunDev:                 opts.TUN,
		acceptsBorrowed:        tun.AcceptsBorrowedPackets(opts.TUN),
		hub:                    opts.Hub,
		selector:               transport.NewSelector(),
		holdPeerTransport:      opts.HoldPeerTransport,
		meshRouter:             mesh.NewRouter(st.NodeKey.Public()),
		natDetector:            nat.NewDetector(),
		portMapper:             nat.NewPortMapper(),
		pktFilter:              filter.New(),
		dnsResolver:            dns.NewResolver(),
		systemDNS:              &dns.SystemDNS{},
		exitDNSQuery:           opts.ExitDNSQuery,
		directBypassDNSExchange: opts.DirectBypassDNSQuery,
		gatewayTCPDial:         opts.GatewayTCPDial,
		gatewayUDPDial:         opts.GatewayUDPDial,
		dnsSlots:               make(chan struct{}, 128),
		dnsQueries:             make(map[uint64]*exitDNSWait),
		underlay:               physical,
		unmanagedUnderlay: opts.UnmanagedUnderlay || opts.UDPConn != nil || opts.HTTPClient != nil || opts.RelayDial != nil ||
			opts.GatewayTCPDial != nil || opts.GatewayUDPDial != nil,
		httpClient:         securehttp.NoRedirects(httpCli),
		directControlDial:  directControlDial,
		customHTTP:         customHTTP,
		customRelayDial:    opts.RelayDial != nil,
		rootCAs:            rootPool,
		allowInsecureHTTP:  opts.AllowInsecureHTTP,
		localAPIIP:         localAPIHostIP(opts.LocalAPIAddr),
		cryptoMgr:          crypto.NewManager(st.NodeKey),
		disableUDP:         opts.DisableUDP,
		enableLANDiscovery:  opts.EnableLANDiscovery,
		enablePortMap:       opts.EnablePortMap,
		enableNetMonitor:    opts.EnableNetMonitor,
		enablePublicSTUN:    opts.EnablePublicSTUNFallback,
		publicSTUNServers:   append([]string(nil), opts.PublicSTUNServers...),
		netMonInterval:      opts.NetMonitorInterval,
		controlLeaseTTL:     leaseTTL,
		requireOwner:        opts.RequireOwner,
		ownerTrust:          trust,
		rendezvousFactory:   opts.RendezvousProvider,
		peersByKey:          make(map[types.PublicKey]*peerRuntime),
		peersByIP:           make(map[netip.Addr]*peerRuntime),
		hbTriggerCh:         make(chan struct{}, 1),
		meshProbeTrigger:    make(chan struct{}, 1),
		pendingSTUN:         make(map[[16]byte]stunProbeEntry),
		pendingStandardSTUN: make(map[protocol.STUNTransactionID]stunProbeEntry),
		pingWaiters:         make(map[uint64]pingWaiter),
		closedCh:            make(chan struct{}),
		mapRetryJitter:      defaultMapRetryJitter,
	}
	e.selector.RefreshPeerNetworks(e.tunDev.Name(), e.underlay)
	e.syncPublicSTUNFallback(st.ServerURL)
	e.loadPeerTransports(st.PeerTransports)
	e.loadPeerRelayState(st.PeerRelays, st.PeerRoutes)
	e.syncDirectBypassFromConfig(st, false)
	if trust != nil {
		e.ownerNetworkID = trust.NetworkID()
		plan := trust.Overlay
		if st.Owner.Checkpoint.Version != 0 {
			plan = st.Owner.Overlay
		}
		e.setOverlay(plan)
	}

	if opts.BlackholeProbeAfter > 0 || opts.BlackholeTimeout > 0 {
		e.selector.SetBlackholeThresholds(opts.BlackholeProbeAfter, opts.BlackholeTimeout)
	}
	if e.hub == nil {
		e.hub = transport.NewHub()
	}
	e.initMeshSeq()
	e.initCtrlProxy()
	e.icmpSimulation.install(st.ICMPSimulation)
	e.exitTCPProxy = opts.ExitTCPProxy
	e.initExitStream()
	if defaultControlTransport != nil {
		e.httpClient.Transport = newControlTransport(e, defaultControlTransport)
	}
	e.hub.SetBatchHandler(e.OnTransportPacketBatch)
	e.hub.SetLaneReadyHandler(e.onStreamLaneReady)
	if opts.UDPConn != nil && !opts.DisableUDP && !e.hub.HasProto(types.ProtoUDP) {
		e.RegisterUDPConn(opts.UDPConn)
	}

	customGatewayDial := opts.GatewayTCPDial != nil || opts.GatewayUDPDial != nil
	gatewayBaseDial := (&net.Dialer{}).DialContext
	if physical != nil {
		gatewayBaseDial = physical.DialContext
	}
	tcpDial, udpDial := opts.GatewayTCPDial, opts.GatewayUDPDial
	e.gatewayBaseDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network == "tcp" && tcpDial != nil {
			return tcpDial(ctx, network, address)
		}
		if network == "udp" && udpDial != nil {
			return udpDial(ctx, network, address)
		}
		return gatewayBaseDial(ctx, network, address)
	}
	e.exitUpstream = exitupstream.NewManager(e.gatewayBaseDial, nil)
	fwMode := opts.ExitForwarding
	if opts.KernelForwarding && fwMode == "" {
		fwMode = kernelforward.ModeKernel
	}
	fwMode, err = kernelforward.ParseMode(string(fwMode))
	if err != nil {
		_ = e.exitUpstream.Close()
		return nil, err
	}
	e.forwardingMode = fwMode
	if err := e.initExitDirectory(st); err != nil {
		_ = e.exitUpstream.Close()
		return nil, err
	}
	if err := e.initExitUpstream(opts.ExitUpstream, st.ExitUpstream, fwMode); err != nil {
		_ = e.exitUpstream.Close()
		return nil, err
	}
	e.gateway = netstack.NewGateway(netstack.GatewayOptions{
		ActiveLease: e.controlUntil.Load,
		MTU: opts.TUN.MTU(), DialTCP: e.dialGatewayTCP, DialUDP: e.dialGatewayUDP, Underlay: physical,
		DialTCPFlow: e.dialChoiceTCP, DialUDPFlow: e.dialChoiceUDP,
		HostProtected: e.isHostManagementOrLocalIP, IsOverlayAddr: e.isOverlayAddr,
		AllowFlow: e.gatewayAllowsFlow, SendBack: e.sendPlainPacketToOverlay, SendBackBatch: e.sendPlainPacketBatchToOverlay,
	})
	e.dnsGateway = e.newDNSGateway()
	switch fwMode {
	case kernelforward.ModeKernel:
		kernel, err := kernelforward.NewBatch(opts.TUN.MTU(), e.sendPlainPacketBatchToOverlay)
		if err != nil {
			_ = e.exitUpstream.Close()
			return nil, err
		}
		e.kernelGateway = kernel
	case kernelforward.ModeAuto:
		if physical != nil && !customGatewayDial {
			e.kernelGateway = kernelforward.NewAutoBatch(opts.TUN.MTU(), e.sendPlainPacketBatchToOverlay)
		}
	}
	if physical != nil && opts.RelayDial == nil {
		opts.RelayDial = dial
	}
	e.relayCli = NewRelayClient(opts.RelayDial, st.NodeKey.Public(), e.handleCenterRelayedPacket)
	e.relayCli.onDataDisconnect = e.recoverRelayPeers
	e.relayCli.SetBatchHandler(e.handleCenterRelayedBatch)

	if _, system := opts.TUN.(tun.SystemDevice); system && !hasPendingExitResume(st) {
		// Restore host networking before dialing the coordinator, including
		// when a stopped node never calls Up.
		if err := e.clearSystemNetworkLocked(); err != nil {
			log.Printf("[engine] restore system network at startup: %v", err)
		}
	}
	if writer, ok := opts.TUN.(tun.PacketBatchWriter); ok && tun.AcceptsBorrowedPackets(opts.TUN) {
		if _, system := opts.TUN.(tun.SystemDevice); system {
			e.tunWriteCh = make(chan *tunWriteBatch, 32) // at most 8 MiB of full-sized batches
			e.tunWriteDone = make(chan struct{})
			go e.tunWriteLoop(writer)
		}
	}
	e.feedWake = make(chan struct{}, 1)
	go e.watchExitFeed()
	go e.tunReadLoop()
	return e, nil
}

// LocalAPIToken returns the persistent owner-only LocalAPI bearer token managed by State.
func (e *Engine) LocalAPIToken() string {
	return e.stateMgr.Get().LocalAPIToken
}

func (e *Engine) isRunning() bool {
	until := e.controlUntil.Load()
	return until != nil && time.Now().Before(*until)
}

func validateControlServerURL(rawURL string, requireTLS bool) (*url.URL, bool, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, false, fmt.Errorf("invalid serverUrl %q (expected https://host:port or http://127.0.0.1:port)", rawURL)
	}
	host := u.Hostname()
	isLoop := strings.EqualFold(host, "localhost")
	if ip, pErr := netip.ParseAddr(host); pErr == nil && ip.IsLoopback() {
		isLoop = true
	}
	if u.Scheme == "http" && !isLoop && requireTLS {
		return nil, false, fmt.Errorf("refusing plaintext http:// control URL %q over non-loopback network; use https:// (or pass --insecure-http for isolated lab testing)", rawURL)
	}
	return u, isLoop, nil
}

// Up authenticates with acktier-server, configures the virtual NIC, and starts background topology, NAT, & mesh loops.
func (e *Engine) Up(ctx context.Context, req UpRequest) (*types.NetMap, error) {
	e.sessionMu.Lock()
	authKey, networkID, importedTrust, err := e.configureEnrollmentLocked(req)
	if err != nil {
		e.sessionMu.Unlock()
		return nil, err
	}
	e.sessionEpoch++
	epoch := e.sessionEpoch
	e.sessionMu.Unlock()
	cur := e.stateMgr.Get()
	serverURL := strings.TrimRight(strings.TrimSpace(req.ServerURL), "/")
	if serverURL == "" {
		serverURL = cur.ServerURL
	}
	if serverURL == "" {
		return nil, errors.New("serverUrl is required")
	}

	allowInsecure := e.allowInsecureHTTP || req.AllowInsecureHTTP
	parsedURL, isLoopbackCtrl, err := validateControlServerURL(serverURL, !e.customHTTP && !allowInsecure)
	if err != nil {
		return nil, err
	}
	if req.TrustOnFirstUse && e.requireOwner && networkID == "" {
		if parsedURL.Scheme != "https" && !isLoopbackCtrl && !allowInsecure {
			return nil, errors.New("enrollment without pre-pinned owner trust requires HTTPS")
		}
		discovered, err := e.fetchOwnerTrust(ctx, state.NormalizeServerOrigin(serverURL))
		if err != nil {
			return nil, err
		}
		importedTrust = discovered
		networkID = discovered.NetworkID()
	}
	if err := e.applyListenersForUp(epoch, req.TransportListeners); err != nil {
		return nil, err
	}
	var (
		upBypassPrefixes []netip.Prefix
		upBypassDomains  []string
		upBypassDNS      []string
	)
	if req.ExitBypass != nil {
		if upBypassPrefixes, err = parseExitBypass(req.ExitBypass); err != nil {
			return nil, err
		}
	}
	if req.ExitBypassDomains != nil {
		if upBypassDomains, err = cnrules.NormalizeDomainRules(req.ExitBypassDomains); err != nil {
			return nil, err
		}
	}
	if req.ExitBypassDNS != nil {
		if upBypassDNS, err = parseExitBypassDNS(req.ExitBypassDNS, e.overlayPlan()); err != nil {
			return nil, err
		}
	}
	requestedExit := normalizeExitTarget(req.ExitNode)
	disableExit := req.ExitNode != "" && requestedExit == ""
	if requestedExit != "" && cur.ExitNode == "" {
		if err := e.preflightSystemExit(false); err != nil {
			return nil, err
		}
	}
	if e.underlay != nil && (disableExit || (cur.WantRunning && cur.ExitNode != "")) {
		needsUnderlayDNS := !isLoopbackCtrl && hostNeedsUnderlayDNS(parsedURL.Hostname())
		if err := e.prepareSystemNetworkForUp(epoch, !disableExit, needsUnderlayDNS); err != nil {
			return nil, err
		}
	}

	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = cur.Hostname
	}
	routes := req.AdvertisedRoutes
	if routes == nil {
		routes = cur.AdvertisedRoutes
	}

	relayMode := req.RelayMode
	if relayMode == "" {
		if req.CanRelay {
			relayMode = types.RelayModeOn
		} else if cur.RelayMode != "" {
			relayMode = cur.RelayMode
		} else if cur.CanRelay {
			relayMode = types.RelayModeOn
		} else {
			relayMode = types.RelayModeAuto
		}
	}
	maxMbps := req.MaxRelayMbps
	if maxMbps == 0 && cur.MaxRelayMbps > 0 {
		maxMbps = cur.MaxRelayMbps
	}

	if e.isPortMapEnabled() {
		e.refreshPortMappings(ctx)
	}

	_ = e.stateMgr.Update(func(s *state.ConfigState) {
		s.RelayMode = relayMode
		s.MaxRelayMbps = maxMbps
		s.CanRelay = (relayMode == types.RelayModeOn)
	})

	// A loopback control URL alone may be a local proxy for a remote control
	// server. Require an explicitly loopback-bound peer transport as well.
	hasLoopTransport := false
	for _, proto := range types.PeerTransports() {
		if drv := e.hub.Driver(proto); drv != nil && isLoopbackHostPort(drv.LocalAddr()) {
			hasLoopTransport = true
			break
		}
	}
	endpoints := e.collectLocalEndpoints()
	canRelay := e.effectiveCanRelay()
	regReq := types.RegisterRequest{
		MachineKey:       cur.MachineKey.Public(),
		NodeKey:          cur.NodeKey.Public(),
		AuthKey:          authKey,
		Hostname:         hostname,
		OS:               runtime.GOOS,
		IPv6Support:      tun.EnrollmentIPv6Support(e.tunDev),
		TransportPorts:   e.collectLocalTransportPorts(),
		Endpoints:        endpoints,
		AdvertisedRoutes: reportedRoutes(routes),
		CanRelay:         canRelay,
		MeshSourceRoute:  true,
		OwnerNetworkID:   networkID,
	}

	// Origin-scoped token lookup: NEVER send a saved NodeToken to a different control server!
	originToken := e.stateMgr.TokenForServer(serverURL)
	if originToken != "" {
		// Already registered with this origin; authenticate polling with the saved token
		// instead of re-sending a potentially one-time enrollment code.
		regReq.AuthKey = ""
	}
	if originToken == "" && authKey != "" {
		regReq.InviteRecovery = inviteRecovery(cur.MachineKey, authKey)
	}

	defer e.clearControlBootstrap()
	e.selector.RefreshPeerNetworks(e.tunDev.Name(), e.underlay)
	e.selector.SetAllowLoopback(isLoopbackCtrl && hasLoopTransport)

	regResp, err := e.registerNode(ctx, serverURL, regReq, originToken, cur)
	if err != nil {
		return nil, err
	}

	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if epoch != e.sessionEpoch {
		return nil, errors.New("node registration superseded by another session change")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-e.closedCh:
		return nil, net.ErrClosed
	default:
	}

	normOrigin := state.NormalizeServerOrigin(serverURL)
	var verified *owner.Verified
	var trustedRelay types.RelayNode
	if networkID != "" || importedTrust != nil {
		trustedRelay = ownerRelayForControl(parsedURL)
		nm, v, err := e.verifyOwnerMapLocked(regResp.NetMap, trustedRelay, importedTrust)
		if err != nil {
			if errors.Is(err, ErrAwaitingOwner) {
				if v != nil && !e.isDecentralizedActive() {
					e.suspendAuthorizationLocked()
				}
				if err := e.persistPendingOwnerToken(normOrigin, serverURL, hostname, regResp.NodeToken); err != nil {
					return nil, err
				}
			}
			return nil, err
		}
		verified = v
		regResp.NetMap = nm
	} else if regResp.NetMap.OwnerNetworkID != "" || regResp.NetMap.OwnerAuthorization != nil || !e.isOwnNetMap(regResp.NetMap) {
		return nil, errors.New("control server did not authorize this node in the configured trust mode")
	}
	if requestedExit != "" && hasDefaultRoute(regResp.NetMap.Self.ApprovedRoutes) {
		// Registration may have consumed a one-use invite. Keep its token for
		// the retry without applying the rejected exit or starting a session.
		if originToken == "" && regResp.NodeToken != "" {
			if err := e.persistPendingOwnerToken(normOrigin, serverURL, hostname, regResp.NodeToken); err != nil {
				return nil, err
			}
		}
		return nil, ErrSelfExitNodeConflict
	}
	exit := e.stateMgr.Get()
	sameExit := strings.EqualFold(requestedExit, exit.ExitNode) && normOrigin == state.NormalizeServerOrigin(exit.ServerURL)
	exitKey := exitTargetKey(regResp.NetMap, requestedExit)
	if sameExit && requestedExit != "" && !exit.ExitNodeKey.IsZero() {
		exitKey = exit.ExitNodeKey
	}
	if requestedExit != "" && !sameExit && exitKey.IsZero() {
		return nil, fmt.Errorf("peer %q not found or has no approved default route", requestedExit)
	}
	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		if state.NormalizeServerOrigin(s.ServerURL) != normOrigin {
			s.ControlRelays = nil
		}
		s.ServerURL = serverURL
		if s.Decentralized != nil {
			s.Decentralized.Enabled = false
		}
		if normOrigin != "" && regResp.NodeToken != "" {
			s.NodeTokens[normOrigin] = regResp.NodeToken
		}
		s.Hostname = hostname
		s.AdvertisedRoutes = routes
		if req.ExitNode != "" {
			s.ExitNode, s.ExitNodeKey = requestedExit, exitKey
		}
		if req.AllowLANAccess != nil {
			s.AllowLANAccess = *req.AllowLANAccess
		}
		if req.BlockDirectBypass != nil {
			s.BlockDirectBypass = *req.BlockDirectBypass
		}
		if req.ExitNoFallback != nil {
			s.ExitNoFallback = *req.ExitNoFallback && s.ExitNode != ""
		} else if s.ExitNode == "" {
			s.ExitNoFallback = false
		}
		if req.ExitBypass != nil {
			s.ExitBypass = upBypassPrefixes
		}
		if req.ExitBypassDomains != nil {
			s.ExitBypassDomains = upBypassDomains
		}
		if req.ExitBypassDNS != nil {
			s.ExitBypassDNS = upBypassDNS
		}
		s.RelayMode = relayMode
		s.MaxRelayMbps = maxMbps
		s.CanRelay = canRelay
		s.WantRunning = true
	}); err != nil {
		return nil, fmt.Errorf("persist node registration: %w", err)
	}

	e.stopSessionLocked()
	e.selector.SetAllowLoopback(isLoopbackCtrl && hasLoopTransport)

	runCtx, cancel := context.WithCancel(context.Background())
	e.controlCtx = runCtx
	e.mu.Lock()
	e.running = true
	e.runCancel = cancel
	e.setActiveControlHostLocked(parsedURL.Hostname())
	e.activeControlAddr = controlHostPort(parsedURL)
	e.mu.Unlock()
	e.clearControlBootstrap()

	if verified != nil {
		e.ownerRelay = trustedRelay
		err = e.installOwnerMapLocked(regResp.NetMap, verified)
	} else {
		err = e.applyNetMap(regResp.NetMap, true)
	}

	if len(regResp.NetMap.Relays) > 0 {
		r0 := regResp.NetMap.Relays[0]
		e.natDetector.SetSTUNServers(r0.STUNAddr, r0.STUNAltAddr)
		if r0.RelayAddr != "" {
			useRelayTLS := r0.UseTLS || strings.EqualFold(parsedURL.Scheme, "https")
			sni := r0.Host
			if sni == "" {
				sni = parsedURL.Hostname()
			}
			go e.relayCli.Run(runCtx, r0.RelayAddr, regResp.NodeToken, RelayTLSConfig{
				UseTLS:            useRelayTLS,
				ServerName:        sni,
				RootCAs:           e.rootCAs,
				EnforceNonLoopTLS: !e.customRelayDial && !allowInsecure,
			})
		}
	}
	if e.enableLANDiscovery {
		e.startLANDiscoveryLocked(runCtx, cur.NodeKey.Public())
	}
	if e.underlay != nil {
		go e.watchSystemNetwork(runCtx)
	} else {
		go e.watchExitDNSGuard(runCtx)
		if e.enableNetMonitor {
			nmMon := nat.NewNetMonitor(e.tunDev.Name(), e.netMonInterval, func(prev, curr string) {
				log.Printf("[engine] host network change detected (%s -> %s); roaming endpoints...", prev, curr)
				e.NotifyNetworkChange()
			})
			go nmMon.Run(runCtx)
		}
	}
	go e.mapStreamLoop(runCtx, serverURL, regResp.NodeToken)
	go e.watchControlLease(runCtx)
	go e.watchExitReachability(runCtx)
	go e.maintenanceLoop(runCtx, serverURL, regResp.NodeToken)
	e.requestImmediateHeartbeat()
	go e.warmPeerSessions(runCtx)

	if err != nil {
		return nil, err
	}
	return &regResp.NetMap, nil
}

// Down disconnects control stream, Center Relay, AND immediately tears down all E2EE sessions,
// direct peer stream connections, routing state, conntrack entries, and Gateway proxy flows!
func (e *Engine) Down() error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	e.sessionEpoch++
	e.stopSessionLocked()
	networkErr := e.clearSystemNetworkWithPolicyLocked(false)
	stateErr := e.stateMgr.Update(func(s *state.ConfigState) {
		s.WantRunning = false
	})
	return errors.Join(networkErr, stateErr)
}

func (e *Engine) stopSessionLocked() {
	e.controlUntil.Store(nil)
	e.controlCtx = nil
	if e.lanCancel != nil {
		e.lanCancel()
		e.lanCancel = nil
	}
	e.mu.Lock()
	cancel := e.runCancel
	e.runCancel = nil
	e.mapStreamCancel = nil
	e.running = false
	e.setActiveControlHostLocked("")
	e.activeControlAddr = ""
	e.exitConflictCleared = ""
	e.exitConflictPending = ""
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.stopDecentralizedLocked()
	e.ctrlMu.Lock()
	e.controlConnectionStatus = controlPaths{}
	e.ctrlMu.Unlock()
	if !e.customHTTP {
		e.httpClient.CloseIdleConnections()
	}
	e.relayCli.CloseCurrent()
	e.invalidateLocalInterfaceIPs()
	e.resetDirectBypassRuntime()
	e.clearAuthorizationLocked()
}

func (e *Engine) Close() error {
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	var closeErr error
	e.closeOnce.Do(func() {
		close(e.closedCh)
		e.sessionEpoch++
		e.stopSessionLocked()
		cfg := e.stateMgr.Get()
		keepKillSwitch := cfg.WantRunning && cfg.ExitNode != "" && cfg.ExitNoFallback
		closeErr = e.clearSystemNetworkWithPolicyLocked(keepKillSwitch)
		if e.kernelGateway != nil {
			closeErr = errors.Join(closeErr, e.kernelGateway.Sync(nil, nil, netip.Addr{}, types.Overlay{}))
		}
		if e.exitUpstream != nil {
			_ = e.exitUpstream.Close()
		}
		_ = e.gateway.Close()
		e.closeDirectBypassGateway()
		e.closeExitTCPProxyGateway()
		_ = e.dnsGateway.Close()
		_ = e.hub.Close()
		if e.tunWriteDone != nil {
			<-e.tunWriteDone
		}
		e.relayQueues.close()
		if e.ctrlProxy != nil {
			e.ctrlProxy.Close()
		}
		closeErr = errors.Join(closeErr, e.tunDev.Close())
	})
	return closeErr
}
