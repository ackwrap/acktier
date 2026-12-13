// Package client provides the public Go SDK for embedding an AckTier overlay node,
// controlling a local acktierd daemon over LocalAPI, or managing an acktier-server control plane.
package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/engine"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/localapi"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

// TUNMode specifies how an embedded Node attaches its L3 virtual interface.
type TUNMode string

const (
	TUNAuto   TUNMode = "auto"   // Try OS virtual NIC (Wintun/TUN/utun), fallback to memory NIC
	TUNSystem TUNMode = "os"     // Require OS virtual NIC (Administrator/root privileges)
	TUNMemory TUNMode = "memory" // Pure userspace in-memory NIC (no privileges required)
	TUNCustom TUNMode = "custom" // Caller supplies a custom PacketDevice (e.g. Android/iOS VPN fd or acknet stack)
)

// DefaultControlLeaseTTL is how long a node keeps its last authorized NetMap while control is unreachable.
const DefaultControlLeaseTTL = engine.DefaultControlLeaseTTL

// PacketDevice allows SDK consumers to plug in a custom L3 packet interface (such as mobile VPN fds or userspace stacks).
type PacketDevice = tun.Device

// Re-export core status & diagnostic structs so SDK consumers never touch internal packages.
type (
	StatusResponse   = engine.StatusResponse
	PeerStatus       = engine.PeerStatus
	MeshStatusReport = engine.MeshStatusReport
	MeshRouteInfo    = engine.MeshRouteInfo
	NetCheckReport   = engine.NetCheckReport
	PingResult       = engine.PingResult
	UpOptions        = engine.UpRequest
	ExitNodeOptions  = engine.ExitNodeOptions
)

// EventType describes lifecycle notifications emitted to SDK subscribers.
type EventType string

const (
	EventUp          EventType = "up"
	EventDown        EventType = "down"
	EventExitChanged EventType = "exit_node_changed"
)

// Event is delivered to callbacks registered via Node.Subscribe.
type Event struct {
	Type   EventType
	Status StatusResponse
}

// NodeConfig configures an embedded AckTier client node.
type NodeConfig struct {
	// PersistRuntimeDefaults synchronizes validated live changes to host-owned startup settings.
	PersistRuntimeDefaults func(RuntimeConfigUpdate) error
	// StatePath persists MachineKey, NodeKey, and session token. Leave empty for ephemeral in-memory identity.
	StatePath string
	Hostname  string

	TUNMode       TUNMode
	InterfaceName string // System TUN name on Linux/Windows (empty uses "acktier"); macOS assigns utunN.
	MTU           int
	CustomTUN     PacketDevice

	// Multi-protocol listen addresses (e.g. "0.0.0.0:0" to auto-bind, or "" to disable a protocol).
	UDPListenAddr    string
	TCPListenAddr    string
	HY2ListenAddr    string
	AnyTLSListenAddr string
	// UseSavedTransportListeners allows authenticated LocalAPI users to persist
	// changes for the next Up. Embedded hosts normally own these settings.
	UseSavedTransportListeners bool
	// AllowLiveTransportListeners lets a host that owns persistence rebind
	// listeners through LocalAPI without writing them to the node profile.
	AllowLiveTransportListeners bool

	// Optional socket hooks for direct peer transports. Each nil hook keeps
	// the default socket behavior. The node closes the sockets returned by
	// the hooks. AckTier's system exit capture requires its managed sockets.
	//
	// Listen opens TCP and AnyTLS listeners using network "tcp".
	// ListenPacket opens UDP and HY2 listeners using network "udp".
	// DialContext opens TCP connections for TCP and AnyTLS, and connected
	// UDP sockets for HY2. Ordinary UDP sends from its listening socket.
	Listen       func(network, address string) (net.Listener, error)
	ListenPacket func(network, address string) (net.PacketConn, error)
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)

	// ControlDial opens direct center and decentralized rendezvous connections.
	// Set it explicitly on hosts that manage control sockets. A custom HTTPClient
	// keeps its own HTTP transport. DialContext is only for peer transports.
	ControlDial func(ctx context.Context, network, address string) (net.Conn, error)

	EnableUPnP               bool
	EnableLANDiscovery       bool
	EnableNetMonitor         bool
	EnablePublicSTUNFallback bool
	PublicSTUNServers        []string
	DisableUDP               bool
	HoldPeerTransport        bool
	TLSCAFile                string
	AllowInsecureHTTP        bool
	LocalAPIAddr             string
	BlackholeProbeAfter      time.Duration
	BlackholeTimeout         time.Duration
	NetMonitorInterval       time.Duration
	ControlLeaseTTL          time.Duration       // Stale NetMap grace period (0 uses DefaultControlLeaseTTL; minimum 1m).
	OwnerTrustFile           string              // Out-of-band public trust configuration; pin is retained in StatePath.
	RequireOwner             bool                // Refuse to connect without a pinned owner.
	DeferOwnerCheckUntilUp   bool                // Allow standby startup before owner trust is provisioned; enforce on Up.
	ExitForwarding           string              // Gateway forwarding mode: "auto", "userspace", or "kernel".
	KernelForwarding         bool                // Force native forwarding for this Linux gateway.
	ExitTCPProxy             bool                // Experimental opt-in: terminate outbound exit TCP locally and multiplex streams to the exit node.
	ExitUpstream             *ExitUpstreamConfig // Optional exit-node upstream SOCKS5 proxy pool configuration.
	InitialExitOptions       *ExitNodeOptions    // Optional startup exit/bypass overrides validated and persisted before Engine init.

	// Optional custom dialers/transports for custom host environments or sandboxed testing.
	CustomUDPConn  net.PacketConn // Takes precedence over ListenPacket for ordinary UDP.
	HTTPClient     *http.Client
	RelayDial      func(ctx context.Context, network, address string) (net.Conn, error)
	GatewayTCPDial func(ctx context.Context, network, address string) (net.Conn, error)
	GatewayUDPDial func(ctx context.Context, network, address string) (net.Conn, error)
}

// DefaultNodeConfig returns production-ready defaults with UDP, TCP, HY2, and AnyTLS.
func DefaultNodeConfig(statePath string) NodeConfig {
	cfg := NodeConfig{
		StatePath:                statePath,
		TUNMode:                  TUNAuto,
		InterfaceName:            tun.DefaultInterfaceName,
		MTU:                      tun.DefaultMTU,
		EnableUPnP:               true,
		EnableLANDiscovery:       true,
		EnableNetMonitor:         true,
		EnablePublicSTUNFallback: true,
		ControlLeaseTTL:          DefaultControlLeaseTTL,
		ExitForwarding:           string(kernelforward.ModeAuto),
	}
	cfg.SetTransportListeners(DefaultTransportListeners())
	return cfg
}

// Node is an embeddable AckTier overlay client instance that can run inside any Go application or custom GUI.
type Node struct {
	eng      *engine.Engine
	apiSrv   *localapi.Server
	stateMgr *state.Manager
	tunDev   tun.Device
	hub      *transport.Hub
	underlay *underlay.Network
	hostDial transport.StreamDialFunc

	subMu       sync.RWMutex
	subscribers map[uint64]func(Event)
	nextSubID   uint64
}

var createOSDevice = tun.CreateOSDevice

// NewNode constructs and initializes a new embedded AckTier client Node.
func NewNode(cfg NodeConfig) (*Node, error) {
	stMgr, err := state.LoadOrCreate(cfg.StatePath)
	if err != nil {
		return nil, fmt.Errorf("client: load state: %w", err)
	}
	if cfg.Hostname != "" {
		_ = stMgr.Update(func(s *state.ConfigState) {
			s.Hostname = cfg.Hostname
		})
	}
	if cfg.InitialExitOptions != nil {
		if err := engine.ApplyInitialExitOptionsToState(stMgr, *cfg.InitialExitOptions); err != nil {
			return nil, fmt.Errorf("client: apply initial exit options: %w", err)
		}
	}

	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = tun.DefaultMTU
	}

	var tunDev tun.Device
	switch cfg.TUNMode {
	case TUNCustom:
		if cfg.CustomTUN == nil {
			return nil, fmt.Errorf("client: CustomTUN is required when TUNMode is TUNCustom")
		}
		tunDev = cfg.CustomTUN
	case TUNMemory:
		tunDev = tun.NewMemoryDevice("acktier-mem0", mtu)
	case TUNSystem:
		tunDev, err = createOSDevice(cfg.InterfaceName, mtu)
		if err != nil {
			return nil, err
		}
	default: // TUNAuto
		tunDev, err = createOSDevice(cfg.InterfaceName, mtu)
		if err != nil {
			if savedExit := stMgr.Get().ExitNode; savedExit != "" {
				return nil, fmt.Errorf("client: saved exit node %q requires system TUN device (refusing fallback to memory TUN): %w", savedExit, err)
			}
			tunDev = tun.NewMemoryDevice("acktier-mem0", mtu)
		}
	}

	hub := transport.NewHub()
	listen := net.Listen
	listenPacket := net.ListenPacket
	var physical *underlay.Network
	var streamDial transport.StreamDialFunc
	if _, ok := tunDev.(tun.SystemDevice); ok {
		physical = underlay.New(tunDev.Name())
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = physical.Refresh(ctx)
		cancel()
		listen = func(network, address string) (net.Listener, error) {
			return physical.Listen(context.Background(), network, address)
		}
		listenPacket = func(network, address string) (net.PacketConn, error) {
			return physical.ListenPacket(context.Background(), network, address)
		}
		streamDial = physical.DialContext
	}
	if cfg.Listen != nil {
		listen = cfg.Listen
	}
	if cfg.ListenPacket != nil {
		listenPacket = cfg.ListenPacket
	}
	eng, err := engine.New(engine.Options{
		PersistRuntimeDefaults:   cfg.PersistRuntimeDefaults,
		State:                    stMgr,
		TUN:                      tunDev,
		Hub:                      hub,
		HTTPClient:               cfg.HTTPClient,
		ControlDial:              cfg.ControlDial,
		RelayDial:                cfg.RelayDial,
		GatewayTCPDial:           cfg.GatewayTCPDial,
		GatewayUDPDial:           cfg.GatewayUDPDial,
		TLSCAFile:                cfg.TLSCAFile,
		AllowInsecureHTTP:        cfg.AllowInsecureHTTP,
		LocalAPIAddr:             cfg.LocalAPIAddr,
		DisableUDP:               cfg.DisableUDP,
		HoldPeerTransport:        cfg.HoldPeerTransport,
		EnableLANDiscovery:       cfg.EnableLANDiscovery,
		EnablePortMap:            cfg.EnableUPnP,
		EnableNetMonitor:         cfg.EnableNetMonitor,
		EnablePublicSTUNFallback: cfg.EnablePublicSTUNFallback,
		PublicSTUNServers:        append([]string(nil), cfg.PublicSTUNServers...),
		BlackholeProbeAfter:      cfg.BlackholeProbeAfter,
		BlackholeTimeout:         cfg.BlackholeTimeout,
		NetMonitorInterval:       cfg.NetMonitorInterval,
		ControlLeaseTTL:          cfg.ControlLeaseTTL,
		OwnerTrustFile:           cfg.OwnerTrustFile,
		RequireOwner:             cfg.RequireOwner,
		DeferOwnerCheckUntilUp:   cfg.DeferOwnerCheckUntilUp,
		Underlay:                 physical,
		UnmanagedUnderlay:        cfg.CustomUDPConn != nil || cfg.Listen != nil || cfg.ListenPacket != nil || cfg.DialContext != nil || cfg.ControlDial != nil,
		ExitForwarding:           kernelforward.Mode(cfg.ExitForwarding),
		KernelForwarding:         cfg.KernelForwarding,
		ExitTCPProxy:             cfg.ExitTCPProxy,
		ExitUpstream:             cfg.ExitUpstream,
	})
	if err != nil {
		_ = tunDev.Close()
		return nil, err
	}

	binder := &listenerBinder{
		engine: eng, hub: hub, listen: listen, listenPacket: listenPacket,
		streamDial: streamDial, hostDial: cfg.DialContext, customUDP: cfg.CustomUDPConn, disableUDP: cfg.DisableUDP,
	}
	eng.SetListenerBackend(TransportListeners{
		UDP: cfg.UDPListenAddr, HY2: cfg.HY2ListenAddr, AnyTLS: cfg.AnyTLSListenAddr, TCP: cfg.TCPListenAddr,
	}, cfg.UseSavedTransportListeners, cfg.AllowLiveTransportListeners, binder.apply)

	return &Node{
		eng:         eng,
		apiSrv:      localapi.NewServer(eng, eng.LocalAPIToken()),
		stateMgr:    stMgr,
		tunDev:      tunDev,
		hub:         hub,
		underlay:    physical,
		hostDial:    cfg.DialContext,
		subscribers: make(map[uint64]func(Event)),
	}, nil
}

// AttachUDPConn registers an existing net.PacketConn as the UDP direct transport on this Node.
func (n *Node) AttachUDPConn(conn net.PacketConn) {
	if conn != nil {
		if n.underlay != nil {
			socket, ok := conn.(syscall.Conn)
			if !ok || n.underlay.ProtectListener(socket, conn.LocalAddr()) != nil {
				if !n.eng.AllowUnmanagedUnderlay() {
					return
				}
			}
		}
		n.eng.RegisterUDPConn(conn)
	}
}

// AttachTCPListener registers an existing net.Listener and optional dialer as
// the TCP direct transport. A nil dialer uses NodeConfig.DialContext or the
// normal socket behavior when the host did not provide one.
func (n *Node) AttachTCPListener(ln net.Listener, dial func(ctx context.Context, network, addr string) (net.Conn, error)) {
	if dial == nil && n.hostDial != nil {
		dial = peerDialWithProtocol(types.ProtoTCP, n.hostDial)
	}
	if n.underlay != nil {
		if dial != nil && !n.eng.AllowUnmanagedUnderlay() {
			return
		}
		if ln != nil {
			socket, ok := ln.(syscall.Conn)
			if !ok || n.underlay.ProtectListener(socket, ln.Addr()) != nil {
				if !n.eng.AllowUnmanagedUnderlay() {
					return
				}
			}
		}
		if dial == nil {
			dial = n.underlay.DialContext
		}
	}
	n.hub.Register(transport.NewTCPDriver(ln, dial, n.eng.OnTransportPacket))
}

// ErrAwaitingOwner indicates that active signed membership is unavailable. It
// can mean a pending enrollment, an expired authorization, or a withdrawal.
// It does not indicate that a new join request was submitted.
var ErrAwaitingOwner = engine.ErrAwaitingOwner

// Up authenticates with the control plane and joins the AckTier mesh network.
func (n *Node) Up(ctx context.Context, opts UpOptions) (*types.NetMap, error) {
	nm, err := n.eng.Up(ctx, opts)
	if err != nil {
		return nil, err
	}
	n.emit(EventUp)
	return nm, nil
}

// Down disconnects the overlay session without destroying the Node instance.
func (n *Node) Down() {
	_ = n.eng.Down()
	n.emit(EventDown)
}

// Close shuts down all transports, background workers, and the underlying TUN device.
func (n *Node) Close() error {
	return n.eng.Close()
}

func (n *Node) Status() StatusResponse                      { return n.eng.Status() }
func (n *Node) MeshStatus() MeshStatusReport                { return n.eng.MeshStatus() }
func (n *Node) NetCheck(ctx context.Context) NetCheckReport { return n.eng.NetCheck(ctx) }
func (n *Node) Ping(ctx context.Context, peer string) (*PingResult, error) {
	return n.eng.PingPeer(ctx, peer)
}

// LookupDNS resolves a node name or MagicDNS FQDN into its virtual IPv4 and IPv6 addresses.
func (n *Node) LookupDNS(host string) (ipv4, ipv6 netip.Addr, fqdn string, ok bool) {
	v4Str, v6Str, full, found := n.eng.LookupDNS(host)
	if !found {
		return netip.Addr{}, netip.Addr{}, "", false
	}
	v4, _ := netip.ParseAddr(v4Str)
	v6, _ := netip.ParseAddr(v6Str)
	return v4, v6, full, true
}

// SetExitNode dynamically enables or clears ("none" / "") global Exit Node routing.
func (n *Node) SetExitNode(peer string) error {
	return n.SetExitNodeOptions(peer, nil)
}

func (n *Node) SetPeerTransport(peer string, proto types.TransportProto) error {
	return n.eng.SetPeerTransport(peer, proto)
}

// SetPeerRelay selects the first transit peer or restores automatic routing with "auto".
func (n *Node) SetPeerRelay(peer, via string) error {
	return n.eng.SetPeerRelay(peer, via)
}

// SetPeerRelayPath configures a multi-hop relay chain and optional per-hop transport protocols.
func (n *Node) SetPeerRelayPath(peer, via string, hops []types.PeerRelayHopSpec) error {
	return n.eng.SetPeerRelayPath(peer, via, hops)
}

// SetHostname persists a new device display name and immediately reports it to
// the active control server without interrupting running data-plane tunnels.
func (n *Node) SetHostname(ctx context.Context, hostname string) error {
	return n.eng.SetHostname(ctx, hostname)
}

// SetExitNodeOptions changes the exit and optionally the local LAN bypass.
func (n *Node) SetExitNodeOptions(peer string, allowLAN *bool) error {
	if err := n.eng.SetExitNodeOptions(peer, allowLAN); err != nil {
		return err
	}
	n.emit(EventExitChanged)
	return nil
}

// ApplyExitNodeOptions validates, persists, and hot-applies exit-node selection,
// guards, and IP/domain/CN/DNS direct-bypass options on the embedded Node.
func (n *Node) ApplyExitNodeOptions(opts ExitNodeOptions) error {
	if err := n.eng.ApplyExitNodeOptions(opts); err != nil {
		return err
	}
	n.emit(EventExitChanged)
	return nil
}

// NotifyNetworkChange immediately triggers STUN refresh, control heartbeat, and peer roaming probes
// (ideal when mobile/desktop OS hooks detect Wi-Fi / cellular handoff).
func (n *Node) NotifyNetworkChange() {
	n.eng.NotifyNetworkChange()
}

// LocalAPIToken returns the owner-only bearer token required to authenticate with LocalAPIHandler.
func (n *Node) LocalAPIToken() string {
	return n.eng.LocalAPIToken()
}

// LocalAPIHandler returns an authenticated http.Handler exposing the `/local/v1/*` IPC endpoints.
func (n *Node) LocalAPIHandler() http.Handler {
	if n.apiSrv == nil {
		n.apiSrv = localapi.NewServer(n.eng, n.eng.LocalAPIToken())
	}
	return n.apiSrv.Handler()
}

// LogWriter returns an io.Writer that tees daemon log lines into LocalAPI's live log buffer and /local/v1/watch stream.
func (n *Node) LogWriter() io.Writer {
	if n.apiSrv == nil {
		n.apiSrv = localapi.NewServer(n.eng, n.eng.LocalAPIToken())
	}
	return n.apiSrv.LogBuffer()
}

// Subscribe registers an event listener for node state transitions and returns an unsubscribe function.
func (n *Node) Subscribe(fn func(Event)) func() {
	n.subMu.Lock()
	n.nextSubID++
	id := n.nextSubID
	n.subscribers[id] = fn
	n.subMu.Unlock()

	return func() {
		n.subMu.Lock()
		delete(n.subscribers, id)
		n.subMu.Unlock()
	}
}

func (n *Node) emit(evType EventType) {
	if n.apiSrv != nil {
		n.apiSrv.NotifyWatchers()
	}
	st := n.eng.Status()
	n.subMu.RLock()
	subs := make([]func(Event), 0, len(n.subscribers))
	for _, fn := range n.subscribers {
		subs = append(subs, fn)
	}
	n.subMu.RUnlock()

	ev := Event{Type: evType, Status: st}
	for _, fn := range subs {
		fn(ev)
	}
}
