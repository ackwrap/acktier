package netstack

import (
	"context"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tcpbuf"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	gatewayNIC      tcpip.NICID = 1
	maxGatewayFlows             = 32768
	maxPendingTCP               = 1024
	maxPendingEcho              = 64
)

// DialStreamFunc dials an outbound TCP connection on the gateway host.
type DialStreamFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialTCPFlowFunc dials an outbound TCP flow with full overlay source/destination 4-tuple context.
type DialTCPFlowFunc func(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error)

// DialPacketFunc dials a connected UDP socket on the gateway host.
type DialPacketFunc func(ctx context.Context, network, address string) (net.Conn, error)

type GatewayOptions struct {
	// When supplied, inject asynchronously and discard queued packets
	// on a lease change. Unset for synchronous consumers like local DNS.
	ActiveLease   func() *time.Time
	MTU           int
	DialTCP       DialStreamFunc
	DialTCPFlow   DialTCPFlowFunc
	DialUDP       DialPacketFunc
	DialUDPFlow   DialTCPFlowFunc
	Underlay      *underlay.Network
	HostProtected func(netip.Addr) bool
	IsOverlayAddr func(netip.Addr) bool
	AllowFlow     func(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, proto uint8) bool
	SendBack      func([]byte)
	SendBackBatch func([][]byte)
	LocalService  func(netip.Addr) bool // Exclusively virtual destinations, never host-proxied.
}

// Gateway terminates overlay TCP and UDP in gVisor, then proxies the
// corresponding byte streams or datagrams over host sockets.
type Gateway struct {
	opts GatewayOptions

	mu      sync.RWMutex
	current *gatewayStack
	closed  bool
	probes  chan struct{}

	proxiedPkts  atomic.Uint64
	proxiedBytes atomic.Uint64
	blockedPkts  atomic.Uint64
}

type queuedPacket struct {
	lease  *time.Time
	proto  tcpip.NetworkProtocolNumber
	packet *stack.PacketBuffer
}

type gatewayStack struct {
	ingress    chan queuedPacket
	tcpBuffers tcpbuf.Budget
	bulkUDP    atomic.Int32
	ctx        context.Context
	cancel     context.CancelFunc
	stack      *stack.Stack
	link       *channel.Endpoint
	flows      map[flowTuple]*proxyFlow // guarded by Gateway.mu
	injection  sync.RWMutex             // excludes link input during teardown
	handshakes sync.WaitGroup           // additions are serialized by Gateway.mu
}

func NewGateway(opts GatewayOptions) *Gateway {
	if opts.MTU <= 0 || opts.MTU > 65535 {
		opts.MTU = tun.DefaultMTU
	}
	var dialer net.Dialer
	if opts.DialTCP == nil {
		opts.DialTCP = dialer.DialContext
	}
	if opts.DialUDP == nil {
		opts.DialUDP = dialer.DialContext
	}
	if opts.IsOverlayAddr == nil {
		opts.IsOverlayAddr = types.IsOverlayAddr
	}
	return &Gateway{opts: opts, probes: make(chan struct{}, maxPendingEcho)}
}

// IsForbiddenDestination rejects special, overlay and host-local destinations
// independently of the route table and ACLs.
func (g *Gateway) IsForbiddenDestination(dst netip.Addr) bool {
	return g.forbiddenAddress(dst) || (g.opts.LocalService == nil && g.opts.HostProtected != nil && g.opts.HostProtected(dst.Unmap()))
}

func (g *Gateway) forbiddenAddress(dst netip.Addr) bool {
	if g.opts.LocalService != nil {
		return !g.opts.LocalService(dst)
	}
	ip := dst.Unmap()
	return types.IsSpecialNonRoutableAddr(ip) || g.opts.IsOverlayAddr(ip)
}

func (g *Gateway) Stats() (packets, bytes uint64) {
	return g.proxiedPkts.Load(), g.proxiedBytes.Load()
}

func (g *Gateway) BlockedPackets() uint64 {
	return g.blockedPkts.Load()
}

// HandlePacket accepts decrypted packets whose source and destination routes
// have already been verified by the engine.
func (g *Gateway) HandlePacket(raw []byte) bool {
	p, err := pktutil.Parse(raw)
	if err != nil || p.SrcIP.Is4In6() || p.DstIP.Is4In6() {
		return false
	}
	// Host interface addresses are checked when admitting the flow and on
	// network changes, outside the per-packet hot path.
	if g.forbiddenAddress(p.DstIP) {
		g.blockedPkts.Add(1)
		return false
	}
	echo := p.IsEchoRequest()
	_, related := p.ICMPErrorQuote()
	switch p.Proto {
	case pktutil.ProtoTCP, pktutil.ProtoUDP:
		if p.DstPort == 0 {
			return false
		}
	case pktutil.ProtoICMPv4, pktutil.ProtoICMPv6:
		if !echo && !related {
			return false
		}
	default:
		return false
	}
	s := g.getStack()
	if s == nil {
		return false
	}
	g.proxiedPkts.Add(1)
	g.proxiedBytes.Add(uint64(len(raw)))
	if len(raw) > g.opts.MTU {
		if !related && g.opts.SendBack != nil && s.ctx.Err() == nil {
			g.opts.SendBack(pktutil.BuildPacketTooBig(raw, g.opts.MTU))
		}
		return true
	}
	if echo {
		g.forwardEcho(s, p)
		return true
	}
	proto := ipv4.ProtocolNumber
	if p.Version == 6 {
		proto = ipv6.ProtocolNumber
	}
	s.injection.RLock()
	defer s.injection.RUnlock()
	if s.ctx.Err() != nil {
		return false
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	if s.ingress != nil {
		item := queuedPacket{lease: g.opts.ActiveLease(), proto: proto, packet: packet}
		select {
		case s.ingress <- item:
		default:
			// Never let one saturated gateway stall every transport. The IP
			// packet is consumed here and cannot fall through to another route.
			packet.DecRef()
			g.blockedPkts.Add(1)
		}
		return true
	}
	defer packet.DecRef()
	s.link.InjectInbound(proto, packet)
	return true
}

// The stack is created only if this node actually forwards packets.
func (g *Gateway) getStack() *gatewayStack {
	g.mu.RLock()
	current, closed := g.current, g.closed
	g.mu.RUnlock()
	if closed {
		return nil
	}
	if current != nil {
		return current
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	if g.current != nil {
		return g.current
	}
	s, err := g.newStack()
	if err != nil {
		log.Printf("[gateway] initialize netstack: %s", err)
		return nil
	}
	if g.opts.ActiveLease != nil {
		s.ingress = make(chan queuedPacket, 512)
		go g.injectLoop(s)
	}
	g.current = s
	go g.writeReplies(s)
	return s
}

func (g *Gateway) injectLoop(s *gatewayStack) {
	for item := range s.ingress {
		s.injection.RLock()
		if s.ctx.Err() == nil && item.lease != nil && item.lease == g.opts.ActiveLease() && time.Now().Before(*item.lease) {
			s.link.InjectInbound(item.proto, item.packet)
		} else {
			g.blockedPkts.Add(1)
		}
		s.injection.RUnlock()
		item.packet.DecRef()
	}
}

func (g *Gateway) newStack() (*gatewayStack, tcpip.Error) {
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol},
	})
	s := &gatewayStack{
		stack: st, link: channel.New(4096, uint32(g.opts.MTU), ""), flows: make(map[flowTuple]*proxyFlow),
	}
	if err := st.CreateNIC(gatewayNIC, s.link); err != nil {
		st.Destroy()
		return nil, err
	}
	if err := st.SetPromiscuousMode(gatewayNIC, true); err != nil {
		st.Destroy()
		return nil, err
	}
	if err := st.SetSpoofing(gatewayNIC, true); err != nil {
		st.Destroy()
		return nil, err
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: gatewayNIC},
		{Destination: header.IPv6EmptySubnet, NIC: gatewayNIC},
	})
	sack := tcpip.TCPSACKEnabled(true)
	delay := tcpip.TCPDelayEnabled(false)
	var recovery tcpip.TCPRecovery
	retries := tcpip.TCPSynRetriesOption(3)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &delay)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &retries)
	forwardTCP := tcp.NewForwarder(st, tcp.MaxBufferSize, maxPendingTCP, func(req *tcp.ForwarderRequest) {
		g.forwardTCP(s, req)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, forwardTCP.HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		return g.forwardUDP(s, id, packet)
	})
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

func (g *Gateway) writeReplies(s *gatewayStack) {
	const maxReplyBatch = 64
	var views [maxReplyBatch]*buffer.View
	var raws [maxReplyBatch][]byte
	for {
		packet := s.link.ReadContext(s.ctx)
		if packet == nil {
			return
		}
		if g.opts.SendBackBatch == nil {
			reply := packet.ToView()
			packet.DecRef()
			if g.opts.SendBack != nil && s.ctx.Err() == nil {
				g.opts.SendBack(reply.AsSlice())
			}
			reply.Release()
			continue
		}
		v0 := packet.ToView()
		packet.DecRef()
		views[0] = v0
		raws[0] = v0.AsSlice()
		count := 1
		for count < maxReplyBatch {
			next := s.link.Read()
			if next == nil {
				break
			}
			v := next.ToView()
			next.DecRef()
			views[count] = v
			raws[count] = v.AsSlice()
			count++
		}
		if s.ctx.Err() == nil {
			g.opts.SendBackBatch(raws[:count])
		}
		for i := range count {
			views[i].Release()
			views[i] = nil
			raws[i] = nil
		}
	}
}

// RevalidateFlows terminates both established connections and dials that
// became unauthorized after a change to the authenticated network map.
func (g *Gateway) RevalidateFlows() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current == nil {
		return
	}
	for key, flow := range g.current.flows {
		if !g.allows(key) {
			flow.stop(false)
			delete(g.current.flows, key)
		}
	}
}

func (g *Gateway) allows(key flowTuple) bool {
	return !g.IsForbiddenDestination(key.dst) && (g.opts.AllowFlow == nil ||
		g.opts.AllowFlow(key.src, key.srcPort, key.dst, key.dstPort, key.proto))
}

func (g *Gateway) ResetFlows() {
	g.reset(false)
}

// ResetMatchingFlows cancels established and pending dials for just the
// affected sources and destinations, leaving the rest of the stack up.
func (g *Gateway) ResetMatchingFlows(matches func(src, dst netip.Addr) bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current == nil {
		return
	}
	for k, f := range g.current.flows {
		if matches(k.src, k.dst) {
			f.stop(false)
			delete(g.current.flows, k)
		}
	}
}

func (g *Gateway) Close() error {
	g.reset(true)
	return nil
}

func (g *Gateway) reset(closeGateway bool) {
	g.mu.Lock()
	g.closed = g.closed || closeGateway
	s := g.current
	g.current = nil
	if s == nil {
		g.mu.Unlock()
		return
	}
	s.cancel()
	for key, flow := range s.flows {
		flow.stop(false)
		delete(s.flows, key)
	}
	g.mu.Unlock()

	s.injection.Lock()
	if s.ingress != nil {
		close(s.ingress)
	}
	for _, ep := range s.stack.RegisteredEndpoints() {
		ep.Abort()
	}
	s.injection.Unlock()
	// A CreateEndpoint call that was already admitted can still be entering
	// gVisor. Keep its timers alive until it has returned.
	go func() {
		s.handshakes.Wait()
		s.stack.Destroy()
	}()
}
