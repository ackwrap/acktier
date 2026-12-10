package engine

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	benchNIC tcpip.NICID = 1
	mib                  = 1 << 20
	outerMSS             = 1448
)

type wanPublicConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *wanPublicConn) LocalAddr() net.Addr  { return c.local }
func (c *wanPublicConn) RemoteAddr() net.Addr { return c.remote }

type wanPublicListener struct {
	net.Listener
	publicAddr *net.TCPAddr
}

func wrapWANPublicListener(ln net.Listener, ip string, port int) *wanPublicListener {
	return &wanPublicListener{
		Listener:   ln,
		publicAddr: &net.TCPAddr{IP: net.ParseIP(ip).To4(), Port: port},
	}
}

func (l *wanPublicListener) Addr() net.Addr { return l.publicAddr }

func (l *wanPublicListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	_, portStr, _ := net.SplitHostPort(c.RemoteAddr().String())
	p, _ := strconv.Atoi(portStr)
	return &wanPublicConn{
		Conn:   c,
		local:  l.publicAddr,
		remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.1").To4(), Port: p},
	}, nil
}

// wanStreamProxy relays bytes between two real loopback *net.TCPConn sockets
// with configurable one-way propagation delay, bandwidth serialization limit,
// and deterministic per-direction outer-TCP segment loss (1-RTT HoL stall).
type wanStreamProxy struct {
	targetAddr string
	oneWay     time.Duration
	bps        float64
	ln         net.Listener

	mu           sync.Mutex
	lossRate     float64
	upRNG        *rand.Rand
	downRNG      *rand.Rand
	outerRetrans atomic.Uint64
	wireBytes    atomic.Uint64
}

func newWANStreamProxy(t *testing.T, targetAddr string, oneWay time.Duration, bps float64) *wanStreamProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &wanStreamProxy{targetAddr: targetAddr, oneWay: oneWay, bps: bps, ln: ln}
	p.reseed(0, 1)
	go p.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

func (p *wanStreamProxy) Addr() string { return p.ln.Addr().String() }

func (p *wanStreamProxy) reseed(lossRate float64, seed uint64) {
	p.mu.Lock()
	p.lossRate = lossRate
	p.upRNG = rand.New(rand.NewPCG(seed^0x1111, seed^0x9e3779b97f4a7c15))
	p.downRNG = rand.New(rand.NewPCG(seed^0x2222, seed^0xbf58476d1ce4e5b9))
	p.mu.Unlock()
	p.outerRetrans.Store(0)
	p.wireBytes.Store(0)
}

func (p *wanStreamProxy) shouldDropSegment(downstream bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lossRate <= 0 {
		return false
	}
	rng := p.upRNG
	if downstream {
		rng = p.downRNG
	}
	return rng.Float64() < p.lossRate
}

func (p *wanStreamProxy) acceptLoop() {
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
		go p.pipeHalf(sConn, cConn, false)
		go p.pipeHalf(cConn, sConn, true)
	}
}

func (p *wanStreamProxy) pipeHalf(dst, src net.Conn, downstream bool) {
	type chunk struct {
		at   time.Time
		data []byte
	}
	ch := make(chan chunk, 8192)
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

	buf := make([]byte, 32<<10)
	var txFree time.Time
	var holUntil time.Time
	var segBytes int
	for {
		n, err := src.Read(buf)
		if n > 0 {
			p.wireBytes.Add(uint64(n))
			now := time.Now()
			txEnd := now
			if p.bps > 0 {
				if txFree.After(now) {
					txEnd = txFree
				}
				txEnd = txEnd.Add(time.Duration(float64(n*8) / p.bps * float64(time.Second)))
				txFree = txEnd
				// Cap simulated kernel SO_SNDBUF absorption to ~50 ms of link serialization
				// (~625 KiB at 100 Mbps) so upstream senders (such as cn2rak relaying from
				// a 1 Gbps hop onto a 100 Mbps trans-Pacific hop) feel real TCP backpressure.
				if backlog := txFree.Sub(now) - 50*time.Millisecond; backlog > 0 {
					time.Sleep(backlog)
				}
			}
			deliverAt := txEnd.Add(p.oneWay)

			segBytes += n
			for segBytes >= outerMSS {
				segBytes -= outerMSS
				if p.shouldDropSegment(downstream) {
					p.outerRetrans.Add(1)
					stall := deliverAt.Add(2 * p.oneWay)
					if stall.After(holUntil) {
						holUntil = stall
					}
				}
			}
			if holUntil.After(deliverAt) {
				deliverAt = holUntil
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			ch <- chunk{at: deliverAt, data: cp}
		}
		if err != nil {
			close(ch)
			return
		}
	}
}

// simTCPStack wraps an isolated gVisor IPv4 + CUBIC/SACK TCP stack for the
// client application side and the remote HTTPS CDN side.
type simTCPStack struct {
	name   string
	mtu    int
	addr   netip.Addr
	st     *stack.Stack
	link   *channel.Endpoint
	closed chan struct{}
	once   sync.Once
}

func newSimTCPStack(name string, mtu int, prefix netip.Prefix) (*simTCPStack, error) {
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC},
	})
	sack := tcpip.TCPSACKEnabled(true)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	delay := tcpip.TCPDelayEnabled(false)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &delay)
	var recovery tcpip.TCPRecovery
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery)

	link := channel.New(8192, uint32(mtu), "")
	if err := st.CreateNIC(benchNIC, link); err != nil {
		st.Destroy()
		return nil, fmt.Errorf("%s CreateNIC: %s", name, err)
	}
	s := &simTCPStack{
		name:   name,
		mtu:    mtu,
		st:     st,
		link:   link,
		closed: make(chan struct{}),
	}
	if prefix.IsValid() {
		if err := s.setIPv4(prefix); err != nil {
			s.Close()
			return nil, err
		}
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: benchNIC}})
	return s, nil
}

func (s *simTCPStack) setIPv4(prefix netip.Prefix) error {
	ip := prefix.Addr().Unmap()
	if !ip.Is4() {
		return nil
	}
	if s.addr.IsValid() && s.addr != ip {
		_ = s.st.RemoveAddress(benchNIC, tcpip.AddrFromSlice(s.addr.AsSlice()))
	}
	s.addr = ip
	pa := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(ip.AsSlice()),
			PrefixLen: prefix.Bits(),
		},
	}
	if err := s.st.AddProtocolAddress(benchNIC, pa, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("%s AddProtocolAddress(%s): %s", s.name, prefix, err)
	}
	return nil
}

func (s *simTCPStack) injectIPv4(raw []byte) {
	select {
	case <-s.closed:
		return
	default:
	}
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), raw...))})
	s.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func (s *simTCPStack) pumpOutbound(ctx context.Context, forward func([]byte)) {
	for {
		pkt := s.link.ReadContext(ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		forward(v.AsSlice())
		v.Release()
	}
}

func (s *simTCPStack) retransmits() uint64 {
	return s.st.Stats().TCP.Retransmits.Value()
}

func (s *simTCPStack) dialTCP(ctx context.Context, _, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	ip := ap.Addr().Unmap()
	var wq waiter.Queue
	entry, writable := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)

	ep, tcpErr := s.st.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if tcpErr != nil {
		return nil, fmt.Errorf("NewEndpoint: %s", tcpErr)
	}
	connErr := ep.Connect(tcpip.FullAddress{NIC: benchNIC, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: ap.Port()})
	switch connErr.(type) {
	case nil:
	case *tcpip.ErrConnectStarted:
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-s.closed:
			ep.Close()
			return nil, net.ErrClosed
		case <-writable:
			if lErr := ep.LastError(); lErr != nil {
				ep.Close()
				return nil, fmt.Errorf("connect %s: %s", addr, lErr)
			}
		}
	default:
		ep.Close()
		return nil, fmt.Errorf("connect %s: %s", addr, connErr)
	}
	ep.SocketOptions().SetReceiveBufferSize(tcp.MaxBufferSize, false)
	ep.SocketOptions().SetSendBufferSize(tcp.MaxBufferSize, false)
	return gonet.NewTCPConn(&wq, ep), nil
}

type simTCPListener struct {
	*gonet.TCPListener
	stack *simTCPStack
	addr  *net.TCPAddr
}

func (l *simTCPListener) Addr() net.Addr { return l.addr }

func (l *simTCPListener) Accept() (net.Conn, error) {
	c, err := l.TCPListener.Accept()
	if err != nil {
		return nil, err
	}
	if la, ok := c.LocalAddr().(*net.TCPAddr); ok {
		if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			id := stack.TransportEndpointID{
				LocalAddress:  tcpip.AddrFromSlice(la.IP.To4()),
				LocalPort:     uint16(la.Port),
				RemoteAddress: tcpip.AddrFromSlice(ra.IP.To4()),
				RemotePort:    uint16(ra.Port),
			}
			if ep, ok := l.stack.st.FindTransportEndpoint(ipv4.ProtocolNumber, tcp.ProtocolNumber, id, benchNIC).(*tcp.Endpoint); ok && ep != nil {
				ep.SocketOptions().SetSendBufferSize(tcp.MaxBufferSize, false)
				ep.SocketOptions().SetReceiveBufferSize(tcp.MaxBufferSize, false)
			}
		}
	}
	return c, nil
}

func (s *simTCPStack) listenTCP(port uint16) (net.Listener, error) {
	var wq waiter.Queue
	ep, err := s.st.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		return nil, fmt.Errorf("listen endpoint: %s", err)
	}
	ep.SocketOptions().SetReuseAddress(true)
	if err := ep.Bind(tcpip.FullAddress{NIC: benchNIC, Addr: tcpip.AddrFromSlice(s.addr.AsSlice()), Port: port}); err != nil {
		ep.Close()
		return nil, fmt.Errorf("bind %s:%d: %s", s.addr, port, err)
	}
	if err := ep.Listen(128); err != nil {
		ep.Close()
		return nil, fmt.Errorf("listen: %s", err)
	}
	la, err := ep.GetLocalAddress()
	if err != nil {
		ep.Close()
		return nil, fmt.Errorf("GetLocalAddress: %s", err)
	}
	return &simTCPListener{
		TCPListener: gonet.NewTCPListener(s.st, &wq, ep),
		stack:       s,
		addr:        &net.TCPAddr{IP: s.addr.AsSlice(), Port: int(la.Port)},
	}, nil
}

func (s *simTCPStack) Close() error {
	s.once.Do(func() {
		close(s.closed)
		s.link.Close()
		s.st.Destroy()
	})
	return nil
}

// simClientTUN bridges a client Engine's TUN interface directly to a
// client-side gVisor TCP stack, recording inbound batch telemetry.
type simClientTUN struct {
	stack   *simTCPStack
	readCtx context.Context
	cancel  context.CancelFunc

	rxBatches atomic.Uint64
	rxPackets atomic.Uint64
}

func newSimClientTUN(mtu int) (*simClientTUN, error) {
	st, err := newSimTCPStack("client-app", mtu, netip.Prefix{})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &simClientTUN{stack: st, readCtx: ctx, cancel: cancel}, nil
}

func (d *simClientTUN) Name() string { return "sim-client-tun0" }
func (d *simClientTUN) MTU() int     { return d.stack.mtu }

func (d *simClientTUN) Configure(v4, _ netip.Prefix, _ []netip.Prefix) error {
	if v4.IsValid() {
		return d.stack.setIPv4(v4)
	}
	return nil
}

func (d *simClientTUN) ReadPacket(buf []byte) (int, error) {
	pkt := d.stack.link.ReadContext(d.readCtx)
	if pkt == nil {
		return 0, io.EOF
	}
	v := pkt.ToView()
	pkt.DecRef()
	n := copy(buf, v.AsSlice())
	v.Release()
	return n, nil
}

func (d *simClientTUN) TryReadPacket(buf []byte) (int, error) {
	pkt := d.stack.link.Read()
	if pkt == nil {
		return 0, nil
	}
	v := pkt.ToView()
	pkt.DecRef()
	n := copy(buf, v.AsSlice())
	v.Release()
	return n, nil
}

func (d *simClientTUN) WritePacket(pkt []byte) error {
	d.rxBatches.Add(1)
	d.rxPackets.Add(1)
	d.stack.injectIPv4(pkt)
	return nil
}

func (d *simClientTUN) WritePacketBatch(packets [][]byte, offset int) error {
	if len(packets) == 0 {
		return nil
	}
	d.rxBatches.Add(1)
	d.rxPackets.Add(uint64(len(packets)))
	for _, pkt := range packets {
		d.stack.injectIPv4(pkt[offset:])
	}
	return nil
}

func (d *simClientTUN) AcceptsBorrowedPackets(dev tun.Device) bool { return d == dev }

func (d *simClientTUN) Close() error {
	d.cancel()
	return d.stack.Close()
}

// simEgressTUN buffers CDN reply packets on the exit node, implementing
// tun.Device + tun.ReadyReader just like Linux /dev/net/tun (`acktier-egress`).
type simEgressTUN struct {
	mtu    int
	ch     chan []byte
	closed chan struct{}
	once   sync.Once
}

func newSimEgressTUN(mtu int) *simEgressTUN {
	return &simEgressTUN{mtu: mtu, ch: make(chan []byte, 8192), closed: make(chan struct{})}
}

func (d *simEgressTUN) Name() string                                               { return "acktier-egress" }
func (d *simEgressTUN) MTU() int                                                   { return d.mtu }
func (d *simEgressTUN) Configure(netip.Prefix, netip.Prefix, []netip.Prefix) error { return nil }

func (d *simEgressTUN) pushFromCDN(raw []byte) {
	owned := append([]byte(nil), raw...)
	select {
	case d.ch <- owned:
	case <-d.closed:
	default:
	}
}

func (d *simEgressTUN) ReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-d.ch:
		return copy(buf, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *simEgressTUN) TryReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-d.ch:
		return copy(buf, pkt), nil
	default:
		return 0, nil
	}
}

func (d *simEgressTUN) WritePacket([]byte) error { return nil }

func (d *simEgressTUN) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// simKernelForwarder reproduces Linux kernelforward L3 packet forwarding:
// zero TCP termination on the exit node; outbound L3 packets forward directly
// to the local CDN stack, and CDN reply packets enter egressDev where
// readReplies delivers them back into the exit Engine.
type simKernelForwarder struct {
	dev          *simEgressTUN
	cdn          *simTCPStack
	uplink       *simTCPStack
	deliver      func([]byte)
	deliverBatch func([][]byte)
	active       atomic.Bool
	pkts         atomic.Uint64
}

func newSimKernelForwarder(mtu int, cdn, uplink *simTCPStack, deliver func([]byte), deliverBatch func([][]byte)) (*simKernelForwarder, context.CancelFunc) {
	dev := newSimEgressTUN(mtu)
	ctx, cancel := context.WithCancel(context.Background())
	var uplinkIP [4]byte
	hasUplink := uplink != nil && uplink.addr.Is4()
	if hasUplink {
		uplinkIP = uplink.addr.As4()
		go uplink.pumpOutbound(ctx, cdn.injectIPv4)
	}
	go cdn.pumpOutbound(ctx, func(raw []byte) {
		if hasUplink && len(raw) >= 20 && raw[0]>>4 == 4 &&
			raw[16] == uplinkIP[0] && raw[17] == uplinkIP[1] && raw[18] == uplinkIP[2] && raw[19] == uplinkIP[3] {
			uplink.injectIPv4(raw)
			return
		}
		dev.pushFromCDN(raw)
	})
	kf := &simKernelForwarder{
		dev:          dev,
		cdn:          cdn,
		uplink:       uplink,
		deliver:      deliver,
		deliverBatch: deliverBatch,
	}
	kf.active.Store(true)
	go kf.readReplies()
	stop := func() {
		kf.active.Store(false)
		cancel()
		_ = dev.Close()
	}
	return kf, stop
}

func (f *simKernelForwarder) readReplies() {
	if f.deliverBatch != nil {
		kernelforward.ReadReplyBursts(f.dev, func(pkts [][]byte) {
			if f.active.Load() {
				f.deliverBatch(pkts)
			}
		})
		return
	}
	buf := make([]byte, 65535)
	for {
		n, err := f.dev.ReadPacket(buf)
		if err != nil {
			return
		}
		if f.active.Load() && f.deliver != nil {
			f.deliver(buf[:n])
		}
	}
}

func (f *simKernelForwarder) Sync(routes []netip.Prefix, _ []types.FilterRule, _ netip.Addr, _ types.Overlay) error {
	f.active.Store(len(routes) > 0)
	return nil
}

func (f *simKernelForwarder) HandlePacket(raw []byte) bool {
	if len(raw) < 20 || !f.active.Load() {
		return false
	}
	f.pkts.Add(1)
	f.cdn.injectIPv4(raw)
	return true
}

func (f *simKernelForwarder) HandlePacketBatch(packets [][]byte, offset int) {
	for _, pkt := range packets {
		f.HandlePacket(pkt[offset:])
	}
}

func (f *simKernelForwarder) Active() bool                         { return f.active.Load() }
func (f *simKernelForwarder) OwnsReturnRoute(underlay.Route) bool { return false }
func (f *simKernelForwarder) Stats() uint64                        { return f.pkts.Load() }

func httptestNewServer(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}
