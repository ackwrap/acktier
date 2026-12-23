package netstack

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const udpIdleTimeout = 2 * time.Minute

type flowTuple struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	proto            uint8
}

func tupleFor(id stack.TransportEndpointID, proto uint8) flowTuple {
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return flowTuple{src, dst, id.RemotePort, id.LocalPort, proto}
}

type proxyFlow struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	host   net.Conn
	ep     tcpip.Endpoint
}

func (f *proxyFlow) setHost(host net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctx.Err() != nil {
		_ = host.Close()
		return false
	}
	f.host = host
	return true
}

func (f *proxyFlow) setEndpoint(ep tcpip.Endpoint) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ctx.Err() != nil {
		ep.Abort()
		return false
	}
	f.ep = ep
	return true
}

func (f *proxyFlow) stop(graceful bool) {
	f.cancel()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.host != nil {
		_ = f.host.Close()
		f.host = nil
	}
	if f.ep != nil {
		if graceful {
			f.ep.Close()
		} else {
			f.ep.Abort()
		}
		f.ep = nil
	}
}

func (g *Gateway) startFlow(s *gatewayStack, key flowTuple) *proxyFlow {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current != s || len(s.flows) >= maxGatewayFlows || s.flows[key] != nil {
		return nil
	}
	if !g.allows(key) {
		g.blockedPkts.Add(1)
		return nil
	}
	ctx, cancel := context.WithCancel(s.ctx)
	flow := &proxyFlow{ctx: ctx, cancel: cancel}
	s.flows[key] = flow
	return flow
}

func (g *Gateway) finishFlow(s *gatewayStack, key flowTuple, f *proxyFlow, graceful bool) {
	f.stop(graceful)
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.flows[key] == f {
		delete(s.flows, key)
	}
}

func (g *Gateway) forwardTCP(s *gatewayStack, req *tcp.ForwarderRequest) {
	key := tupleFor(req.ID(), pktutil.ProtoTCP)
	flow := g.startFlow(s, key)
	if flow == nil {
		req.Complete(false)
		return
	}
	graceful := false
	defer func() { g.finishFlow(s, key, flow, graceful) }()

	ctx, cancel := context.WithTimeout(flow.ctx, 5*time.Second)
	var (
		host net.Conn
		err  error
	)
	if g.opts.DialTCPFlow != nil {
		host, err = g.opts.DialTCPFlow(ctx, netip.AddrPortFrom(key.src.Unmap(), key.srcPort), netip.AddrPortFrom(key.dst.Unmap(), key.dstPort))
	} else {
		host, err = g.opts.DialTCP(ctx, "tcp", netip.AddrPortFrom(key.dst.Unmap(), key.dstPort).String())
	}
	cancel()
	if err != nil {
		g.mu.Lock()
		req.Complete(g.current == s && flow.ctx.Err() == nil)
		g.mu.Unlock()
		return
	}
	if !flow.setHost(host) {
		req.Complete(false)
		return
	}

	g.mu.Lock()
	if g.current != s || s.flows[key] != flow {
		g.mu.Unlock()
		req.Complete(false)
		return
	}
	s.handshakes.Add(1)
	g.mu.Unlock()
	var wq waiter.Queue
	ep, stackErr := req.CreateEndpoint(&wq)
	req.Complete(false)
	if stackErr != nil {
		s.handshakes.Done()
		return
	}
	accepted := flow.setEndpoint(ep)
	s.handshakes.Done()
	if !accepted {
		return
	}
	ep.SocketOptions().SetKeepAlive(true)
	ep.SocketOptions().SetSendBufferSize(tcp.MaxBufferSize, false)
	ep.SocketOptions().SetReceiveBufferSize(tcp.MaxBufferSize, false)
	keepAlive := tcpip.KeepaliveIdleOption(2 * time.Minute)
	_ = ep.SetSockOpt(&keepAlive)
	overlay := s.tcpBuffers.Wrap(gonet.NewTCPConn(&wq, ep), ep.(*tcp.Endpoint), s.ctx.Done())
	graceful = bridgeTCP(flow, overlay, host)
}

func bridgeTCP(flow *proxyFlow, overlay, host net.Conn) bool {
	copyHalf := func(dst, src net.Conn) error {
		_, err := io.Copy(dst, src)
		if err == nil {
			if halfCloser, ok := dst.(interface{ CloseWrite() error }); ok {
				err = halfCloser.CloseWrite()
			}
		}
		if err != nil {
			flow.stop(false)
		}
		return err
	}

	upstream := make(chan error, 1)
	go func() { upstream <- copyHalf(host, overlay) }()
	downstream := copyHalf(overlay, host)
	return <-upstream == nil && downstream == nil
}

func (g *Gateway) forwardUDP(s *gatewayStack, id stack.TransportEndpointID, p *stack.PacketBuffer) bool {
	udpHeader := header.UDP(p.TransportHeader().Slice())
	lengthOK, checksumOK := header.UDPValid(udpHeader, p.Data().Checksum, uint16(p.Data().Size()),
		p.NetworkProtocolNumber, id.RemoteAddress, id.LocalAddress, p.RXChecksumValidated)
	if !lengthOK || !checksumOK {
		return true
	}
	key := tupleFor(id, pktutil.ProtoUDP)
	flow := g.startFlow(s, key)
	if flow == nil {
		return true
	}
	// Consume the borrowed packet during injection. Registering the endpoint
	// here also lets the next datagram queue while the host socket is dialed.
	req := udp.NewForwarderRequest(s.stack, id, p)
	var wq waiter.Queue
	ep, err := req.CreateEndpoint(&wq)
	if err != nil || !flow.setEndpoint(ep) {
		g.finishFlow(s, key, flow, false)
		return true
	}
	overlay := &gatewayUDPConn{Conn: gonet.NewUDPConn(&wq, ep), opts: ep.SocketOptions(), used: &s.bulkUDP}
	go g.proxyUDP(s, key, flow, overlay)
	return true
}

// Only sustained upstream flows need a larger gVisor datagram queue.
// Each proxy has a single reader, joined before its reservation is released.
const (
	maxBulkUDP    = 16
	bulkUDPBuffer = 1 << 20
)

type gatewayUDPConn struct {
	net.Conn
	opts     *tcpip.SocketOptions
	used     *atomic.Int32
	received int
	grown    bool
}

func (c *gatewayUDPConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.grown {
		c.received += n
		if c.received >= 128<<10 {
			c.received = 0
			if c.opts.GetReceiveBufferSize() < bulkUDPBuffer {
				if c.used.Add(1) <= maxBulkUDP {
					c.opts.SetReceiveBufferSize(bulkUDPBuffer, false)
					c.grown = true
				} else {
					c.used.Add(-1)
				}
			}
		}
	}
	return n, err
}

func (c *gatewayUDPConn) releaseBuffer() {
	if c.grown {
		c.used.Add(-1)
	}
}

func (g *Gateway) proxyUDP(s *gatewayStack, key flowTuple, flow *proxyFlow, overlay *gatewayUDPConn) {
	defer overlay.releaseBuffer()
	defer g.finishFlow(s, key, flow, false)
	ctx, cancel := context.WithTimeout(flow.ctx, 3*time.Second)
	dst := netip.AddrPortFrom(key.dst.Unmap(), key.dstPort)
	var host net.Conn
	var err error
	if g.opts.DialUDPFlow != nil {
		host, err = g.opts.DialUDPFlow(ctx, netip.AddrPortFrom(key.src.Unmap(), key.srcPort), dst)
	} else {
		host, err = g.opts.DialUDP(ctx, "udp", dst.String())
	}
	cancel()
	if err != nil || !flow.setHost(host) {
		return
	}

	payloadMTU := g.opts.MTU - 28
	if key.dst.Is6() {
		payloadMTU = g.opts.MTU - 48
	}
	if payloadMTU < 0 {
		return
	}
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	upstream := make(chan struct{})
	go func() {
		defer close(upstream)
		copyDatagrams(host, overlay, payloadMTU, &lastActive)
		flow.stop(false)
	}()
	copyDatagrams(overlay, host, payloadMTU, &lastActive)
	flow.stop(false)
	<-upstream
}

func copyDatagrams(dst, src net.Conn, payloadMTU int, lastActive *atomic.Int64) {
	// The extra byte detects truncation even when the host OS reports it as
	// a successful read. Never forward a shortened or fragmented datagram.
	buf := make([]byte, payloadMTU+1)
	// Both directions share the idle clock. Re-arm only after an old
	// deadline fires while traffic on the opposite leg kept the flow alive.
	var renewWrite time.Time
	armRead := true
	for {
		if armRead {
			_ = src.SetReadDeadline(time.Unix(0, lastActive.Load()).Add(udpIdleTimeout))
			armRead = false
		}
		n, err := src.Read(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(time.Unix(0, lastActive.Load()).Add(udpIdleTimeout)) {
			armRead = true
			continue
		}
		if n > payloadMTU || isMessageTooLarge(err) {
			continue
		}
		if err != nil {
			return
		}
		if now := time.Now(); !now.Before(renewWrite) {
			_ = dst.SetWriteDeadline(now.Add(5 * time.Second))
			renewWrite = now.Add(250 * time.Millisecond)
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			if isMessageTooLarge(err) {
				continue
			}
			return
		}
		lastActive.Store(time.Now().UnixNano())
	}
}

func isMessageTooLarge(err error) bool {
	const wsaMessageTooLarge = syscall.Errno(10040)
	return errors.Is(err, syscall.EMSGSIZE) || (runtime.GOOS == "windows" && errors.Is(err, wsaMessageTooLarge))
}
