package acknet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type ustackTCPListener struct {
	*gonet.TCPListener
	stack  *UserspaceStack
	port   int
	closed atomic.Bool
}

func (s *UserspaceStack) ListenTCP(port uint16) (net.Listener, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	select {
	case <-s.closedCh:
		return nil, ErrStackClosed
	default:
	}

	var wq waiter.Queue
	// An IPv6 wildcard endpoint also accepts IPv4. Keep the SDK's existing
	// behavior of listening on both assigned addresses for a port.
	ep, err := s.tcpStack.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &wq)
	if err != nil {
		return nil, tcpError(err)
	}
	ep.SocketOptions().SetReuseAddress(true)
	if err := ep.Bind(tcpip.FullAddress{NIC: socketNIC, Port: port}); err != nil {
		ep.Close()
		return nil, tcpError(err)
	}
	if err := ep.Listen(64); err != nil {
		ep.Close()
		return nil, tcpError(err)
	}
	addr, err := ep.GetLocalAddress()
	if err != nil {
		ep.Close()
		return nil, tcpError(err)
	}
	return &ustackTCPListener{
		TCPListener: gonet.NewTCPListener(s.tcpStack, &wq, ep), stack: s, port: int(addr.Port),
	}, nil
}

func (l *ustackTCPListener) Accept() (net.Conn, error) {
	conn, err := l.TCPListener.Accept()
	if err != nil {
		if l.closed.Load() {
			return nil, net.ErrClosed
		}
		select {
		case <-l.stack.closedCh:
			return nil, net.ErrClosed
		default:
		}
		return nil, err
	}
	tcpConn := conn.(*gonet.TCPConn)
	if ep := l.stack.acceptedTCPEndpoint(tcpConn); ep != nil {
		return l.stack.wrapTCPConn(tcpConn, ep), nil
	}
	return conn, nil
}

func (l *ustackTCPListener) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	return l.TCPListener.Close()
}

func (l *ustackTCPListener) Addr() net.Addr {
	v4, v6 := l.stack.LocalIPs()
	if !v4.IsValid() {
		v4 = v6
	}
	return &net.TCPAddr{IP: v4.AsSlice(), Port: l.port}
}

func (s *UserspaceStack) DialTCP(ctx context.Context, dst netip.Addr, port uint16) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var wq waiter.Queue
	entry, writable := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	ep, pending, err := s.connectTCP(dst, port, &wq)
	if err != nil {
		return nil, err
	}
	if pending {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-s.closedCh:
			ep.Close()
			return nil, ErrStackClosed
		case <-writable:
			if err := ep.LastError(); err != nil {
				ep.Close()
				return nil, tcpError(err)
			}
		}
	}
	select {
	case <-s.closedCh:
		ep.Close()
		return nil, ErrStackClosed
	default:
		return s.wrapTCPConn(gonet.NewTCPConn(&wq, ep), ep.(*tcp.Endpoint)), nil
	}
}

func (s *UserspaceStack) connectTCP(dst netip.Addr, port uint16, wq *waiter.Queue) (tcpip.Endpoint, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	select {
	case <-s.closedCh:
		return nil, false, ErrStackClosed
	default:
	}
	proto := ipv4.ProtocolNumber
	if dst.Is6() {
		proto = ipv6.ProtocolNumber
	}
	ep, err := s.tcpStack.NewEndpoint(tcp.ProtocolNumber, proto, wq)
	if err != nil {
		return nil, false, tcpError(err)
	}
	err = ep.Connect(tcpip.FullAddress{NIC: socketNIC, Addr: tcpip.AddrFromSlice(dst.AsSlice()), Port: port})
	switch err.(type) {
	case nil:
		return ep, false, nil
	case *tcpip.ErrConnectStarted:
		return ep, true, nil
	default:
		ep.Close()
		return nil, false, tcpError(err)
	}
}

func tcpError(err tcpip.Error) error {
	switch err.(type) {
	case *tcpip.ErrPortInUse:
		return ErrAddrInUse
	case *tcpip.ErrConnectionRefused:
		return ErrConnRefused
	default:
		return errors.New(err.String())
	}
}
