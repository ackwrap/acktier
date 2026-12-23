package acknet

import (
	"net"

	"github.com/ackwrap/acktier/internal/daemon/tcpbuf"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type tcpBufferBudget = tcpbuf.Budget

type ustackTCPConn struct {
	*tcpbuf.Conn
	ep *tcp.Endpoint
}

func (s *UserspaceStack) wrapTCPConn(conn *gonet.TCPConn, ep *tcp.Endpoint) *ustackTCPConn {
	return &ustackTCPConn{Conn: s.tcpBuffers.Wrap(conn, ep, s.closedCh), ep: ep}
}

func (s *UserspaceStack) acceptedTCPEndpoint(conn *gonet.TCPConn) *tcp.Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	select {
	case <-s.closedCh:
		return nil
	default:
	}
	localAddr, _ := conn.LocalAddr().(*net.TCPAddr)
	remoteAddr, _ := conn.RemoteAddr().(*net.TCPAddr)
	if localAddr == nil || remoteAddr == nil {
		return nil
	}
	local, remote := localAddr.AddrPort(), remoteAddr.AddrPort()
	localIP, remoteIP := local.Addr().Unmap(), remote.Addr().Unmap()
	if !localIP.IsValid() || !remoteIP.IsValid() {
		return nil
	}
	proto := ipv6.ProtocolNumber
	if localIP.Is4() {
		proto = ipv4.ProtocolNumber
	}
	id := stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFromSlice(localIP.AsSlice()),
		LocalPort:     local.Port(),
		RemoteAddress: tcpip.AddrFromSlice(remoteIP.AsSlice()),
		RemotePort:    remote.Port(),
	}
	ep, _ := s.tcpStack.FindTransportEndpoint(proto, tcp.ProtocolNumber, id, socketNIC).(*tcp.Endpoint)
	if ep != nil && ep.EndpointState() == tcp.StateListen {
		return nil
	}
	return ep
}
