package acknet

import (
	"net"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	bulkTCPBufferSize     = 16 << 20
	tcpBufferSampleBytes  = 1 << 20
	maxGrownTCPDirections = 4
)

type tcpBufferDirection uint8

const (
	tcpBufferRead tcpBufferDirection = 1 << iota
	tcpBufferWrite
)

// tcpBufferBudget accounts for upgraded directions only. Unupgraded sockets
// keep gVisor's 1 MiB default and 4 MiB autotuning ceiling.
type tcpBufferBudget struct {
	mu    sync.Mutex
	used  int
	grown map[*tcp.Endpoint]tcpBufferDirection
}

func (b *tcpBufferBudget) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used = 0
	clear(b.grown)
}

func (b *tcpBufferBudget) reap() {
	for ep, dirs := range b.grown {
		state := ep.EndpointState()
		switch state {
		case tcp.StateFinWait2, tcp.StateTimeWait, tcp.StateClose, tcp.StateError:
			// Our FIN was acknowledged or the sender was shut down.
			if dirs&tcpBufferWrite != 0 {
				dirs &^= tcpBufferWrite
				b.used--
			}
		}
		switch state {
		case tcp.StateTimeWait, tcp.StateClose, tcp.StateError:
			// A closed transport can still hold data for the application.
			if dirs&tcpBufferRead != 0 {
				queued, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
				if err == nil && queued == 0 {
					dirs &^= tcpBufferRead
					b.used--
				}
			}
		}
		if dirs == 0 {
			delete(b.grown, ep)
		} else {
			b.grown[ep] = dirs
		}
	}
}

func (s *UserspaceStack) growTCPBuffer(ep *tcp.Endpoint, dir tcpBufferDirection) bool {
	opts := ep.SocketOptions()
	size, grow := opts.GetReceiveBufferSize, opts.SetReceiveBufferSize
	if dir == tcpBufferWrite {
		size, grow = opts.GetSendBufferSize, opts.SetSendBufferSize
	}
	current := size()
	if current >= bulkTCPBufferSize {
		return true
	}
	if current < tcp.MaxBufferSize {
		return false
	}

	b := &s.tcpBuffers
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-s.closedCh:
		return false
	default:
	}
	if b.grown[ep]&dir != 0 {
		return true
	}
	switch ep.EndpointState() {
	case tcp.StateEstablished:
	case tcp.StateCloseWait:
		if dir == tcpBufferRead {
			return false
		}
	case tcp.StateFinWait1, tcp.StateFinWait2:
		if dir == tcpBufferWrite {
			return false
		}
	default:
		return false
	}
	if b.used == maxGrownTCPDirections {
		b.reap()
		if b.used == maxGrownTCPDirections {
			return false
		}
	}
	// Window scaling is negotiated against the 4 MiB ceiling. The resulting
	// shift of 7 can represent almost 8 MiB of payload for this 16 MiB
	// receive buffer (gVisor uses half for packet overhead).
	grow(bulkTCPBufferSize, true)
	if b.grown == nil {
		b.grown = make(map[*tcp.Endpoint]tcpBufferDirection)
	}
	b.grown[ep] |= dir
	b.used++
	return true
}

type tcpBufferTraffic struct {
	bytes atomic.Uint64
	grown atomic.Bool
}

func (t *tcpBufferTraffic) sample(n int) bool {
	if n <= 0 || t.grown.Load() {
		return false
	}
	total := t.bytes.Add(uint64(n))
	return total/tcpBufferSampleBytes != (total-uint64(n))/tcpBufferSampleBytes
}

type ustackTCPConn struct {
	*gonet.TCPConn
	stack *UserspaceStack
	ep    *tcp.Endpoint
	read  tcpBufferTraffic
	write tcpBufferTraffic
}

func (s *UserspaceStack) wrapTCPConn(conn *gonet.TCPConn, ep *tcp.Endpoint) *ustackTCPConn {
	return &ustackTCPConn{TCPConn: conn, stack: s, ep: ep}
}

func (c *ustackTCPConn) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	if c.read.sample(n) && c.stack.growTCPBuffer(c.ep, tcpBufferRead) {
		c.read.grown.Store(true)
	}
	return n, err
}

func (c *ustackTCPConn) Write(p []byte) (int, error) {
	n, err := c.TCPConn.Write(p)
	if c.write.sample(n) && c.stack.growTCPBuffer(c.ep, tcpBufferWrite) {
		c.write.grown.Store(true)
	}
	return n, err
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
