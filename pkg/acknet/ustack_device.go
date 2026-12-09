package acknet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const socketNIC tcpip.NICID = 1

var (
	ErrAddrInUse   = errors.New("acknet: address already in use")
	ErrConnRefused = errors.New("acknet: connection refused")
	ErrStackClosed = errors.New("acknet: userspace stack closed")
)

// UserspaceStack implements client.PacketDevice entirely in memory, translating
// IPv4/IPv6 packets into Go sockets without OS TUN devices or privileges.
type UserspaceStack struct {
	mtu      int
	tcpStack *stack.Stack
	link     *channel.Endpoint

	mu         sync.RWMutex // protects addresses, UDP sockets and TCP endpoint setup/teardown
	selfIPv4   netip.Addr
	selfIPv6   netip.Addr
	ephemNext  atomic.Uint32
	udpSockets map[uint16]*ustackUDPConn
	tcpBuffers tcpBufferBudget

	closeOnce sync.Once
	closedCh  chan struct{}
}

func newUserspaceStack(mtu int) (*UserspaceStack, error) {
	if mtu <= 0 {
		mtu = tun.DefaultMTU
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC},
	})
	// This gVisor version's RACK can stall a loss-free transfer between SDK
	// stacks at low RTT. Use SACK-based recovery without changing CUBIC.
	var recovery tcpip.TCPRecovery
	if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		st.Destroy()
		return nil, fmt.Errorf("acknet: configure TCP loss recovery: %s", err)
	}
	delay := tcpip.TCPDelayEnabled(false)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &delay)
	link := channel.New(4096, uint32(mtu), "")
	if err := st.CreateNIC(socketNIC, link); err != nil {
		link.Close()
		st.Destroy()
		return nil, fmt.Errorf("acknet: create TCP interface: %s", err)
	}
	// All destinations leave through the engine; it enforces overlay routes,
	// ACLs and encryption. There is no host socket underneath this interface.
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: socketNIC},
		{Destination: header.IPv6EmptySubnet, NIC: socketNIC},
	})
	s := &UserspaceStack{
		mtu: mtu, tcpStack: st, link: link,
		udpSockets: make(map[uint16]*ustackUDPConn), closedCh: make(chan struct{}),
	}
	s.ephemNext.Store(40000)
	return s, nil
}

func (s *UserspaceStack) Name() string { return "acknet-userspace0" }
func (s *UserspaceStack) MTU() int     { return s.mtu }

func (s *UserspaceStack) Configure(v4, v6 netip.Prefix, _ []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closedCh:
		return ErrStackClosed
	default:
	}
	if err := s.setAddress(&s.selfIPv4, v4, ipv4.ProtocolNumber); err != nil {
		return err
	}
	return s.setAddress(&s.selfIPv6, v6, ipv6.ProtocolNumber)
}

func (s *UserspaceStack) setAddress(current *netip.Addr, prefix netip.Prefix, proto tcpip.NetworkProtocolNumber) error {
	next := prefix.Addr()
	if next == *current {
		return nil
	}
	if next.IsValid() {
		addr := tcpip.ProtocolAddress{
			Protocol: proto, AddressWithPrefix: tcpip.AddressWithPrefix{
				Address: tcpip.AddrFromSlice(next.AsSlice()), PrefixLen: prefix.Bits(),
			},
		}
		if err := s.tcpStack.AddProtocolAddress(socketNIC, addr, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("acknet: assign %s: %s", prefix, err)
		}
	}
	if current.IsValid() {
		if err := s.tcpStack.RemoveAddress(socketNIC, tcpip.AddrFromSlice(current.AsSlice())); err != nil {
			if next.IsValid() {
				_ = s.tcpStack.RemoveAddress(socketNIC, tcpip.AddrFromSlice(next.AsSlice()))
			}
			return fmt.Errorf("acknet: remove %s: %s", *current, err)
		}
	}
	*current = next
	return nil
}

func (s *UserspaceStack) LocalIPs() (v4, v6 netip.Addr) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.selfIPv4, s.selfIPv6
}

func (s *UserspaceStack) localIPFor(dst netip.Addr) (netip.Addr, error) {
	v4, v6 := s.LocalIPs()
	if dst.Is6() {
		if !v6.IsValid() {
			return netip.Addr{}, errors.New("acknet: node has no IPv6 address yet")
		}
		return v6, nil
	}
	if !v4.IsValid() {
		return netip.Addr{}, errors.New("acknet: node has no IPv4 address yet")
	}
	return v4, nil
}

func (s *UserspaceStack) ReadPacket(buf []byte) (int, error) {
	pkt := s.link.ReadContext(context.Background())
	if pkt == nil {
		return 0, io.EOF
	}
	return copyStackPacket(buf, pkt)
}

func (s *UserspaceStack) TryReadPacket(buf []byte) (int, error) {
	select {
	case <-s.closedCh:
		return 0, io.EOF
	default:
	}
	pkt := s.link.Read()
	if pkt == nil {
		return 0, nil
	}
	return copyStackPacket(buf, pkt)
}

func copyStackPacket(buf []byte, pkt *stack.PacketBuffer) (int, error) {
	defer pkt.DecRef()
	if pkt.Size() > len(buf) {
		return 0, errors.New("acknet: buffer too small")
	}
	views, offset := pkt.AsViewList()
	n := 0
	for view := views.Front(); view != nil; view = view.Next() {
		data := view.AsSlice()
		skip := min(offset, len(data))
		n += copy(buf[n:], data[skip:])
		offset -= skip
	}
	return n, nil
}

func (s *UserspaceStack) emitL3(raw []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	defer pkt.DecRef()
	var packets stack.PacketBufferList
	packets.PushBack(pkt)
	_, _ = s.link.WritePackets(packets)
}

func (s *UserspaceStack) WritePacket(raw []byte) error {
	pkt, err := pktutil.Parse(raw)
	if err != nil {
		return nil
	}
	switch pkt.Proto {
	case pktutil.ProtoICMPv4, pktutil.ProtoICMPv6:
		if reply, ok := pktutil.BuildICMPEchoReply(pkt); ok {
			s.emitL3(reply)
		} else if quote, ok := pkt.ICMPErrorQuote(); ok && quote.Proto == pktutil.ProtoTCP {
			s.injectTCP(pkt.Version, raw)
		}
	case pktutil.ProtoUDP:
		s.handleInboundUDP(pkt)
	case pktutil.ProtoTCP:
		s.injectTCP(pkt.Version, raw)
	}
	return nil
}

// AcceptsBorrowedPackets opts in only for this stack's WritePacket method.
func (s *UserspaceStack) AcceptsBorrowedPackets(dev tun.Device) bool {
	return s == dev
}

func (s *UserspaceStack) injectTCP(version uint8, raw []byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	select {
	case <-s.closedCh:
		return
	default:
	}
	proto := ipv4.ProtocolNumber
	if version == 6 {
		proto = ipv6.ProtocolNumber
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	defer pkt.DecRef()
	s.link.InjectInbound(proto, pkt)
}

func (s *UserspaceStack) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		close(s.closedCh)
		s.tcpBuffers.reset()
		s.link.Close()
		s.tcpStack.Destroy()
		clear(s.udpSockets)
	})
	return nil
}

func fmtPort(address string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	var p int
	_, err = fmt.Sscanf(portStr, "%d", &p)
	if err != nil || p < 0 || p > 65535 {
		return "", 0, fmt.Errorf("acknet: invalid port %q", portStr)
	}
	return host, uint16(p), nil
}
