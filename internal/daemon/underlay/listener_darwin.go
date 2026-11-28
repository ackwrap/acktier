package underlay

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/flowtrack"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/sys/unix"
)

// Darwin interface binding applies to both ingress and egress. Keep one
// listener per physical scope while capturing, with a common port, so all
// advertised uplinks can accept connections and receive datagrams.
type darwinPort struct {
	mu       sync.Mutex
	network  string
	address  net.Addr
	isPacket bool
	closed   chan struct{}
	sockets  map[int]*darwinSocket
	paths    *Snapshot
	loopback int
	peers    flowtrack.Table[netip.AddrPort, int]
	accept   chan net.Conn
	packets  chan darwinPacket
	read     darwinDeadline
	write    time.Time
}

type darwinSocket struct {
	listener net.Listener
	packet   *net.UDPConn
	closed   chan struct{}
	scope    int
}

type darwinPacket struct {
	data []byte
	addr net.Addr
	done chan struct{}
}

func (n *Network) listenScoped(ctx context.Context, network, address string) (scopedListener, error) {
	if host, _, err := net.SplitHostPort(address); err != nil || (host != "" && !addressIP(address).IsUnspecified()) {
		return nil, nil
	}
	p := &darwinPort{
		network: network, isPacket: strings.HasPrefix(network, "udp"),
		closed: make(chan struct{}), sockets: make(map[int]*darwinSocket),
		accept: make(chan net.Conn), packets: make(chan darwinPacket),
		read: darwinDeadline{change: make(chan struct{})},
	}
	socket, addr, err := p.open(ctx, address, 0)
	if err != nil {
		return nil, err
	}
	p.address, p.sockets[0] = addr, socket
	p.start(socket)
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := p.syncScopes(n.Snapshot(), n.Active()); err != nil {
		_ = p.Close()
		return nil, err
	}
	n.scoped = append(n.scoped, p)
	return p, nil
}

func (p *darwinPort) open(ctx context.Context, address string, scope int) (*darwinSocket, net.Addr, error) {
	lc := net.ListenConfig{Control: func(network, _ string, raw syscall.RawConn) error {
		var optErr error
		err := raw.Control(func(fd uintptr) {
			optErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			if optErr == nil && scope != 0 {
				optErr = setBoundInterface(int(fd), strings.HasSuffix(network, "6"), scope)
			}
		})
		if err != nil {
			return err
		}
		return optErr
	}}
	socket := &darwinSocket{closed: make(chan struct{}), scope: scope}
	if p.isPacket {
		conn, err := lc.ListenPacket(ctx, p.network, address)
		if err != nil {
			return nil, nil, err
		}
		socket.packet = conn.(*net.UDPConn)
		for sz := 4 * 1024 * 1024; sz >= 512*1024; sz >>= 1 {
			if socket.packet.SetReadBuffer(sz) == nil {
				break
			}
		}
		for sz := 4 * 1024 * 1024; sz >= 512*1024; sz >>= 1 {
			if socket.packet.SetWriteBuffer(sz) == nil {
				break
			}
		}
		_ = socket.packet.SetWriteDeadline(p.write)
		return socket, conn.LocalAddr(), nil
	}
	listener, err := lc.Listen(ctx, p.network, address)
	if err != nil {
		return nil, nil, err
	}
	socket.listener = listener
	return socket, listener.Addr(), nil
}

func (p *darwinPort) syncScopes(paths *Snapshot, active bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
	}
	scopes := map[int]bool{0: true}
	if active {
		if paths == nil {
			return fmt.Errorf("no physical routes for wildcard listener %s", p.address)
		}
		scopes = make(map[int]bool)
		for _, path := range paths.Routes {
			ip := path.Prefix.Addr()
			if (path.Prefix.Bits() != 0 && types.IsSpecialNonRoutableAddr(ip)) ||
				(strings.HasSuffix(p.network, "4") && ip.Is6()) || (strings.HasSuffix(p.network, "6") && ip.Is4()) {
				continue
			}
			scopes[path.Interface] = true
		}
		if len(scopes) == 0 {
			return fmt.Errorf("no physical interfaces for wildcard listener %s", p.address)
		}
		if lo, err := net.InterfaceByName("lo0"); err == nil {
			p.loopback = lo.Index
			scopes[lo.Index] = true
		}
	}
	added := make(map[int]*darwinSocket)
	for scope := range scopes {
		if p.sockets[scope] != nil {
			continue
		}
		socket, _, err := p.open(context.Background(), p.address.String(), scope)
		if err != nil {
			for _, created := range added {
				_ = created.close()
			}
			return fmt.Errorf("listen on %s with interface index %d: %w", p.address, scope, err)
		}
		added[scope] = socket
	}
	for scope, socket := range added {
		p.sockets[scope] = socket
		p.start(socket)
	}
	for scope, socket := range p.sockets {
		if !scopes[scope] {
			_ = socket.close()
			delete(p.sockets, scope)
		}
	}
	if !active || p.paths == nil || !slices.Equal(p.paths.Routes, paths.Routes) {
		p.peers.Reset()
	}
	p.paths = paths
	return nil
}

func (p *darwinPort) start(socket *darwinSocket) {
	if socket.listener != nil {
		go func() {
			for {
				conn, err := socket.listener.Accept()
				if err != nil {
					return
				}
				select {
				case p.accept <- conn:
				case <-socket.closed:
					_ = conn.Close()
					return
				}
			}
		}()
		return
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := socket.packet.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if socket.scope != 0 {
				peer := addr.AddrPort()
				key := netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
				p.mu.Lock()
				if p.sockets[socket.scope] == socket {
					p.peers.Record(key, socket.scope, time.Now(), flowtrack.DatagramIdle)
				}
				p.mu.Unlock()
			}
			event := darwinPacket{buf[:n], addr, make(chan struct{})}
			select {
			case p.packets <- event:
				<-event.done
			case <-socket.closed:
				return
			}
		}
	}()
}

func (s *darwinSocket) close() error {
	close(s.closed)
	if s.packet != nil {
		return s.packet.Close()
	}
	return s.listener.Close()
}

func (p *darwinPort) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
		close(p.closed)
	}
	for _, socket := range p.sockets {
		_ = socket.close()
	}
	p.sockets = nil
	return nil
}

func (p *darwinPort) Addr() net.Addr      { return p.address }
func (p *darwinPort) LocalAddr() net.Addr { return p.address }
func (p *darwinPort) Accept() (net.Conn, error) {
	return awaitDarwinPort(p, p.accept)
}

func (p *darwinPort) ReadFrom(b []byte) (int, net.Addr, error) {
	pkt, err := awaitDarwinPort(p, p.packets)
	if err != nil {
		return 0, nil, err
	}
	n := copy(b, pkt.data)
	close(pkt.done)
	return n, pkt.addr, nil
}

func (p *darwinPort) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.mu.Lock()
	s := p.sockets[0]
	if s == nil && p.sockets != nil {
		dst := addressIP(addr.String())
		scope := p.paths.index(dst.Is6(), dst)
		if dst.IsLoopback() {
			scope = p.loopback
		}
		if udp, ok := addr.(*net.UDPAddr); ok {
			key := netip.AddrPortFrom(dst, uint16(udp.Port))
			if ingress, ok := p.peers.Lookup(key, time.Now(), false); ok && p.sockets[ingress] != nil {
				scope = ingress
			}
		}
		s = p.sockets[scope]
	}
	closed := p.sockets == nil
	p.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if s == nil {
		return 0, fmt.Errorf("no physical path for datagram to %s", addr)
	}
	return s.packet.WriteTo(b, addr)
}

func (p *darwinPort) SetDeadline(t time.Time) error {
	_ = p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}

func (p *darwinPort) SetReadDeadline(t time.Time) error {
	p.read.Lock()
	defer p.read.Unlock()
	p.read.at = t
	close(p.read.change)
	p.read.change = make(chan struct{})
	return nil
}

func (p *darwinPort) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.write = t
	for _, socket := range p.sockets {
		if socket.packet != nil {
			_ = socket.packet.SetWriteDeadline(t)
		}
	}
	return nil
}

type darwinDeadline struct {
	sync.Mutex
	at     time.Time
	change chan struct{}
}

func awaitDarwinPort[T any](p *darwinPort, messages <-chan T) (result T, err error) {
	for {
		p.read.Lock()
		at, change := p.read.at, p.read.change
		p.read.Unlock()
		var timer *time.Timer
		var expired <-chan time.Time
		if !at.IsZero() {
			if !time.Now().Before(at) {
				return result, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(at))
			expired = timer.C
		}
		select {
		case result = <-messages:
		case <-p.closed:
			err = net.ErrClosed
		case <-expired:
			err = os.ErrDeadlineExceeded
		case <-change:
			if timer != nil {
				timer.Stop()
			}
			continue
		}
		if timer != nil {
			timer.Stop()
		}
		return result, err
	}
}
