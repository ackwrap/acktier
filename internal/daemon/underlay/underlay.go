// Package underlay keeps AckTier's own sockets off the overlay routes.
package underlay

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	SocketMark     = 0x40000
	ExitRouteTable = 52390
)

// Route describes a path on a non-AckTier interface.
type Route struct {
	Prefix    netip.Prefix
	Interface int
	Gateway   netip.Addr
	Metric    uint64
	Table     string // Numeric Linux policy table; empty for ordinary routes.
}

func (r Route) Connected() bool { return !r.Gateway.IsValid() || r.Gateway.IsUnspecified() }

type Snapshot struct {
	Routes      []Route
	OtherRoutes []Route // Additional policy-table routes used only for overlap checks.
	DNS         []netip.Addr
	HostDNS     []netip.Addr
}

func (s *Snapshot) index(is6 bool, dst netip.Addr) int {
	if s == nil {
		return 0
	}
	for _, r := range s.Routes {
		if r.Prefix.Addr().Is6() == is6 && (r.Prefix.Contains(dst) || r.Prefix.Bits() == 0) {
			return r.Interface
		}
	}
	return 0
}

func (s *Snapshot) listenerIndex(is6 bool, addr netip.Addr) int {
	if index := s.index(is6, addr); index != 0 || s == nil || !addr.IsUnspecified() {
		return index
	}
	for _, r := range s.Routes {
		if r.Prefix.Addr().Is6() == is6 {
			return r.Interface
		}
	}
	return 0
}

type socket struct {
	network string
	addr    netip.Addr
	raw     syscall.RawConn
}

type scopedListener interface {
	syncScopes(*Snapshot, bool) error
}

type Network struct {
	tunnel     string
	snapshot   atomic.Pointer[Snapshot]
	active     atomic.Bool
	refreshMu  sync.Mutex // Order discovery results without locking sockets or overlay policy during discovery.
	mu         sync.Mutex
	overlay    types.Overlay
	sockets    []socket
	scoped     []scopedListener
	discoverFn func(context.Context, string) (*Snapshot, error)
}

func New(tunnel string) *Network {
	return &Network{tunnel: tunnel}
}

// SetDiscoverFunc overrides physical route/DNS discovery (for unit tests).
func (n *Network) SetDiscoverFunc(fn func(context.Context, string) (*Snapshot, error)) {
	n.mu.Lock()
	n.discoverFn = fn
	n.mu.Unlock()
}

func (n *Network) Snapshot() *Snapshot { return n.snapshot.Load() }

func (n *Network) SetOverlay(overlay types.Overlay) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.overlay = overlay
	if current := n.Snapshot(); current != nil {
		next := *current
		next.HostDNS = slices.DeleteFunc(slices.Clone(current.HostDNS), overlay.IsDNSAddr)
		next.DNS = slices.DeleteFunc(slices.Clone(current.DNS), overlay.IsDNSAddr)
		n.snapshot.Store(&next)
	}
}

func PhysicalDNSServers(ctx context.Context, tunnel string) []netip.Addr {
	s, err := discover(ctx, tunnel)
	if err != nil {
		return nil
	}
	return append(slices.Clone(s.HostDNS), s.DNS...)
}

func (n *Network) Refresh(ctx context.Context) (bool, error) {
	n.refreshMu.Lock()
	defer n.refreshMu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	n.mu.Lock()
	fn := discover
	if n.discoverFn != nil {
		fn = n.discoverFn
	}
	n.mu.Unlock()
	s, err := fn(ctx, n.tunnel)
	if err != nil {
		return false, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.DNS = slices.DeleteFunc(s.DNS, n.overlay.IsDNSAddr)
	s.HostDNS = slices.DeleteFunc(s.HostDNS, n.overlay.IsDNSAddr)
	order := func(a, b Route) int {
		return cmp.Or(cmp.Compare(b.Prefix.Bits(), a.Prefix.Bits()), cmp.Compare(a.Metric, b.Metric),
			a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Interface, b.Interface), a.Gateway.Compare(b.Gateway), cmp.Compare(a.Table, b.Table))
	}
	slices.SortFunc(s.Routes, order)
	slices.SortFunc(s.OtherRoutes, order)
	old := n.Snapshot()
	if n.active.Load() && len(s.DNS) == 0 && old != nil {
		s.DNS = old.DNS
	}
	n.snapshot.Store(s)
	changed := old == nil || !slices.Equal(s.Routes, old.Routes) || !slices.Equal(s.OtherRoutes, old.OtherRoutes) ||
		!slices.Equal(s.DNS, old.DNS) || !slices.Equal(s.HostDNS, old.HostDNS)
	if !n.active.Load() {
		return changed, nil
	}
	return changed, n.bindListeners(true)
}

// Activate checks that listener sockets can escape the prospective tunnel
// before the OS adds any default route.
func (n *Network) Activate() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.bindListeners(true); err != nil {
		return errors.Join(err, n.bindListeners(false))
	}
	n.active.Store(true)
	return nil
}

func (n *Network) Deactivate() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.active.Load() {
		return nil
	}
	if err := n.bindListeners(false); err != nil {
		return err
	}
	n.active.Store(false)
	return nil
}

func (n *Network) Active() bool { return n.active.Load() }

func (n *Network) Watch(ctx context.Context, interval time.Duration, refresh func()) {
	if interval <= 0 {
		interval = 1500 * time.Millisecond
	}
	events := make(chan struct{}, 1)
	stop := watchRouteChanges(ctx, func() {
		select {
		case events <- struct{}{}:
		default:
		}
	})
	defer stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
		case <-ticker.C:
		}
		refresh()
	}
}

func (n *Network) bindListeners(required bool) error {
	var errs error
	for i := len(n.scoped) - 1; i >= 0; i-- {
		err := n.scoped[i].syncScopes(n.Snapshot(), required)
		if errors.Is(err, net.ErrClosed) {
			n.scoped = slices.Delete(n.scoped, i, i+1)
			continue
		}
		errs = errors.Join(errs, err)
	}
	for i := 0; i < len(n.sockets); i++ {
		s := n.sockets[i]
		if s.addr.IsLoopback() {
			continue
		}
		err := bindListenerSocket(s.raw, s.addr, n.Snapshot(), required)
		if errors.Is(err, net.ErrClosed) {
			n.sockets = slices.Delete(n.sockets, i, i+1)
			i--
			continue
		}
		errs = errors.Join(errs, err)
	}
	return errs
}

func (n *Network) bind(s socket, required bool) error {
	if s.addr.IsLoopback() {
		return nil
	}
	err := bindSocket(s.raw, s.network, s.addr, n.Snapshot(), required)
	if !required {
		return nil
	}
	return err
}

func (n *Network) control(network, address string, raw syscall.RawConn) error {
	return n.bind(socket{network, addressIP(address), raw}, n.active.Load())
}

// ProtectOutbound routes a host probe socket through the physical network
// while the system exit is capturing the host's normal routes.
func (n *Network) ProtectOutbound(raw syscall.RawConn, dst netip.Addr) error {
	if !n.Active() || dst.IsLoopback() {
		return nil
	}
	network := "ip4"
	if dst.Is6() {
		network = "ip6"
	}
	return bindSocket(raw, network, dst, n.Snapshot(), true)
}

func (n *Network) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, Control: n.control, Resolver: n.resolver()}
	return d.DialContext(ctx, network, address)
}

// LookupNetIP uses the same physical DNS path as the control dialer.
func (n *Network) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return n.resolver().LookupNetIP(ctx, network, host)
}

func (n *Network) resolver() *net.Resolver {
	if n != nil && n.active.Load() {
		return &net.Resolver{PreferGo: true, Dial: n.dialDNS}
	}
	return net.DefaultResolver
}

// ResolveUDP4 resolves a UDP endpoint using system DNS if no underlay is installed.
func (n *Network) ResolveUDP4(ctx context.Context, address string) (string, error) {
	if _, err := netip.ParseAddrPort(address); err == nil {
		return address, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	addrs, err := n.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return "", err
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("no IPv4 address for %s", host)
	}
	return net.JoinHostPort(addrs[0].String(), port), nil
}

// dialDNS never uses the OS's MagicDNS setting for AckTier's own bootstrap
// lookups while default routing is captured.
func (n *Network) dialDNS(ctx context.Context, network, _ string) (net.Conn, error) {
	s := n.Snapshot()
	if s == nil || len(s.DNS) == 0 {
		return nil, errors.New("no physical DNS servers for underlay")
	}
	d := net.Dialer{Timeout: 2 * time.Second, Control: n.control}
	var lastErr error
	for _, ip := range s.DNS {
		c, err := d.DialContext(ctx, network, netip.AddrPortFrom(ip, 53).String())
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (n *Network) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if port, err := n.listenScoped(ctx, network, address); port != nil || err != nil {
		if err != nil {
			return nil, err
		}
		return port.(net.Listener), nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, network, address)
	if err == nil {
		err = n.ProtectListener(ln.(*net.TCPListener), ln.Addr())
		if err != nil {
			_ = ln.Close()
		}
	}
	return ln, err
}

func (n *Network) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if port, err := n.listenScoped(ctx, network, address); port != nil || err != nil {
		if err != nil {
			return nil, err
		}
		return port.(net.PacketConn), nil
	}
	var lc net.ListenConfig
	conn, err := lc.ListenPacket(ctx, network, address)
	if err == nil {
		udp := conn.(*net.UDPConn)
		for sz := 4 * 1024 * 1024; sz >= 512*1024; sz >>= 1 {
			if udp.SetReadBuffer(sz) == nil {
				break
			}
		}
		for sz := 4 * 1024 * 1024; sz >= 512*1024; sz >>= 1 {
			if udp.SetWriteBuffer(sz) == nil {
				break
			}
		}
		err = n.ProtectListener(udp, conn.LocalAddr())
		if err != nil {
			_ = conn.Close()
		}
	}
	return conn, err
}

func (n *Network) ProtectListener(conn syscall.Conn, addr net.Addr) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	ip := addressIP(addr.String())
	n.mu.Lock()
	defer n.mu.Unlock()
	s := socket{addr: ip, raw: raw}
	if !ip.IsLoopback() && n.active.Load() {
		if err := bindListenerSocket(raw, ip, n.Snapshot(), true); err != nil {
			return fmt.Errorf("bind underlay listener %s: %w", addr, err)
		}
	}
	n.sockets = append(n.sockets, s)
	return nil
}

func addressIP(address string) netip.Addr {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		address = host
	}
	ip, _ := netip.ParseAddr(address)
	return ip.Unmap()
}

func usableInterface(iface net.Interface, tunnel string) bool {
	return iface.Name != tunnel && iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0
}

func appendDNS(list []netip.Addr, raw string) []netip.Addr {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.IsLoopback() || !validHostResolver(ip) || slices.Contains(list, ip) {
		return list
	}
	return append(list, ip)
}

func validHostResolver(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !types.IsOverlayAddr(ip) &&
		ip != netip.MustParseAddr("100.100.100.100")
}
