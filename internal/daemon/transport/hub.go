package transport

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/ackwrap/acktier/pkg/types"
)

// Hub dispatches AckTier frames through the enabled peer transports.
type Hub struct {
	mu      sync.Mutex // Serializes registration and close.
	drivers atomic.Pointer[driverTable]
}

type driverTable map[types.TransportProto]Driver

func NewHub() *Hub {
	return new(Hub)
}

func (h *Hub) snapshot() driverTable {
	if drivers := h.drivers.Load(); drivers != nil {
		return *drivers
	}
	return nil
}

func (h *Hub) Register(d Driver) {
	if d == nil {
		return
	}
	h.mu.Lock()
	current := h.snapshot()
	next := make(driverTable, len(current)+1)
	maps.Copy(next, current)
	next[d.Proto()] = d
	h.drivers.Store(&next)
	h.mu.Unlock()
}

func (h *Hub) Driver(proto types.TransportProto) Driver {
	return h.snapshot()[proto]
}

func (h *Hub) HasProto(proto types.TransportProto) bool {
	return h.Driver(proto) != nil
}

func (h *Hub) Send(ctx context.Context, ep types.Endpoint, pkt []byte) error {
	d := h.Driver(ep.Proto)
	if d == nil {
		return fmt.Errorf("transport: protocol %q not enabled", ep.Proto)
	}
	return d.Send(ctx, ep.Addr, pkt)
}

// BatchDriver optionally sends multiple complete wire frames to one endpoint.
// It reports the sent prefix; a failed stream write can have delivered part of
// an unconfirmed batch. The caller can retry the remaining sealed frames.
type BatchDriver interface {
	SendBatch(ctx context.Context, addr string, pkts [][]byte) (int, error)
}

func (h *Hub) SendBatch(ctx context.Context, ep types.Endpoint, pkts [][]byte) (int, error) {
	d := h.Driver(ep.Proto)
	if d == nil {
		return 0, fmt.Errorf("transport: protocol %q not enabled", ep.Proto)
	}
	if len(pkts) > 1 {
		if batch, ok := d.(BatchDriver); ok {
			return batch.SendBatch(ctx, ep.Addr, pkts)
		}
	}
	for i, pkt := range pkts {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := d.Send(ctx, ep.Addr, pkt); err != nil {
			return i, err
		}
	}
	return len(pkts), nil
}

// LocalPorts returns a map of active transport protocol -> bound local port string.
func (h *Hub) LocalPorts() map[types.TransportProto]string {
	drivers := h.snapshot()
	out := make(map[types.TransportProto]string, len(drivers))
	for proto, d := range drivers {
		addr := d.LocalAddr()
		if _, port, err := net.SplitHostPort(addr); err == nil && port != "0" && port != "" {
			out[proto] = port
		}
	}
	return out
}

// LocalPortNums returns a map of active transport protocol -> bound local port number (1-65535).
func (h *Hub) LocalPortNums() types.TransportPorts {
	return h.LocalPortsOn(netip.Addr{})
}

// LocalPortsOn reports listening ports reachable on a particular host address.
// An invalid address reports all listening ports.
func (h *Hub) LocalPortsOn(ip netip.Addr) types.TransportPorts {
	drivers := h.snapshot()
	var out types.TransportPorts
	for proto, d := range drivers {
		host, portStr, err := net.SplitHostPort(d.LocalAddr())
		if err != nil {
			continue
		}
		if ip.IsValid() {
			bindIP, err := netip.ParseAddr(host)
			if err != nil || (!bindIP.IsUnspecified() && bindIP.Unmap() != ip.Unmap()) {
				continue
			}
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		if out == nil {
			out = make(types.TransportPorts, len(drivers))
		}
		out[proto] = uint16(p)
	}
	return out
}

// LocalEndpoints enumerates host IP addresses combined with every active transport driver's listening port.
func (h *Hub) LocalEndpoints(excludeIfName string, extraPublic []types.Endpoint) []types.Endpoint {
	var out []types.Endpoint
	seen := make(map[types.Endpoint]bool)
	add := func(ep types.Endpoint) {
		if ep.Addr != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}

	for _, ep := range extraPublic {
		add(ep)
	}

	// Explicit binds must not advertise the same port on other interfaces.
	wildcardPorts := make(map[types.TransportProto]string)
	for _, d := range h.snapshot() {
		host, port, err := net.SplitHostPort(d.LocalAddr())
		if err != nil || port == "0" || port == "" {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		if ip.IsUnspecified() {
			wildcardPorts[d.Proto()] = port
			continue
		}
		add(types.Endpoint{Proto: d.Proto(), Addr: net.JoinHostPort(ip.String(), port), IsLAN: ip.IsPrivate()})
	}
	if len(wildcardPorts) == 0 {
		return out
	}

	// Enumerate non-loopback interfaces for wildcard listeners.
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Name == excludeIfName {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() {
				continue
			}
			for proto, port := range wildcardPorts {
				add(types.Endpoint{
					Proto: proto,
					Addr:  net.JoinHostPort(ip.String(), port),
					IsLAN: ip.IsPrivate(),
				})
			}
		}
	}
	return out
}

// ResetConnections closes active peer stream sessions across all drivers without closing bound listeners/sockets.
func (h *Hub) ResetConnections() {
	type resetter interface {
		ResetConnections()
	}
	for _, d := range h.snapshot() {
		if r, ok := d.(resetter); ok {
			r.ResetConnections()
		}
	}
}

func (h *Hub) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if drivers := h.drivers.Swap(nil); drivers != nil {
		for _, d := range *drivers {
			_ = d.Close()
		}
	}
	return nil
}
