package engine

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/pkg/types"
)

func (e *Engine) refreshNATBehavior(ctx context.Context, force bool) {
	if !e.isRunning() || e.disableUDP || !e.hub.HasProto(types.ProtoUDP) || ctx.Err() != nil {
		return
	}
	e.sessionMu.Lock()
	unmanaged := e.unmanagedUnderlay
	e.sessionMu.Unlock()
	if unmanaged || ctx.Err() != nil || !e.isRunning() {
		return
	}
	probe, running := e.natDetector.BeginBehaviorProbe(force)
	if probe == nil {
		if force && running != nil {
			select {
			case <-running:
			case <-ctx.Done():
			}
		}
		return
	}
	var report types.NATReport
	defer func() {
		if e.natDetector.FinishBehaviorProbe(probe, report) {
			e.requestImmediateHeartbeat()
		}
	}()

	ctx, cancel := context.WithTimeout(ctx, 2750*time.Millisecond)
	defer cancel()
	primary, ok := e.resolveNATProbeAddr(ctx, probe.Primary)
	if !ok || !primary.Addr().Is4() {
		return
	}
	alternate, ok := e.resolveNATProbeAddr(ctx, probe.Alternate)
	if !ok || !alternate.Addr().Is4() || primary == alternate ||
		primary.Addr().IsLoopback() != alternate.Addr().IsLoopback() {
		return
	}

	// Keep the diagnostic on the same protected underlay as the daemon's
	// other probes, including while the OS default route points at an exit.
	var cfg net.ListenConfig
	if e.underlay != nil {
		cfg.Control = func(_, _ string, raw syscall.RawConn) error {
			return e.underlay.ProtectOutbound(raw, primary.Addr())
		}
	}
	mapping, err := cfg.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return
	}
	defer mapping.Close()
	filtering, err := cfg.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return
	}
	defer filtering.Close()
	observed := nat.ProbeBehavior(ctx, mapping, filtering, primary, alternate, localInterfaceIPs())
	if e.isRunning() {
		report = observed
	}
}

func (e *Engine) resolveNATProbeAddr(ctx context.Context, address string) (netip.AddrPort, bool) {
	resolved, err := e.underlay.ResolveUDP4(ctx, address)
	if err != nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(resolved)
	ip := ap.Addr().Unmap()
	return netip.AddrPortFrom(ip, ap.Port()), err == nil && !ip.IsUnspecified() && ap.Port() != 0
}

// Binding requests travel on the actual data socket, which can be v4, v6 or dual-stack.
func trySTUNBinding(ctx context.Context, address string, v4, v6 bool,
	lookup func(context.Context, string, string) ([]netip.Addr, error), send func(netip.AddrPort) bool) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || ctx.Err() != nil {
		return false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return !ip.IsUnspecified() && (v4 && ip.Is4() || v6 && ip.Is6()) && send(netip.AddrPortFrom(ip, uint16(p)))
	}
	// IPv4 NAT needs a reflected address. A dual-stack listener may still
	// lack an IPv4 route, so try IPv6 if no IPv4 request could be sent.
	for _, network := range [...]string{"ip4", "ip6"} {
		if (network == "ip4" && !v4) || (network == "ip6" && !v6) || ctx.Err() != nil {
			continue
		}
		addrs, err := lookup(ctx, network, host)
		if err != nil {
			continue
		}
		var choices []netip.Addr
		for _, ip := range addrs {
			ip = ip.Unmap()
			if ip.IsValid() && !ip.IsUnspecified() && ip.Is4() == (network == "ip4") {
				choices = append(choices, ip)
			}
		}
		if len(choices) != 0 && send(netip.AddrPortFrom(choices[rand.IntN(len(choices))], uint16(p))) {
			return true
		}
	}
	return false
}
