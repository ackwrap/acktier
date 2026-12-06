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
func (e *Engine) resolveSTUNBindingAddr(ctx context.Context, address string) (netip.AddrPort, bool) {
	v4, v6 := e.hub.ListenerFamilies(types.ProtoUDP)
	if !v4 && !v6 {
		return netip.AddrPort{}, false
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return netip.AddrPort{}, false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return netip.AddrPortFrom(ip, uint16(p)), !ip.IsUnspecified() && (v4 && ip.Is4() || v6 && ip.Is6())
	}
	network := "ip"
	if !v6 {
		network = "ip4"
	} else if !v4 {
		network = "ip6"
	}
	addrs, err := e.underlay.LookupNetIP(ctx, network, host)
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, false
	}
	// Preserve the resolver's preferred family, but don't pin a provider with
	// multiple A/AAAA records to the first backend on every retry.
	var choices []netip.Addr
	for _, ip := range addrs {
		ip = ip.Unmap()
		if !ip.IsUnspecified() && (v4 && ip.Is4() || v6 && ip.Is6()) &&
			(len(choices) == 0 || ip.Is4() == choices[0].Is4()) {
			choices = append(choices, ip)
		}
	}
	if len(choices) == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(choices[rand.IntN(len(choices))], uint16(p)), true
}
