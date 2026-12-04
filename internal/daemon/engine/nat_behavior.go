package engine

import (
	"context"
	"net"
	"net/netip"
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
