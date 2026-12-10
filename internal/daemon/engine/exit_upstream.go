package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/exitupstream"
	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	exitUpstreamInitTimeout   = 8 * time.Second
	errExitUpstreamKernelMode = "exit upstream SOCKS5 requires -exit-forwarding=userspace or auto (cannot use kernel forwarding)"
)

func exitUpstreamConfigConfigured(cfg exitupstream.Config) bool {
	if strings.TrimSpace(cfg.Sub2ProxyURL) != "" {
		return true
	}
	for _, raw := range cfg.Proxies {
		if strings.TrimSpace(raw) != "" {
			return true
		}
	}
	return false
}

func (e *Engine) initExitUpstream(explicit *exitupstream.Config, persisted *state.ExitUpstreamState, fwMode kernelforward.Mode) error {
	var cfg exitupstream.Config
	fromExplicit := false
	if explicit != nil {
		cfg = *explicit
		fromExplicit = true
	} else if persisted != nil {
		cfg = exitupstream.Config{
			Proxies:      append([]string(nil), persisted.Proxies...),
			Sub2ProxyURL: persisted.Sub2ProxyURL,
			Mode:         persisted.Mode,
			DNSServers:   append([]string(nil), persisted.DNSServers...),
		}
	}
	if !exitUpstreamConfigConfigured(cfg) {
		return nil
	}
	if fwMode == kernelforward.ModeKernel {
		return errors.New(errExitUpstreamKernelMode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), exitUpstreamInitTimeout)
	defer cancel()

	if fromExplicit {
		if _, err := e.exitUpstream.Configure(ctx, cfg); err != nil {
			return fmt.Errorf("configure exit upstream: %w", err)
		}
		return nil
	}
	if _, err := e.exitUpstream.Restore(ctx, cfg); err != nil {
		if !e.exitUpstream.Enabled() {
			return fmt.Errorf("restore exit upstream: %w", err)
		}
		log.Printf("[engine] restore exit upstream: %v (background refresh will retry)", err)
	}
	return nil
}

func (e *Engine) exitUpstreamEnabled() bool {
	return e != nil && (e.directory.userspace.Load() || (e.exitUpstream != nil && e.exitUpstream.Enabled()))
}

// Explicit subnet advertisements take precedence over an exit default route.
// Gateway admission has already checked the destination and ACL before dialing.
func (e *Engine) isApprovedSubnetAddress(address string) bool {
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, prefix := range e.selfApprovedRoutes {
		if prefix.Bits() > 0 && prefix.Contains(dst.Addr().Unmap()) {
			return true
		}
	}
	return false
}

func (e *Engine) dialGatewayTCP(ctx context.Context, network, address string) (net.Conn, error) {
	if e.exitUpstream != nil && !e.isApprovedSubnetAddress(address) {
		return e.exitUpstream.DialTCP(ctx, network, address)
	}
	return e.gatewayBaseDial(ctx, network, address)
}

func (e *Engine) dialGatewayUDP(ctx context.Context, network, address string) (net.Conn, error) {
	if e.exitUpstream != nil && !e.isApprovedSubnetAddress(address) {
		return e.exitUpstream.DialUDP(ctx, network, address)
	}
	return e.gatewayBaseDial(ctx, network, address)
}

// ExitUpstreamStatus returns the current credential-redacted exit upstream SOCKS5 status.
func (e *Engine) ExitUpstreamStatus() exitupstream.Status {
	if e == nil || e.exitUpstream == nil {
		return exitupstream.Status{}
	}
	return e.exitUpstream.Status()
}

// SetExitUpstream validates, applies, and persists an exit-node upstream SOCKS5 configuration.
// Passing empty Proxies and empty Sub2ProxyURL clears the upstream and restores direct exit forwarding.
func (e *Engine) SetExitUpstream(ctx context.Context, cfg exitupstream.Config) (exitupstream.Status, error) {
	if e.exitUpstream == nil {
		return exitupstream.Status{}, errors.New("exit upstream manager is unavailable")
	}
	if exitUpstreamConfigConfigured(cfg) && e.forwardingMode == kernelforward.ModeKernel {
		return e.ExitUpstreamStatus(), errors.New(errExitUpstreamKernelMode)
	}

	status, err := e.exitUpstream.ConfigureAndPersist(ctx, cfg, func(applied exitupstream.Config) error {
		err := e.stateMgr.Update(func(s *state.ConfigState) {
			s.ExitUpstream = nil
			if exitUpstreamConfigConfigured(applied) {
				s.ExitUpstream = &state.ExitUpstreamState{
					Proxies: applied.Proxies, Sub2ProxyURL: applied.Sub2ProxyURL,
					Mode: applied.Mode, DNSServers: applied.DNSServers,
				}
			}
		})
		if err != nil {
			return fmt.Errorf("persist exit upstream: %w", err)
		}
		return nil
	})
	if err != nil {
		return status, err
	}

	e.syncKernelGatewayForExitUpstream()
	if e.gateway != nil {
		e.gateway.ResetFlows()
	}
	if e.exitStream != nil {
		e.exitStream.ResetAll()
	}
	return status, nil
}

// RotateExitUpstream switches the active exit upstream to a different random proxy
// from the configured pool and resets active gateway flows so new flows use it immediately.
func (e *Engine) RotateExitUpstream(ctx context.Context) (exitupstream.Status, error) {
	if e.exitUpstream == nil {
		return exitupstream.Status{}, exitupstream.ErrDisabled
	}
	status, err := e.exitUpstream.Rotate(ctx)
	if err != nil {
		return status, err
	}
	if e.gateway != nil {
		e.gateway.ResetFlows()
	}
	if e.exitStream != nil {
		e.exitStream.ResetAll()
	}
	return status, nil
}

func (e *Engine) syncKernelGatewayForExitUpstream() {
	if e.kernelGateway == nil {
		return
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if e.exitUpstreamEnabled() {
		if err := e.kernelGateway.Sync(nil, nil, netip.Addr{}, types.Overlay{}); err != nil {
			log.Printf("[engine] disarm kernel forwarding for exit upstream: %v", err)
		}
		return
	}
	if !e.isRunning() {
		return
	}
	e.mu.RLock()
	nm := e.netMap
	controlHost, _ := netip.ParseAddr(e.activeControlHost)
	e.mu.RUnlock()
	if err := e.kernelGateway.Sync(nm.Self.ApprovedRoutes, nm.PacketFilter, controlHost.Unmap(), nm.Overlay); err != nil {
		log.Printf("[engine] restore kernel forwarding after clearing exit upstream: %v", err)
	}
}
