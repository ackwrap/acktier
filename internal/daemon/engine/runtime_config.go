package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

// RuntimeConfigUpdate contains daemon settings that can be applied live via
// LocalAPI without restarting acktierd or tearing down the system TUN device.
type RuntimeConfigUpdate struct {
	Hostname           *string          `json:"hostname,omitempty"`
	AdvertisedRoutes   *[]netip.Prefix  `json:"advertisedRoutes,omitempty"`
	RelayMode          *types.RelayMode `json:"relayMode,omitempty"`
	CanRelay           *bool            `json:"canRelay,omitempty"`
	MaxRelayMbps       *float64         `json:"maxRelayMbps,omitempty"`
	ControlLeaseTTL    *string          `json:"controlLeaseTTL,omitempty"`
	EnableUPnP         *bool            `json:"enableUpnp,omitempty"`
	EnableLANDiscovery *bool            `json:"enableLanDiscovery,omitempty"`
	BlockL2Outbound    *bool            `json:"blockL2Outbound,omitempty"`
	BlockDirectBypass  *bool            `json:"blockDirectBypass,omitempty"`
	ExitNoFallback     *bool            `json:"exitNoFallback,omitempty"`
}

func (e *Engine) isPortMapEnabled() bool {
	e.mu.RLock()
	enabled := e.enablePortMap
	e.mu.RUnlock()
	return enabled
}

// startLANDiscoveryLocked launches the L2 LAN discovery beacon under a child
// context of runCtx so it can be hot-stopped without restarting the daemon.
// Caller must hold e.sessionMu.
func (e *Engine) startLANDiscoveryLocked(runCtx context.Context, selfKey types.PublicKey) {
	if e.lanCancel != nil {
		e.lanCancel()
	}
	lanCtx, lanCancel := context.WithCancel(runCtx)
	e.lanCancel = lanCancel
	ld := nat.NewLANDiscovery(selfKey, e.hub.LocalPorts, func(peerKey types.PublicKey, eps []types.Endpoint) {
		if e.getPeerRuntime(peerKey) != nil {
			added := e.selector.SetCandidates(peerKey, eps)
			if _, _, verified := e.selector.BestEndpoint(peerKey); added || !verified {
				e.probePeerCandidates(peerKey, eps, false)
			}
		}
	})
	if e.underlay != nil {
		go ld.RunWithListener(lanCtx, e.underlay.ListenPacket)
	} else {
		go ld.Run(lanCtx)
	}
}

// UpdateRuntimeConfig validates, persists, and hot-applies runtime settings
// without restarting the daemon or interrupting the TUN device and exit routes.
func (e *Engine) UpdateRuntimeConfig(ctx context.Context, upd RuntimeConfigUpdate) error {
	var normalizedHost string
	if upd.Hostname != nil {
		normalizedHost = types.NormalizeHostname(*upd.Hostname)
		if normalizedHost == "" {
			return errors.New("hostname cannot be empty")
		}
	}
	if upd.RelayMode != nil {
		switch *upd.RelayMode {
		case "", types.RelayModeAuto, types.RelayModeOn, types.RelayModeOff:
		default:
			return fmt.Errorf("invalid relay mode %q", *upd.RelayMode)
		}
	}
	if upd.MaxRelayMbps != nil {
		v := *upd.MaxRelayMbps
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("invalid max relay Mbps %v", v)
		}
	}
	var parsedTTL time.Duration
	if upd.ControlLeaseTTL != nil {
		raw := strings.TrimSpace(*upd.ControlLeaseTTL)
		if raw == "" {
			parsedTTL = DefaultControlLeaseTTL
		} else {
			d, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("invalid control lease TTL %q: %w", raw, err)
			}
			if d < time.Minute {
				return fmt.Errorf("control lease TTL %s must be at least 1m", d)
			}
			parsedTTL = d
		}
	}

	e.hostnameMu.Lock()
	defer e.hostnameMu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	e.sessionMu.Lock()
	if err := ctx.Err(); err != nil {
		e.sessionMu.Unlock()
		return err
	}
	select {
	case <-e.closedCh:
		e.sessionMu.Unlock()
		return net.ErrClosed
	default:
	}

	rollbackGuard, err := e.updateRuntimeExitGuardLocked(upd)
	if err != nil {
		e.sessionMu.Unlock()
		return err
	}
	if e.persistRuntimeDefaults != nil {
		if err := e.persistRuntimeDefaults(upd); err != nil {
			err = errors.Join(err, rollbackGuard())
			e.sessionMu.Unlock()
			return fmt.Errorf("save runtime startup defaults: %w", err)
		}
	}
	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		if upd.Hostname != nil {
			s.Hostname = normalizedHost
		}
		if upd.AdvertisedRoutes != nil {
			s.AdvertisedRoutes = append([]netip.Prefix(nil), (*upd.AdvertisedRoutes)...)
		}
		if upd.RelayMode != nil {
			mode := *upd.RelayMode
			if mode == "" {
				mode = types.RelayModeAuto
			}
			s.RelayMode = mode
			s.CanRelay = mode == types.RelayModeOn
		} else if upd.CanRelay != nil {
			s.CanRelay = *upd.CanRelay
			if *upd.CanRelay {
				s.RelayMode = types.RelayModeOn
			} else if s.RelayMode == types.RelayModeOn {
				s.RelayMode = types.RelayModeAuto
			}
		}
		if upd.MaxRelayMbps != nil {
			s.MaxRelayMbps = *upd.MaxRelayMbps
		}
	}); err != nil {
		err = errors.Join(err, rollbackGuard())
		e.sessionMu.Unlock()
		return fmt.Errorf("persist runtime config: %w", err)
	}

	var refreshUPnPCtx context.Context
	if parsedTTL > 0 || upd.EnableUPnP != nil {
		e.mu.Lock()
		if parsedTTL > 0 {
			e.controlLeaseTTL = parsedTTL
			if current := e.controlUntil.Load(); current != nil {
				if limit := e.controlDeadlineLocked(time.Now()); limit.Before(*current) {
					e.controlUntil.Store(&limit)
				}
			}
		}
		if upd.EnableUPnP != nil {
			e.enablePortMap = *upd.EnableUPnP
			if *upd.EnableUPnP && e.controlCtx != nil {
				refreshUPnPCtx = e.controlCtx
			}
		}
		e.mu.Unlock()
	}

	if upd.EnableLANDiscovery != nil {
		e.enableLANDiscovery = *upd.EnableLANDiscovery
		if !*upd.EnableLANDiscovery {
			if e.lanCancel != nil {
				e.lanCancel()
				e.lanCancel = nil
			}
		} else if e.lanCancel == nil && e.controlCtx != nil {
			e.startLANDiscoveryLocked(e.controlCtx, e.stateMgr.Get().NodeKey.Public())
		}
	}

	needsSync := upd.Hostname != nil || upd.AdvertisedRoutes != nil || upd.RelayMode != nil || upd.CanRelay != nil
	var req *http.Request
	var session context.Context
	if needsSync {
		req, session, err = e.metadataRegisterRequestLocked(ctx)
	}
	e.sessionMu.Unlock()
	if refreshUPnPCtx != nil {
		go e.refreshPortMappings(refreshUPnPCtx)
	}
	if err != nil || req == nil {
		return err
	}
	return e.submitMetadataRegister(ctx, cancel, session, req)
}

// Update and, on failure, reapply only the exit fields while sessionMu still
// serializes changes from both LocalAPI entry points.
func (e *Engine) updateRuntimeExitGuardLocked(upd RuntimeConfigUpdate) (func() error, error) {
	noChange := func() error { return nil }
	if upd.BlockL2Outbound == nil && upd.BlockDirectBypass == nil && upd.ExitNoFallback == nil {
		return noChange, nil
	}
	previous := e.stateMgr.Get()
	blockL2, block, noFallback := previous.BlockL2Outbound, previous.BlockDirectBypass, previous.ExitNoFallback
	if upd.BlockL2Outbound != nil {
		blockL2 = *upd.BlockL2Outbound
	}
	if upd.BlockDirectBypass != nil {
		block = *upd.BlockDirectBypass
	}
	if upd.ExitNoFallback != nil {
		noFallback = *upd.ExitNoFallback
		if noFallback && previous.ExitNode == "" {
			return nil, errors.New("exit no-fallback requires a global exit node")
		}
	}
	e.mu.RLock()
	nm, running := e.netMap, e.running
	e.mu.RUnlock()
	apply := func(blockL2, block, noFallback bool) error {
		if err := e.stateMgr.Update(func(s *state.ConfigState) {
			s.BlockL2Outbound, s.BlockDirectBypass, s.ExitNoFallback = blockL2, block, noFallback
		}); err != nil {
			return err
		}
		if !running {
			if previous.ExitNoFallback && !noFallback {
				return e.clearSystemNetworkLocked()
			}
			return nil
		}
		if nm.Self.ID != 0 {
			err := e.applyNetMap(nm, false)
			// A colliding pool is still reported in status, but it must
			// not prevent the user from disarming ExitNoFallback.
			if previous.ExitNoFallback && !noFallback && isOnlyOverlayConflict(err) {
				return nil
			}
			return err
		}
		return e.syncNetworkLocked(nm, nil)
	}
	rollback := func() error { return apply(previous.BlockL2Outbound, previous.BlockDirectBypass, previous.ExitNoFallback) }
	if err := apply(blockL2, block, noFallback); err != nil {
		return nil, errors.Join(err, rollback())
	}
	return rollback, nil
}

// metadataRegisterRequestLocked builds a metadata-only /api/v1/node/register
// request using the current persisted state and active listeners. Caller must
// hold e.sessionMu.
func (e *Engine) metadataRegisterRequestLocked(ctx context.Context) (*http.Request, context.Context, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	cur := e.stateMgr.Get()
	serverURL := strings.TrimRight(strings.TrimSpace(cur.ServerURL), "/")
	originToken := e.stateMgr.TokenForServer(serverURL)
	if e.controlCtx == nil || originToken == "" {
		return nil, nil, nil
	}
	regReq := types.RegisterRequest{
		MachineKey:       cur.MachineKey.Public(),
		NodeKey:          cur.NodeKey.Public(),
		Hostname:         cur.Hostname,
		OS:               runtime.GOOS,
		IPv6Support:      tun.EnrollmentIPv6Support(e.tunDev),
		TransportPorts:   e.collectLocalTransportPorts(),
		Endpoints:        e.collectLocalEndpoints(),
		AdvertisedRoutes: reportedRoutes(cur.AdvertisedRoutes),
		CanRelay:         e.effectiveCanRelay(),
		MeshSourceRoute:  true,
		OwnerNetworkID:   e.ownerNetworkID,
	}
	bodyBytes, err := json.Marshal(regReq)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/api/v1/node/register", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+originToken)
	req.Header.Set("Prefer", "return=minimal")
	return req, e.controlCtx, nil
}

func (e *Engine) submitMetadataRegister(ctx context.Context, cancel context.CancelFunc, session context.Context, req *http.Request) error {
	stop := context.AfterFunc(session, cancel)
	defer stop()
	if session.Err() != nil {
		return session.Err()
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sync node metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("sync node metadata failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, types.MaxControlMessageBytes))
	return ctx.Err()
}
