package engine

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/pkg/types"
)

const echoProofLifetime = 1500 * time.Millisecond

// One immutable snapshot per settings change. Do not feed simulated delays
// into peer measurements, path selection or the diagnostic Ping API.
type echoSettings struct {
	types.ICMPSimulation
	ctx    context.Context
	cancel context.CancelFunc
}

type echoSimulator struct {
	mu       sync.Mutex
	settings atomic.Pointer[echoSettings]
	pending  atomic.Int32
}

type peerEchoHealth struct {
	generation uint64
	confirmed  time.Time
	checking   chan struct{}
}

func (s *echoSimulator) enabled() bool {
	cfg := s.settings.Load()
	return cfg != nil && cfg.Enabled
}

func (s *echoSimulator) install(c types.ICMPSimulation) {
	if c.Validate() != nil {
		// Profiles created before this option have no range.
		c = types.ICMPSimulation{MinMS: 15, MaxMS: 25}
	}
	ctx, cancel := context.WithCancel(context.Background())
	if previous := s.settings.Swap(&echoSettings{c, ctx, cancel}); previous != nil {
		previous.cancel()
	}
}

// Release pending timers and checks on Down or loss of authorization.
func (s *echoSimulator) resetPending() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg := s.settings.Load(); cfg != nil && cfg.Enabled {
		s.install(cfg.ICMPSimulation)
	}
}

func (e *Engine) ICMPSimulation() types.ICMPSimulation {
	if cfg := e.icmpSimulation.settings.Load(); cfg != nil {
		return cfg.ICMPSimulation
	}
	return types.ICMPSimulation{MinMS: 15, MaxMS: 25}
}

func (e *Engine) SetICMPSimulation(c types.ICMPSimulation) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s := &e.icmpSimulation
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.ICMPSimulation() == c {
		return nil
	}
	if err := e.stateMgr.Update(func(st *state.ConfigState) { st.ICMPSimulation = c }); err != nil {
		return err
	}
	s.install(c)
	return nil
}

// A peer may simultaneously be a mesh target, a subnet router and an
// exit node. Only the default exit route can produce a simulated echo.
type echoRoute struct {
	gateway       *peerRuntime
	local, remote netip.Addr
}

func (e *Engine) matchesEchoRoute(r echoRoute) bool {
	if e.shouldDirectBypassExitIP(r.remote) {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	self := e.netMap.Self
	if r.local != self.IPv4 && r.local != self.IPv6 {
		return false
	}
	// A new subnet route through the same peer also invalidates a pending echo.
	gateway, viaExit := e.lookupPeerByDstIPLocked(r.remote)
	return viaExit && gateway == r.gateway
}

// Called only for Echo requests read from the TUN after ACL, bypass and MTU checks.
func (e *Engine) simulateExitEcho(pr *peerRuntime, req pktutil.ParsedPacket) bool {
	s := &e.icmpSimulation
	cfg := s.settings.Load()
	if cfg == nil || !cfg.Enabled || !(isPublicIPv4Addr(req.DstIP) || isPublicIPv6Addr(req.DstIP)) {
		return false
	}
	start := time.Now()
	route := echoRoute{gateway: pr, local: req.SrcIP, remote: req.DstIP}
	if !e.matchesEchoRoute(route) {
		return false
	}
	pr.mu.RLock()
	gen, online := pr.echoHealth.generation, pr.meta.Online
	pr.mu.RUnlock()
	if !online {
		return true
	}
	// Bound retained packet memory and timers even for rapid or very long pings.
	if s.pending.Add(1) > 128 {
		s.pending.Add(-1)
		return true
	}
	reply, ok := pktutil.BuildICMPEchoReply(req)
	if !ok {
		s.pending.Add(-1)
		return true
	}
	delay := time.Duration(cfg.MinMS+rand.IntN(cfg.MaxMS-cfg.MinMS+1)) * time.Millisecond
	req.Payload = nil // The TUN read buffer is borrowed. The reply owns its copy.
	go e.deliverSimulatedEcho(cfg, route, gen, req, reply, start.Add(delay))
	return true
}

func (e *Engine) echoRouteCurrent(cfg *echoSettings, route echoRoute, gen uint64) bool {
	if e.icmpSimulation.settings.Load() != cfg || !e.isRunning() || !e.matchesEchoRoute(route) {
		return false
	}
	pr := route.gateway
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	return pr.meta.Online && pr.echoHealth.generation == gen
}

// Coalesce diagnostics per peer. A stale center "online" bit alone never
// suffices. The authenticated Pong handler timestamps successful probes.
func (e *Engine) checkEchoPeer(cfg *echoSettings, pr *peerRuntime, gen uint64, maxAge time.Duration) bool {
	pr.mu.Lock()
	if !pr.meta.Online || pr.echoHealth.generation != gen {
		pr.mu.Unlock()
		return false
	}
	if time.Since(pr.echoHealth.confirmed) < maxAge {
		pr.mu.Unlock()
		return true
	}
	wait := pr.echoHealth.checking
	if wait == nil {
		wait = make(chan struct{})
		pr.echoHealth.checking = wait
		pr.mu.Unlock()
		ctx, cancel := context.WithTimeout(cfg.ctx, 2*time.Second)
		_, _ = e.PingPeer(ctx, pr.nodeKey.String())
		cancel()
		pr.mu.Lock()
		if pr.echoHealth.checking == wait {
			pr.echoHealth.checking = nil
		}
		close(wait)
		pr.mu.Unlock()
	} else {
		pr.mu.Unlock()
		select {
		case <-wait:
		case <-cfg.ctx.Done():
			return false
		case <-e.closedCh:
			return false
		}
	}
	pr.mu.RLock()
	defer pr.mu.RUnlock()
	return pr.meta.Online && pr.echoHealth.generation == gen && time.Since(pr.echoHealth.confirmed) < maxAge
}

func (e *Engine) deliverSimulatedEcho(cfg *echoSettings, route echoRoute, gen uint64, req pktutil.ParsedPacket, reply []byte, due time.Time) {
	pr := route.gateway
	defer e.icmpSimulation.pending.Add(-1)
	if !e.echoRouteCurrent(cfg, route, gen) || !e.checkEchoPeer(cfg, pr, gen, echoProofLifetime) {
		return
	}
	if delay := time.Until(due); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-cfg.ctx.Done():
			return
		case <-e.closedCh:
			return
		case <-timer.C:
		}
	}
	// Recheck the route and gateway after any wait. An exit switch, new subnet
	// route or a new direct-bypass rule invalidates a queued reply.
	if !e.echoRouteCurrent(cfg, route, gen) ||
		!e.checkEchoPeer(cfg, pr, gen, echoProofLifetime) ||
		!e.pktFilter.AllowOutboundParsed(req) || !e.pktFilter.AllowInbound(reply) ||
		!e.echoRouteCurrent(cfg, route, gen) {
		return
	}
	lease := e.controlUntil.Load()
	if !e.isLeaseActive(lease) {
		return
	}
	e.writeLocalIPPacket(reply, lease)
	// Refresh in the background for the next system ping. Never hold up
	// the TUN reader or substitute a simulated value for a measured sample.
	e.checkEchoPeer(cfg, pr, gen, 400*time.Millisecond)
}
