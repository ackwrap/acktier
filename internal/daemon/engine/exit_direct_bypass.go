package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ackwrap/acktier/internal/daemon/cnrules"
	"github.com/ackwrap/acktier/internal/daemon/dns"
	"github.com/ackwrap/acktier/internal/daemon/netstack"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	maxDirectBypassIPCacheEntries = 8192
	minDirectBypassIPTTL          = 2 * time.Minute
	maxDirectBypassIPTTL          = 24 * time.Hour
)

var systemdResolvedStubAddr = netip.MustParseAddr("127.0.0.53")

// ExitNodeOptions configures global exit-node selection, strict guards, IP/CIDR
// bypass, domain direct-bypass rules, and custom direct DNS.
// Nil pointer or nil slice fields preserve saved settings; non-nil empty slices clear lists.
type ExitNodeOptions struct {
	Target                  string
	KeepTarget              bool
	ExpectedExitNode        *string
	RequireActiveSystemExit bool
	AllowLAN                *bool
	BlockDirectBypass       *bool
	ExitNoFallback          *bool
	Bypass                  []string
	BypassDomains           []string
	BypassDNS               []string
}

type compiledDirectBypass struct {
	exitActive bool
	exitNode   string
	prefixes   []netip.Prefix
	rawDomains []string
	domains    *cnrules.CompiledRules
	dnsServers []string
	ipCache    directBypassIPCache
}

func (c *compiledDirectBypass) matchesDomain(qNameLower string) bool {
	if c == nil || !c.exitActive || qNameLower == "" {
		return false
	}
	return !c.domains.IsEmpty() && c.domains.MatchesDomain(qNameLower)
}

type directBypassIPCache struct {
	mu      sync.RWMutex
	entries map[netip.Addr]int64 // unmapped IP -> unix nano expiry
}

func (c *directBypassIPCache) Clear() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func (c *directBypassIPCache) Contains(addr netip.Addr, now time.Time) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	nowNano := now.UnixNano()
	c.mu.RLock()
	exp, ok := c.entries[addr]
	c.mu.RUnlock()
	return ok && nowNano < exp
}

func (c *directBypassIPCache) Insert(addr netip.Addr, now time.Time, ttl time.Duration) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if ttl < minDirectBypassIPTTL {
		ttl = minDirectBypassIPTTL
	} else if ttl > maxDirectBypassIPTTL {
		ttl = maxDirectBypassIPTTL
	}
	nowNano := now.UnixNano()
	expNano := now.Add(ttl).UnixNano()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[netip.Addr]int64)
	}
	if prev, ok := c.entries[addr]; ok && nowNano < prev {
		if expNano > prev {
			c.entries[addr] = expNano
		}
		return false
	}
	if len(c.entries) >= maxDirectBypassIPCacheEntries {
		var oldestAddr netip.Addr
		var oldestExp int64
		for k, exp := range c.entries {
			if nowNano >= exp {
				delete(c.entries, k)
				continue
			}
			if !oldestAddr.IsValid() || exp < oldestExp {
				oldestAddr, oldestExp = k, exp
			}
		}
		if len(c.entries) >= maxDirectBypassIPCacheEntries && oldestAddr.IsValid() {
			delete(c.entries, oldestAddr)
		}
	}
	c.entries[addr] = expNano
	return true
}

func (c *directBypassIPCache) ActiveAddrs(now time.Time) []netip.Addr {
	nowNano := now.UnixNano()
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.entries) == 0 {
		return nil
	}
	out := make([]netip.Addr, 0, len(c.entries))
	for ip, exp := range c.entries {
		if nowNano < exp {
			out = append(out, ip)
		}
	}
	return out
}

func hasPendingExitResume(st state.ConfigState) bool {
	return st.WantRunning && st.ExitNode != "" &&
		(st.ServerURL != "" || st.ExitNoFallback || (st.Decentralized != nil && st.Decentralized.Enabled))
}

func stateOverlayPlan(cfg state.ConfigState) types.Overlay {
	if cfg.Owner == nil {
		return types.Overlay{}
	}
	if cfg.Owner.Checkpoint.Version != 0 {
		return cfg.Owner.Overlay
	}
	return cfg.Owner.Trust.Overlay
}

// ApplyInitialExitOptionsToState validates and persists startup exit/bypass
// overrides into stMgr before Engine.New runs, so startup bypass flags never
// trigger a post-init system network clear while an armed ExitNoFallback guard
// is waiting for auto-resume.
func ApplyInitialExitOptionsToState(stMgr *state.Manager, opts ExitNodeOptions) error {
	if stMgr == nil {
		return errors.New("engine: state manager is required")
	}
	var (
		prefixes    []netip.Prefix
		normDomains []string
		normDNS     []string
		err         error
	)
	if opts.Bypass != nil {
		if prefixes, err = parseExitBypass(opts.Bypass); err != nil {
			return err
		}
	}
	if opts.BypassDomains != nil {
		if normDomains, err = cnrules.NormalizeDomainRules(opts.BypassDomains); err != nil {
			return err
		}
	}
	previous := stMgr.Get()
	if opts.BypassDNS != nil {
		if normDNS, err = parseExitBypassDNS(opts.BypassDNS, stateOverlayPlan(previous)); err != nil {
			return err
		}
	}
	if opts.ExpectedExitNode != nil && *opts.ExpectedExitNode != previous.ExitNode {
		return ErrExitChanged
	}
	target := normalizeExitTarget(opts.Target)
	if opts.KeepTarget {
		target = previous.ExitNode
	}
	if target == "" && opts.ExitNoFallback != nil && *opts.ExitNoFallback {
		return errors.New("exit no-fallback requires a global exit node")
	}
	if opts.RequireActiveSystemExit && opts.ExitNoFallback != nil && *opts.ExitNoFallback {
		return errors.New("strict exit protection requires active system exit routes")
	}
	var key types.PublicKey
	if strings.EqualFold(target, previous.ExitNode) {
		key = previous.ExitNodeKey
	}
	return stMgr.Update(func(s *state.ConfigState) {
		s.ExitNode, s.ExitNodeKey = target, key
		if opts.AllowLAN != nil {
			s.AllowLANAccess = *opts.AllowLAN
		}
		if opts.BlockDirectBypass != nil {
			s.BlockDirectBypass = *opts.BlockDirectBypass
		}
		if target == "" {
			s.ExitNoFallback = false
		} else if opts.ExitNoFallback != nil {
			s.ExitNoFallback = *opts.ExitNoFallback
		}
		if opts.Bypass != nil {
			s.ExitBypass = prefixes
		}
		if opts.BypassDomains != nil {
			s.ExitBypassDomains = normDomains
		}
		if opts.BypassDNS != nil {
			s.ExitBypassDNS = normDNS
		}
	})
}

// ApplyExitNodeOptions validates, persists, and hot-applies exit-node selection,
// guards, and IP/domain/DNS direct-bypass settings atomically with rollback.
func (e *Engine) ApplyExitNodeOptions(opts ExitNodeOptions) error {
	var (
		prefixes    []netip.Prefix
		normDomains []string
		normDNS     []string
		err         error
	)
	if opts.Bypass != nil {
		if prefixes, err = parseExitBypass(opts.Bypass); err != nil {
			return err
		}
	}
	if opts.BypassDomains != nil {
		if normDomains, err = cnrules.NormalizeDomainRules(opts.BypassDomains); err != nil {
			return err
		}
	}

	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()

	if opts.BypassDNS != nil {
		if normDNS, err = parseExitBypassDNS(opts.BypassDNS, e.overlayPlan()); err != nil {
			return err
		}
	}

	previous := e.stateMgr.Get()
	e.mu.RLock()
	nm, running := e.netMap, e.running
	systemExit := e.systemExitActive
	e.mu.RUnlock()

	if opts.ExpectedExitNode != nil && *opts.ExpectedExitNode != exitTargetLabel(previous.ExitNode, previous.ExitNodeKey, nm.Peers) {
		return ErrExitChanged
	}

	target := normalizeExitTarget(opts.Target)
	if opts.KeepTarget {
		target = previous.ExitNode
	}
	if target != "" && e.isSelfExitNode() {
		return ErrSelfExitNodeConflict
	}
	if target == "" && opts.ExitNoFallback != nil && *opts.ExitNoFallback {
		return errors.New("exit no-fallback requires a global exit node")
	}
	if opts.RequireActiveSystemExit && opts.ExitNoFallback != nil && *opts.ExitNoFallback && (!systemExit || !e.isRunning()) {
		return errors.New("strict exit protection requires active system exit routes")
	}

	key := previous.ExitNodeKey
	if !opts.KeepTarget || key.IsZero() {
		key = exitTargetKey(nm, target)
		if target != "" && key.IsZero() {
			if !strings.EqualFold(target, previous.ExitNode) ||
				(!opts.KeepTarget && otherPeerMatchesExitTarget(nm.Peers, previous.ExitNodeKey, target)) {
				return fmt.Errorf("peer %q not found or has no approved default route", target)
			}
			key = previous.ExitNodeKey
		}
	}

	// Reject incompatible policy routing before persisting the selection or
	// briefly installing an unreachable rule during a failed hot switch.
	if target != "" && previous.ExitNode == "" {
		if err := e.preflightSystemExit(false); err != nil {
			return err
		}
	}
	nextBlock := previous.BlockDirectBypass
	if opts.BlockDirectBypass != nil {
		nextBlock = *opts.BlockDirectBypass
	}
	nextNoFallback := previous.ExitNoFallback
	if target == "" {
		nextNoFallback = false
	} else if opts.ExitNoFallback != nil {
		nextNoFallback = *opts.ExitNoFallback
	}
	persistGuards := e.persistRuntimeDefaults != nil && (opts.BlockDirectBypass != nil || opts.ExitNoFallback != nil)
	if persistGuards {
		if err := e.persistRuntimeDefaults(RuntimeConfigUpdate{
			BlockDirectBypass: &nextBlock,
			ExitNoFallback:    &nextNoFallback,
		}); err != nil {
			return fmt.Errorf("save runtime startup defaults: %w", err)
		}
	}

	if err := e.stateMgr.Update(func(s *state.ConfigState) {
		s.ExitNode, s.ExitNodeKey = target, key
		if opts.AllowLAN != nil {
			s.AllowLANAccess = *opts.AllowLAN
		}
		s.BlockDirectBypass = nextBlock
		s.ExitNoFallback = nextNoFallback
		if opts.Bypass != nil {
			s.ExitBypass = prefixes
		}
		if opts.BypassDomains != nil {
			s.ExitBypassDomains = normDomains
		}
		if opts.BypassDNS != nil {
			s.ExitBypassDNS = normDNS
		}
	}); err != nil {
		var restoreDefaults error
		if persistGuards {
			prevBlock, prevNF := previous.BlockDirectBypass, previous.ExitNoFallback
			restoreDefaults = e.persistRuntimeDefaults(RuntimeConfigUpdate{
				BlockDirectBypass: &prevBlock,
				ExitNoFallback:    &prevNF,
			})
		}
		return errors.Join(err, restoreDefaults)
	}
	e.syncDirectBypassFromConfig(e.stateMgr.Get(), false)

	apply := func() error {
		if !running {
			cur := e.stateMgr.Get()
			if (previous.ExitNoFallback && !cur.ExitNoFallback) || !hasPendingExitResume(cur) {
				return e.clearSystemNetworkLocked()
			}
			return nil
		}
		if nm.Self.ID != 0 {
			err := e.applyNetMap(nm, false)
			cur := e.stateMgr.Get()
			if (cur.ExitNode == "" || (previous.ExitNoFallback && !cur.ExitNoFallback)) && isOnlyOverlayConflict(err) {
				return nil
			}
			return err
		}
		return e.syncNetworkLocked(nm, nil)
	}
	if err := apply(); err != nil {
		restore := e.stateMgr.Update(func(s *state.ConfigState) {
			s.ExitNode, s.AllowLANAccess = previous.ExitNode, previous.AllowLANAccess
			s.BlockDirectBypass = previous.BlockDirectBypass
			s.ExitNoFallback = previous.ExitNoFallback
			s.ExitNodeKey = previous.ExitNodeKey
			s.ExitBypass = previous.ExitBypass
			s.ExitBypassDomains = previous.ExitBypassDomains
			s.ExitBypassDNS = previous.ExitBypassDNS
		})
		if persistGuards {
			prevBlock, prevNF := previous.BlockDirectBypass, previous.ExitNoFallback
			restore = errors.Join(restore, e.persistRuntimeDefaults(RuntimeConfigUpdate{
				BlockDirectBypass: &prevBlock,
				ExitNoFallback:    &prevNF,
			}))
		}
		e.syncDirectBypassFromConfig(previous, true)
		if restore == nil {
			restore = apply()
		}
		return errors.Join(err, restore)
	}
	if target == "" {
		e.mu.Lock()
		e.exitConflictCleared = ""
		e.mu.Unlock()
	}
	return nil
}

func parseExitBypassDNS(values []string, overlay types.Overlay) ([]string, error) {
	if values == nil {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "://") || strings.ContainsAny(item, "/?#") {
			return nil, fmt.Errorf("invalid exit bypass DNS server %q (expected IP or IP:port)", raw)
		}
		var (
			ip       netip.Addr
			port     uint16 = 53
			hasPort  bool
			parseErr error
		)
		if parsedIP, err := netip.ParseAddr(item); err == nil {
			if parsedIP.Zone() != "" {
				return nil, fmt.Errorf("invalid zoned exit bypass DNS server: %q", raw)
			}
			ip = parsedIP.Unmap()
		} else if ap, apErr := netip.ParseAddrPort(item); apErr == nil {
			if ap.Addr().Zone() != "" || ap.Port() == 0 {
				return nil, fmt.Errorf("invalid exit bypass DNS server: %q", raw)
			}
			ip, port, hasPort = ap.Addr().Unmap(), ap.Port(), true
		} else if host, portStr, splitErr := net.SplitHostPort(item); splitErr == nil {
			p, pErr := strconv.ParseUint(portStr, 10, 16)
			if pErr != nil || p == 0 {
				return nil, fmt.Errorf("invalid exit bypass DNS port in %q", raw)
			}
			if strings.EqualFold(host, "localhost") {
				ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
			} else {
				parsedHost, hErr := netip.ParseAddr(host)
				if hErr != nil || parsedHost.Zone() != "" {
					return nil, fmt.Errorf("invalid exit bypass DNS server %q (expected IP or IP:port)", raw)
				}
				ip = parsedHost.Unmap()
			}
			port, hasPort = uint16(p), true
		} else {
			parseErr = fmt.Errorf("invalid exit bypass DNS server %q (expected IP or IP:port)", raw)
		}
		if parseErr != nil {
			return nil, parseErr
		}
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, fmt.Errorf("invalid exit bypass DNS address: %q", raw)
		}
		if overlay.IsDNSAddr(ip) || overlay.Contains(ip) || ip == dns.MagicDNSIPv4 || ip == dns.MagicDNSIPv6 || types.IsOverlayAddr(ip) {
			return nil, fmt.Errorf("exit bypass DNS server %q conflicts with AckTier overlay or MagicDNS", raw)
		}
		if ip == systemdResolvedStubAddr && port == 53 {
			return nil, fmt.Errorf("exit bypass DNS server %q is the systemd-resolved stub and would loop with MagicDNS", raw)
		}
		norm := ip.String()
		if hasPort {
			norm = netip.AddrPortFrom(ip, port).String()
		}
		if _, exists := seen[norm]; !exists {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

func (e *Engine) syncDirectBypassFromConfig(cfg state.ConfigState, forceReset bool) {
	prev := e.directBypass.Load()
	same := prev != nil &&
		prev.exitNode == cfg.ExitNode &&
		slices.Equal(prev.prefixes, cfg.ExitBypass) &&
		slices.Equal(prev.rawDomains, cfg.ExitBypassDomains) &&
		slices.Equal(prev.dnsServers, cfg.ExitBypassDNS)
	if same && !forceReset {
		return
	}
	compiled, _, err := cnrules.CompileDomainRules(cfg.ExitBypassDomains)
	if err != nil {
		compiled = cnrules.CompileNormalizedRules(cfg.ExitBypassDomains)
	}
	next := &compiledDirectBypass{
		exitActive: cfg.ExitNode != "",
		exitNode:   cfg.ExitNode,
		prefixes:   slices.Clone(cfg.ExitBypass),
		rawDomains: slices.Clone(cfg.ExitBypassDomains),
		domains:    compiled,
		dnsServers: slices.Clone(cfg.ExitBypassDNS),
	}
	e.directBypass.Store(next)
	e.resetDirectBypassGatewayFlows()
}

func (e *Engine) resetDirectBypassRuntime() {
	e.syncDirectBypassFromConfig(e.stateMgr.Get(), true)
}

func (e *Engine) resetDirectBypassGatewayFlows() {
	e.directBypassGwMu.Lock()
	gw := e.directBypassGw
	e.directBypassGwMu.Unlock()
	if gw != nil {
		gw.ResetFlows()
	}
}

func (e *Engine) closeDirectBypassGateway() {
	e.directBypassGwMu.Lock()
	gw := e.directBypassGw
	e.directBypassGw = nil
	e.directBypassGwMu.Unlock()
	if gw != nil {
		_ = gw.Close()
	}
}

func (e *Engine) getDirectBypassGateway() *netstack.Gateway {
	e.directBypassGwMu.Lock()
	defer e.directBypassGwMu.Unlock()
	select {
	case <-e.closedCh:
		return nil
	default:
	}
	if e.directBypassGw == nil {
		e.directBypassGw = netstack.NewGateway(netstack.GatewayOptions{
			MTU:           e.tunDev.MTU(),
			DialTCP:       e.dialDirectBypassTCP,
			DialUDP:       e.dialDirectBypassUDP,
			Underlay:      e.underlay,
			HostProtected: e.isHostManagementOrLocalIP,
			IsOverlayAddr: e.isOverlayAddr,
			AllowFlow: func(_ netip.Addr, _ uint16, dst netip.Addr, _ uint16, _ uint8) bool {
				return e.isRunning() && e.shouldDirectBypassExitIP(dst)
			},
			SendBack: func(raw []byte) {
				if lease := e.controlUntil.Load(); lease != nil && time.Now().Before(*lease) {
					e.writeLocalIPPacket(raw, lease)
				}
			},
		})
	}
	return e.directBypassGw
}

func (e *Engine) dialDirectBypassTCP(ctx context.Context, network, address string) (net.Conn, error) {
	if e.gatewayTCPDial != nil {
		return e.gatewayTCPDial(ctx, network, address)
	}
	if e.underlay != nil {
		return e.underlay.DialContext(ctx, network, address)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
}

func (e *Engine) dialDirectBypassUDP(ctx context.Context, network, address string) (net.Conn, error) {
	if e.gatewayUDPDial != nil {
		return e.gatewayUDPDial(ctx, network, address)
	}
	if e.underlay != nil {
		return e.underlay.DialContext(ctx, network, address)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
}

func (e *Engine) dialDirectBypassDNS(ctx context.Context, network, address string) (net.Conn, error) {
	if strings.HasPrefix(network, "tcp") {
		return e.dialDirectBypassTCP(ctx, network, address)
	}
	return e.dialDirectBypassUDP(ctx, network, address)
}

func (e *Engine) isMagicDNSName(qNameLower string) bool {
	if _, _, _, ok := e.LookupDNS(qNameLower); ok {
		return true
	}
	e.mu.RLock()
	sfx := strings.Trim(strings.ToLower(strings.TrimSpace(e.netMap.DNS.MagicDNSSuffix)), ".")
	e.mu.RUnlock()
	if sfx == "" {
		sfx = "ack.internal"
	}
	return qNameLower == sfx || strings.HasSuffix(qNameLower, "."+sfx)
}

func (e *Engine) forwardMagicDNS(ctx context.Context, query []byte) ([]byte, error) {
	if qName := extractDNSQueryNameLower(query); qName != "" && !e.isMagicDNSName(qName) {
		if db := e.directBypass.Load(); db.matchesDomain(qName) {
			return e.queryDirectBypassDNS(ctx, db, query)
		}
	}
	return e.queryExitDNS(ctx, query)
}

func (e *Engine) queryDirectBypassDNS(ctx context.Context, db *compiledDirectBypass, query []byte) ([]byte, error) {
	if db == nil {
		db = e.directBypass.Load()
	}
	var reply []byte
	var err error
	if e.directBypassDNSExchange != nil {
		reply, err = e.directBypassDNSExchange(ctx, query)
		if err != nil {
			return nil, err
		}
		if !dns.ValidResponse(query, reply) {
			return nil, errors.New("direct bypass DNS returned invalid response")
		}
	} else {
		var upstreams []string
		if db != nil && len(db.dnsServers) > 0 {
			upstreams = db.dnsServers
		} else {
			var servers []netip.Addr
			if e.underlay != nil {
				if snap := e.underlay.Snapshot(); snap != nil {
					servers = snap.DNS
					if !e.underlay.Active() {
						servers = append(slices.Clone(snap.HostDNS), servers...)
					}
				}
			} else {
				servers = underlay.PhysicalDNSServers(ctx, e.tunDev.Name())
			}
			for _, s := range servers {
				s = s.Unmap()
				if !s.IsValid() || e.isMagicDNS(s) || e.isOverlayAddr(s) || types.IsOverlayAddr(s) || s == systemdResolvedStubAddr {
					continue
				}
				if name := s.String(); !slices.Contains(upstreams, name) {
					upstreams = append(upstreams, name)
				}
			}
			if len(upstreams) == 0 {
				upstreams = []string{"1.1.1.1", "8.8.8.8"}
			}
		}

		var dial func(context.Context, string, string) (net.Conn, error)
		if e.underlay != nil {
			dial = e.underlay.DialContext
		} else if e.gatewayUDPDial != nil || e.gatewayTCPDial != nil {
			dial = e.dialDirectBypassDNS
		}
		reply, err = dns.Exchange(ctx, query, upstreams, dial)
		if err != nil {
			return nil, err
		}
	}
	if e.cacheDirectBypassDNSAnswers(db, reply) {
		e.maybeRefreshStrictDirectBypassUnderlay(db)
	}
	return reply, nil
}

func (e *Engine) cacheDirectBypassDNSAnswers(db *compiledDirectBypass, reply []byte) bool {
	if db == nil {
		return false
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil || !hdr.Response || hdr.RCode != dnsmessage.RCodeSuccess {
		return false
	}
	if err := p.SkipAllQuestions(); err != nil {
		return false
	}
	now := e.now()
	var addedNew bool
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return addedNew
		}
		ttl := time.Duration(rh.TTL) * time.Second
		switch rh.Type {
		case dnsmessage.TypeA:
			if res, err := p.AResource(); err == nil {
				if e.recordDirectBypassIP(db, netip.AddrFrom4(res.A), now, ttl) {
					addedNew = true
				}
			}
		case dnsmessage.TypeAAAA:
			if res, err := p.AAAAResource(); err == nil {
				if e.recordDirectBypassIP(db, netip.AddrFrom16(res.AAAA), now, ttl) {
					addedNew = true
				}
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return addedNew
			}
		}
	}
	return addedNew
}

func (e *Engine) recordDirectBypassIP(db *compiledDirectBypass, ip netip.Addr, now time.Time, ttl time.Duration) bool {
	if db == nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || e.isMagicDNS(ip) || e.isOverlayAddr(ip) || types.IsOverlayAddr(ip) || types.IsSpecialNonRoutableAddr(ip) {
		return false
	}
	return db.ipCache.Insert(ip, now, ttl)
}

func (e *Engine) strictUnderlayTracksBypassIPs() bool {
	return runtime.GOOS == "darwin" || e.syncStrictUnderlayOnBypassIPForTest
}

func (e *Engine) maybeRefreshStrictDirectBypassUnderlay(db *compiledDirectBypass) {
	if db == nil || !e.strictUnderlayTracksBypassIPs() || db != e.directBypass.Load() {
		return
	}
	if _, ok := e.tunDev.(tun.SystemDevice); !ok {
		return
	}
	e.mu.RLock()
	running := e.running
	e.mu.RUnlock()
	if !running {
		return
	}
	cfg := e.stateMgr.Get()
	if cfg.ExitNode == "" || (!cfg.BlockDirectBypass && !cfg.ExitNoFallback) {
		return
	}
	e.sessionMu.Lock()
	defer e.sessionMu.Unlock()
	if db != e.directBypass.Load() {
		return
	}
	cur := e.stateMgr.Get()
	if cur.ExitNode == "" || (!cur.BlockDirectBypass && !cur.ExitNoFallback) {
		return
	}
	e.mu.RLock()
	running = e.running
	nm := e.netMap
	subnets := make([]netip.Prefix, 0, len(e.routeTable))
	for _, route := range e.routeTable {
		subnets = append(subnets, route.prefix)
	}
	e.mu.RUnlock()
	if !running {
		return
	}
	_ = e.syncNetworkLocked(nm, subnets)
}

func (e *Engine) shouldDirectBypassExitIP(dst netip.Addr) bool {
	return e.shouldDirectBypassExitIPWith(e.directBypass.Load(), dst)
}

func (e *Engine) shouldDirectBypassExitIPWith(db *compiledDirectBypass, dst netip.Addr) bool {
	if db == nil || !db.exitActive || !dst.IsValid() {
		return false
	}
	dst = dst.Unmap()
	if e.isOverlayAddr(dst) || e.isMagicDNS(dst) || types.IsOverlayAddr(dst) || types.IsSpecialNonRoutableAddr(dst) {
		return false
	}
	if db.ipCache.Contains(dst, e.now()) {
		return true
	}
	return matchesPrefixSlice(db.prefixes, dst)
}

func matchesPrefixSlice(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// handleDirectBypassExitPacket intercepts outbound packets that would otherwise
// route through the global Exit Node and either split-resolves transit UDP:53 DNS
// queries (e.g. OpenWrt LAN clients) or forwards matched traffic directly over the
// local physical interface via directBypassGw.
func (e *Engine) handleDirectBypassExitPacket(pkt []byte, parsed pktutil.ParsedPacket) bool {
	db := e.directBypass.Load()
	if db == nil || !db.exitActive {
		return false
	}
	if parsed.Proto == pktutil.ProtoUDP && parsed.DstPort == 53 && !db.domains.IsEmpty() {
		if qName := extractDNSQueryNameLower(parsed.Payload); qName != "" {
			if !e.isMagicDNSName(qName) && db.matchesDomain(qName) {
				if e.acquireDNSWorker() {
					query := append([]byte(nil), parsed.Payload...)
					srcIP, dstIP, srcPort, version := parsed.SrcIP, parsed.DstIP, parsed.SrcPort, parsed.Version
					go func(reqDB *compiledDirectBypass) {
						defer e.releaseDNSWorker()
						ctx, cancel := context.WithTimeout(context.Background(), dns.QueryTimeout)
						defer cancel()
						wire, err := e.queryDirectBypassDNS(ctx, reqDB, query)
						if err != nil || !e.isRunning() {
							return
						}
						limit := e.tunDev.MTU() - 28
						if version == 6 {
							limit = e.tunDev.MTU() - 48
						}
						wire = dns.FitUDP(query, wire, limit)
						if len(wire) != 0 {
							reply := pktutil.BuildUDPPacket(dstIP, srcIP, 53, srcPort, wire)
							if lease := e.controlUntil.Load(); lease != nil && time.Now().Before(*lease) {
								e.writeLocalIPPacket(reply, lease)
							}
						}
					}(db)
				}
				return true
			}
			if !db.ipCache.Contains(parsed.DstIP, e.now()) && !matchesPrefixSlice(db.prefixes, parsed.DstIP) {
				return false
			}
		}
	}
	if !e.shouldDirectBypassExitIPWith(db, parsed.DstIP) {
		return false
	}
	gw := e.getDirectBypassGateway()
	if gw == nil {
		return false
	}
	owned := append([]byte(nil), pkt...)
	return gw.HandlePacket(owned)
}

func extractDNSQueryNameLower(payload []byte) string {
	var p dnsmessage.Parser
	hdr, err := p.Start(payload)
	if err != nil || hdr.Response || hdr.OpCode != 0 {
		return ""
	}
	q, err := p.Question()
	if err != nil {
		return ""
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
}

func (e *Engine) appendDirectBypassUnderlayAddrs(cfg state.ConfigState, addAddr func(netip.Addr), addHostPort func(string)) {
	for _, ns := range cfg.ExitBypassDNS {
		addHostPort(ns)
	}
	if e.strictUnderlayTracksBypassIPs() && (cfg.BlockDirectBypass || cfg.ExitNoFallback) {
		if db := e.directBypass.Load(); db != nil {
			for _, ip := range db.ipCache.ActiveAddrs(e.now()) {
				addAddr(ip)
			}
		}
	}
}
