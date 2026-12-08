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
// bypass, domain direct-bypass rules, China Mainland bypass, and custom direct DNS.
// Nil pointer or nil slice fields preserve saved settings; non-nil empty slices clear lists.
type ExitNodeOptions struct {
	Target            string
	KeepTarget        bool
	AllowLAN          *bool
	BlockDirectBypass *bool
	ExitNoFallback    *bool
	Bypass            []string
	BypassDomains     []string
	BypassCN          *bool
	BypassDNS         []string
}

type compiledDirectBypass struct {
	exitActive bool
	exitNode   string
	bypassCN   bool
	prefixes   []netip.Prefix
	rawDomains []string
	domains    *cnrules.CompiledRules
	dnsServers []string
}

func (c *compiledDirectBypass) matchesDomain(qNameLower string) bool {
	if c == nil || !c.exitActive || qNameLower == "" {
		return false
	}
	if !c.domains.IsEmpty() && c.domains.MatchesDomain(qNameLower) {
		return true
	}
	return c.bypassCN && cnrules.MatchCNDomain(qNameLower)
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

func (c *directBypassIPCache) Insert(addr netip.Addr, now time.Time, ttl time.Duration) {
	if !addr.IsValid() {
		return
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
	if prev, ok := c.entries[addr]; ok {
		if expNano > prev {
			c.entries[addr] = expNano
		}
		return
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

// ApplyExitNodeOptions validates, persists, and hot-applies exit-node selection,
// guards, and IP/domain/CN/DNS direct-bypass settings atomically with rollback.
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

	e.mu.RLock()
	nm, running := e.netMap, e.running
	e.mu.RUnlock()

	key := exitTargetKey(nm, target)
	if key.IsZero() && strings.EqualFold(target, previous.ExitNode) {
		key = previous.ExitNodeKey
	}
	if target != "" && key.IsZero() && !strings.EqualFold(target, previous.ExitNode) {
		return fmt.Errorf("peer %q not found or has no approved default route", target)
	}

	if err := e.stateMgr.Update(func(s *state.ConfigState) {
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
		if opts.BypassCN != nil {
			s.ExitBypassCN = *opts.BypassCN
		}
		if opts.BypassDNS != nil {
			s.ExitBypassDNS = normDNS
		}
	}); err != nil {
		return err
	}
	e.syncDirectBypassFromConfig(e.stateMgr.Get(), false)

	apply := func() error {
		if !running {
			return e.clearSystemNetworkLocked()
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
			s.ExitBypassCN = previous.ExitBypassCN
			s.ExitBypassDNS = previous.ExitBypassDNS
		})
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
		prev.bypassCN == cfg.ExitBypassCN &&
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
		bypassCN:   cfg.ExitBypassCN,
		prefixes:   slices.Clone(cfg.ExitBypass),
		rawDomains: slices.Clone(cfg.ExitBypassDomains),
		domains:    compiled,
		dnsServers: slices.Clone(cfg.ExitBypassDNS),
	}
	e.directBypass.Store(next)
	e.directBypassIPCache.Clear()
	e.resetDirectBypassGatewayFlows()
}

func (e *Engine) resetDirectBypassRuntime() {
	e.directBypassIPCache.Clear()
	e.resetDirectBypassGatewayFlows()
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

func (e *Engine) matchesDirectBypassDomain(qNameLower string) bool {
	if qNameLower == "" || e.isMagicDNSName(qNameLower) {
		return false
	}
	return e.directBypass.Load().matchesDomain(qNameLower)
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
	if qName := extractDNSQueryNameLower(query); qName != "" && e.matchesDirectBypassDomain(qName) {
		return e.queryDirectBypassDNS(ctx, query)
	}
	return e.queryExitDNS(ctx, query)
}

func (e *Engine) queryDirectBypassDNS(ctx context.Context, query []byte) ([]byte, error) {
	if e.directBypassDNSExchange != nil {
		reply, err := e.directBypassDNSExchange(ctx, query)
		if err != nil {
			return nil, err
		}
		if !dns.ValidResponse(query, reply) {
			return nil, errors.New("direct bypass DNS returned invalid response")
		}
		e.cacheDirectBypassDNSAnswers(reply)
		return reply, nil
	}

	db := e.directBypass.Load()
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
			if db != nil && db.bypassCN {
				upstreams = []string{"223.5.5.5", "119.29.29.29"}
			} else {
				upstreams = []string{"1.1.1.1", "8.8.8.8"}
			}
		}
	}

	var dial func(context.Context, string, string) (net.Conn, error)
	if e.underlay != nil {
		dial = e.underlay.DialContext
	} else if e.gatewayUDPDial != nil || e.gatewayTCPDial != nil {
		dial = e.dialDirectBypassDNS
	}
	reply, err := dns.Exchange(ctx, query, upstreams, dial)
	if err != nil {
		return nil, err
	}
	e.cacheDirectBypassDNSAnswers(reply)
	return reply, nil
}

func (e *Engine) cacheDirectBypassDNSAnswers(reply []byte) {
	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil || !hdr.Response || hdr.RCode != dnsmessage.RCodeSuccess {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	now := e.now()
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return
		}
		ttl := time.Duration(rh.TTL) * time.Second
		switch rh.Type {
		case dnsmessage.TypeA:
			if res, err := p.AResource(); err == nil {
				e.recordDirectBypassIP(netip.AddrFrom4(res.A), now, ttl)
			}
		case dnsmessage.TypeAAAA:
			if res, err := p.AAAAResource(); err == nil {
				e.recordDirectBypassIP(netip.AddrFrom16(res.AAAA), now, ttl)
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}
}

func (e *Engine) recordDirectBypassIP(ip netip.Addr, now time.Time, ttl time.Duration) {
	ip = ip.Unmap()
	if !ip.IsValid() || e.isMagicDNS(ip) || e.isOverlayAddr(ip) || types.IsOverlayAddr(ip) || types.IsSpecialNonRoutableAddr(ip) {
		return
	}
	e.directBypassIPCache.Insert(ip, now, ttl)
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
	if e.directBypassIPCache.Contains(dst, e.now()) {
		return true
	}
	if matchesPrefixSlice(db.prefixes, dst) {
		return true
	}
	return db.bypassCN && cnrules.IsCNIP(dst)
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
	if parsed.Proto == pktutil.ProtoUDP && parsed.DstPort == 53 && (!db.domains.IsEmpty() || db.bypassCN) {
		if qName := extractDNSQueryNameLower(parsed.Payload); qName != "" {
			if !e.isMagicDNSName(qName) && db.matchesDomain(qName) {
				if e.acquireDNSWorker() {
					query := append([]byte(nil), parsed.Payload...)
					srcIP, dstIP, srcPort, version := parsed.SrcIP, parsed.DstIP, parsed.SrcPort, parsed.Version
					go func() {
						defer e.releaseDNSWorker()
						ctx, cancel := context.WithTimeout(context.Background(), dns.QueryTimeout)
						defer cancel()
						wire, err := e.queryDirectBypassDNS(ctx, query)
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
					}()
				}
				return true
			}
			// Do not let generic CN-IP matching send an unmatched domain's UDP:53 query
			// directly to a domestic ISP resolver; only explicit ExitBypass CIDRs may do so.
			if !e.directBypassIPCache.Contains(parsed.DstIP, e.now()) && !matchesPrefixSlice(db.prefixes, parsed.DstIP) {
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
	if runtime.GOOS == "darwin" && (cfg.BlockDirectBypass || cfg.ExitNoFallback) {
		for _, ip := range e.directBypassIPCache.ActiveAddrs(e.now()) {
			addAddr(ip)
		}
	}
}
