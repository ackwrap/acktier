package nat

import (
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultPublicSTUNServers provides a diverse multi-vendor set of verified
// standard RFC 5389 public STUN servers (low-latency CN primaries + global
// fallbacks) used when self-hosted STUN is unavailable or disabled.
var DefaultPublicSTUNServers = []string{
	// Low-latency domestic CN providers.
	"stun.douyucdn.cn:18000",
	"stun.chat.bilibili.com:3478",
	"stun.miwifi.com:3478",
	"stun.hitv.com:3478",
	// Global multi-vendor providers.
	"stun.cloudflare.com:3478",
	"stun.telnyx.com:3478",
	"global.stun.twilio.com:3478",
	"stun.freeswitch.org:3478",
	"stun.sipthor.net:3478",
	"stunserver2025.stunprotocol.org:3478",
	"stun.nextcloud.com:443",
	"stun.sipgate.net:3478",
}

const stunPoolFailureThreshold = 2

var stunPoolBackoffs = []time.Duration{
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
}

type stunServerHealth struct {
	consecutiveFailures int
	cooldownUntil       time.Time
}

// STUNPool selects deterministic multi-provider pairs of public STUN servers
// and applies a per-server circuit breaker with exponential backoff cooldowns.
type STUNPool struct {
	mu      sync.Mutex
	seed    []byte
	servers []string
	health  map[string]*stunServerHealth
}

// NewSTUNPool creates a public STUN pool deterministically seeded by seed.
// When customServers is empty (or contains only blanks), DefaultPublicSTUNServers is used.
func NewSTUNPool(seed []byte, customServers []string) *STUNPool {
	servers := normalizeSTUNServerList(customServers)
	if len(servers) == 0 {
		servers = slices.Clone(DefaultPublicSTUNServers)
	}
	return &STUNPool{
		seed:    slices.Clone(seed),
		servers: servers,
		health:  make(map[string]*stunServerHealth, len(servers)),
	}
}

// Servers returns a copy of the configured server list.
func (p *STUNPool) Servers() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.servers)
}

func (p *STUNPool) sameConfig(seed []byte, customServers []string) bool {
	want := normalizeSTUNServerList(customServers)
	if len(want) == 0 {
		want = DefaultPublicSTUNServers
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Equal(p.seed, seed) && slices.Equal(p.servers, want)
}

// SelectPair deterministically selects up to 2 servers for the given UTC day,
// preferring distinct providers/hostnames and skipping servers currently in cooldown.
// If all servers are in cooldown, the server whose cooldown expires soonest is
// returned as the primary target so recovery never deadlocks.
func (p *STUNPool) SelectPair(now time.Time) [2]string {
	if now.IsZero() {
		now = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.servers) == 0 {
		return [2]string{}
	}
	if len(p.servers) == 1 {
		return [2]string{p.servers[0], ""}
	}

	dayIndex := now.UTC().Unix() / 86400
	ordered := p.rankedServersLocked(dayIndex)

	healthy := make([]string, 0, len(ordered))
	type coolingEntry struct {
		addr  string
		until time.Time
		rank  int
	}
	cooling := make([]coolingEntry, 0, len(ordered))

	for i, addr := range ordered {
		if st := p.health[addr]; st != nil && !st.cooldownUntil.IsZero() && now.Before(st.cooldownUntil) {
			cooling = append(cooling, coolingEntry{addr: addr, until: st.cooldownUntil, rank: i})
			continue
		}
		healthy = append(healthy, addr)
	}

	if len(healthy) >= 2 {
		first := healthy[0]
		second := pickDistinctPartner(first, healthy[1:])
		return [2]string{first, second}
	}
	if len(healthy) == 1 {
		return [2]string{healthy[0], ""}
	}

	// All servers are in cooldown: pick the one whose cooldown expires soonest.
	sort.Slice(cooling, func(i, j int) bool {
		if !cooling[i].until.Equal(cooling[j].until) {
			return cooling[i].until.Before(cooling[j].until)
		}
		return cooling[i].rank < cooling[j].rank
	})
	return [2]string{cooling[0].addr, ""}
}

// RecordSuccess resets consecutive failures and clears any cooldown for addr.
func (p *STUNPool) RecordSuccess(addr string, now time.Time) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.health, addr)
}

// RecordFailure increments consecutive failures for addr and enters exponential
// backoff cooldown (2m -> 10m -> 30m -> 2h) once 2 consecutive failures occur.
func (p *STUNPool) RecordFailure(addr string, now time.Time) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	st := p.health[addr]
	if st == nil {
		st = &stunServerHealth{}
		p.health[addr] = st
	}
	st.consecutiveFailures++
	if st.consecutiveFailures < stunPoolFailureThreshold {
		return
	}
	idx := st.consecutiveFailures - stunPoolFailureThreshold
	if idx >= len(stunPoolBackoffs) {
		idx = len(stunPoolBackoffs) - 1
	}
	st.cooldownUntil = now.Add(stunPoolBackoffs[idx])
}

// InCooldown reports whether addr is currently cooled down at now.
func (p *STUNPool) InCooldown(addr string, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.health[strings.TrimSpace(addr)]
	return st != nil && !st.cooldownUntil.IsZero() && now.Before(st.cooldownUntil)
}

func (p *STUNPool) rankedServersLocked(dayIndex int64) []string {
	type scored struct {
		addr  string
		score uint64
	}
	items := make([]scored, len(p.servers))
	var dayBuf [8]byte
	binary.BigEndian.PutUint64(dayBuf[:], uint64(dayIndex))

	for i, addr := range p.servers {
		h := sha256.New()
		h.Write([]byte("acktier-stun-pool-v1:"))
		h.Write(p.seed)
		h.Write([]byte{0})
		h.Write(dayBuf[:])
		h.Write([]byte{0})
		h.Write([]byte(addr))
		sum := h.Sum(nil)
		items[i] = scored{
			addr:  addr,
			score: binary.BigEndian.Uint64(sum[:8]),
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score < items[j].score
		}
		return items[i].addr < items[j].addr
	})
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.addr
	}
	return out
}

func pickDistinctPartner(primary string, candidates []string) string {
	primaryProvider := providerKey(primary)
	primaryHost := splitSTUNHost(primary)

	for _, c := range candidates {
		if providerKey(c) != primaryProvider && splitSTUNHost(c) != primaryHost {
			return c
		}
	}
	for _, c := range candidates {
		if splitSTUNHost(c) != primaryHost {
			return c
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

func normalizeSTUNServerList(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(servers))
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

func splitSTUNHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.ToLower(host), "."))
}

func providerKey(addr string) string {
	host := splitSTUNHost(addr)
	if host == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	return labels[len(labels)-2] + "." + labels[len(labels)-1]
}

func deterministicJitter(seed []byte, maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	h := sha256.New()
	h.Write([]byte("acktier-stun-jitter-v1:"))
	h.Write(seed)
	sum := h.Sum(nil)
	v := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(v % uint64(maxJitter+1))
}
