package exitupstream

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// ModeRandom selects one random proxy from the pool and sticks with it until
	// Rotate(), pool eviction, or automatic random failover on dial error.
	ModeRandom = "random"
	// ModePerFlow selects a fresh random proxy from the pool for every new flow.
	ModePerFlow = "per-flow"

	// DefaultRefreshInterval is the default polling period for sub2proxy feeds.
	DefaultRefreshInterval = 60 * time.Second
)

// ErrDisabled is returned when an operation requires an active exit upstream
// (such as Rotate or ExchangeDNS) while exit upstream is disabled.
var ErrDisabled = errors.New("exit upstream is disabled")
var ErrNoProxy = errors.New("exit upstream has no available proxies")

// Config configures the exit-node upstream SOCKS5 proxy pool.
type Config struct {
	Proxies         []string      `json:"proxies,omitempty"`
	Sub2ProxyURL    string        `json:"sub2proxy,omitempty"`
	Mode            string        `json:"mode,omitempty"` // "random" (default) | "per-flow"
	DNSServers      []string      `json:"dnsServers,omitempty"`
	RefreshInterval time.Duration `json:"-"` // default 60s when Sub2ProxyURL != ""
}

// Status reports the current exit upstream runtime state with credentials redacted.
type Status struct {
	Enabled        bool      `json:"enabled"`
	Mode           string    `json:"mode,omitempty"`
	Proxies        []string  `json:"proxies,omitempty"`
	Sub2ProxyURL   string    `json:"sub2proxy,omitempty"`
	PoolSize       int       `json:"poolSize"`
	ActiveProxy    string    `json:"activeProxy,omitempty"` // redacted URL
	ActiveNodeName string    `json:"activeNodeName,omitempty"`
	ActivePool     string    `json:"activePool,omitempty"`
	ActiveGroup    string    `json:"activeGroup,omitempty"`
	ActiveExitIP   string    `json:"activeExitIp,omitempty"`
	ActiveCountry  string    `json:"activeCountry,omitempty"`
	DNSServers     []string  `json:"dnsServers,omitempty"`
	LastRefresh    time.Time `json:"lastRefresh,omitzero"`
	LastError      string    `json:"lastError,omitempty"`
}

// Manager manages a hot-swappable pool of SOCKS5 upstream proxies with
// random selection, automatic failover, and optional sub2proxy background polling.
type Manager struct {
	baseDial DialFunc
	httpCli  *http.Client

	mu             sync.RWMutex
	closed         bool
	enabled        bool
	generation     uint64
	cfg            Config
	mode           string
	sub2ProxyRaw   string
	sub2ProxyShown string
	dnsServers     []string
	staticPool     []ProxySpec
	pool           []ProxySpec
	active         ProxySpec
	hasActive      bool
	lastRefresh    time.Time
	lastError      string
	refreshCancel  context.CancelFunc

	wg sync.WaitGroup
}

// NewManager creates a new disabled exit upstream Manager.
func NewManager(baseDial DialFunc, httpCli *http.Client) *Manager {
	return &Manager{
		baseDial: defaultDial(baseDial),
		httpCli:  httpCli,
	}
}

// Configure validates and applies a new exit upstream configuration.
// Passing empty Proxies and empty Sub2ProxyURL disables upstream proxying cleanly.
func (m *Manager) Configure(ctx context.Context, cfg Config) (Status, error) {
	return m.configure(ctx, cfg, false, nil)
}

// ConfigureAndPersist commits the normalized configuration before publishing it to dialers.
func (m *Manager) ConfigureAndPersist(ctx context.Context, cfg Config, persist func(Config) error) (Status, error) {
	return m.configure(ctx, cfg, false, persist)
}

// Restore validates and restores a persisted exit upstream configuration on startup.
// Unlike Configure, if Sub2ProxyURL is temporarily unreachable or empty on boot,
// Restore keeps the configuration active with LastError populated and starts background
// polling so the pool recovers automatically once sub2proxy becomes reachable.
func (m *Manager) Restore(ctx context.Context, cfg Config) (Status, error) {
	return m.configure(ctx, cfg, true, nil)
}

func (m *Manager) configure(ctx context.Context, cfg Config, allowDeferredSub2Proxy bool, persist func(Config) error) (Status, error) {
	m.mu.RLock()
	previousGeneration := m.generation
	if !allowDeferredSub2Proxy {
		var err error
		cfg, err = m.resolveDisplayedConfigLocked(cfg)
		if err != nil {
			m.mu.RUnlock()
			return m.Status(), err
		}
	}
	m.mu.RUnlock()
	mode, err := normalizeMode(cfg.Mode)
	if err != nil {
		return m.Status(), err
	}

	staticPool := make([]ProxySpec, 0, len(cfg.Proxies))
	normalizedProxies := make([]string, 0, len(cfg.Proxies))
	for _, raw := range cfg.Proxies {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		spec, err := ParseProxyURL(trimmed)
		if err != nil {
			return m.Status(), fmt.Errorf("invalid proxy URL: %w", err)
		}
		staticPool = append(staticPool, spec)
		normalizedProxies = append(normalizedProxies, spec.RawURL)
	}
	staticPool = dedupeProxySpecs(staticPool)

	dnsServers := make([]string, 0, len(cfg.DNSServers))
	for _, raw := range cfg.DNSServers {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		ns, err := normalizeDNSServer(trimmed)
		if err != nil {
			return m.Status(), err
		}
		dnsServers = append(dnsServers, ns)
	}

	sub2Raw := strings.TrimSpace(cfg.Sub2ProxyURL)
	var sub2Shown string
	if sub2Raw != "" {
		primaryURL, _, err := NormalizeSub2ProxyURL(sub2Raw)
		if err != nil {
			return m.Status(), err
		}
		sub2Shown = redactHTTPURL(primaryURL)
	}

	enabled := len(staticPool) != 0 || sub2Raw != ""

	// Fetch live pool immediately when sub2proxy is configured (outside m.mu).
	var fetched []ProxySpec
	var lastRefresh time.Time
	var lastError string
	var deferredErr error
	if sub2Raw != "" {
		fetched, err = FetchSub2ProxyPool(ctx, m.httpCli, sub2Raw)
		if err != nil {
			if len(staticPool) == 0 && !allowDeferredSub2Proxy {
				return m.Status(), err
			}
			lastError = err.Error()
			if len(staticPool) == 0 {
				deferredErr = err
			}
		} else {
			lastRefresh = time.Now().UTC()
		}
	}

	pool := mergeProxyPools(fetched, staticPool)
	if enabled && len(pool) == 0 {
		if !allowDeferredSub2Proxy {
			return m.Status(), errors.New("sub2proxy feed returned no SOCKS5 proxies")
		}
		if deferredErr == nil {
			deferredErr = errors.New("sub2proxy feed returned no SOCKS5 proxies")
			lastError = deferredErr.Error()
		}
	}
	active, hasActive := pickRandomProxy(pool, "")

	interval := cfg.RefreshInterval
	if interval <= 0 {
		interval = DefaultRefreshInterval
	}

	storedCfg := Config{
		Proxies:         normalizedProxies,
		Sub2ProxyURL:    sub2Raw,
		Mode:            mode,
		DNSServers:      slices.Clone(dnsServers),
		RefreshInterval: cfg.RefreshInterval,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Status{}, errors.New("exit upstream manager is closed")
	}
	if m.generation != previousGeneration {
		return m.statusLocked(), errors.New("exit upstream configuration changed; refresh and retry")
	}
	if !enabled {
		storedCfg = Config{}
	}
	if persist != nil {
		if err := persist(storedCfg); err != nil {
			return m.statusLocked(), err
		}
	}
	m.stopRefresherLocked()
	m.generation++
	gen := m.generation
	m.enabled = enabled
	m.cfg = storedCfg
	m.mode = mode
	m.sub2ProxyRaw = sub2Raw
	m.sub2ProxyShown = sub2Shown
	m.dnsServers = slices.Clone(dnsServers)
	m.staticPool = slices.Clone(staticPool)
	m.pool = pool
	m.active = active
	m.hasActive = hasActive
	m.lastRefresh = lastRefresh
	m.lastError = lastError

	if sub2Raw != "" {
		refreshCtx, cancel := context.WithCancel(context.Background())
		m.refreshCancel = cancel
		m.wg.Add(1)
		go m.runRefresher(refreshCtx, gen, sub2Raw, interval)
	}
	return m.statusLocked(), deferredErr
}

// Rotate switches to a different random proxy from the pool (refreshing from sub2proxy first if configured).
func (m *Manager) Rotate(ctx context.Context) (Status, error) {
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return Status{}, errors.New("exit upstream manager is closed")
	}
	if !m.enabled {
		st := m.statusLocked()
		m.mu.RUnlock()
		return st, ErrDisabled
	}
	if m.mode == ModePerFlow {
		st := m.statusLocked()
		m.mu.RUnlock()
		return st, errors.New("per-flow mode has no fixed upstream to rotate")
	}
	sub2Raw := m.sub2ProxyRaw
	gen := m.generation
	m.mu.RUnlock()

	var fetched []ProxySpec
	var fetchErr error
	if sub2Raw != "" {
		fetched, fetchErr = FetchSub2ProxyPool(ctx, m.httpCli, sub2Raw)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return Status{}, errors.New("exit upstream manager is closed")
	}
	if !m.enabled {
		return m.statusLocked(), ErrDisabled
	}
	if m.generation != gen {
		return m.statusLocked(), errors.New("exit upstream configuration changed; refresh and retry")
	}
	if sub2Raw != "" {
		if fetchErr != nil {
			m.lastError = fetchErr.Error()
			if len(m.pool) == 0 {
				return m.statusLocked(), fetchErr
			}
		} else {
			merged := mergeProxyPools(fetched, m.staticPool)
			if len(merged) > 0 {
				m.pool = merged
				m.lastRefresh = time.Now().UTC()
				m.lastError = ""
			} else {
				m.lastError = "sub2proxy feed returned no SOCKS5 proxies"
			}
		}
	}

	if len(m.pool) == 0 {
		return m.statusLocked(), errors.New("exit upstream proxy pool is empty")
	}

	exclude := ""
	if m.hasActive {
		exclude = m.active.RawURL
	}
	next, changed := pickRandomProxy(m.pool, exclude)
	if !changed {
		return m.statusLocked(), errors.New("no other upstream proxy is available")
	}
	m.active = next
	m.hasActive = true
	return m.statusLocked(), nil
}

// Enabled includes a restored configuration whose feed is not yet available.
func (m *Manager) Enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !m.closed && m.enabled
}

// Status returns a credential-redacted snapshot of the manager's runtime state.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statusLocked()
}

// Config returns a copy of the currently applied Config.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.enabled {
		return Config{}
	}
	return Config{
		Proxies:         slices.Clone(m.cfg.Proxies),
		Sub2ProxyURL:    m.cfg.Sub2ProxyURL,
		Mode:            m.cfg.Mode,
		DNSServers:      slices.Clone(m.cfg.DNSServers),
		RefreshInterval: m.cfg.RefreshInterval,
	}
}

// Close stops background polling and disables the manager. It is safe to call multiple times.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.enabled = false
	m.stopRefresherLocked()
	m.mu.Unlock()
	m.wg.Wait()
	return nil
}

// DialTCP dials a TCP connection directly when disabled, or via SOCKS5 CONNECT when enabled.
// When multiple proxies are available, a failed dial automatically retries once on a different random proxy.
func (m *Manager) DialTCP(ctx context.Context, network, address string) (net.Conn, error) {
	first, mode, poolLen, gen, _, err := m.selectProxy()
	if err == ErrDisabled {
		return m.baseDial(ctx, network, address)
	}
	if err != nil {
		return nil, err
	}

	conn, err := DialTCP(ctx, m.baseDial, first, address)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil || poolLen <= 1 {
		return nil, err
	}

	fallback, ok := m.failoverProxy(gen, mode, first.RawURL)
	if !ok {
		return nil, err
	}
	conn, retryErr := DialTCP(ctx, m.baseDial, fallback, address)
	if retryErr == nil {
		return conn, nil
	}
	return nil, retryErr
}

// DialUDP dials a UDP connection directly when disabled, or via SOCKS5 UDP ASSOCIATE when enabled.
// When multiple proxies are available, a failed dial automatically retries once on a different random proxy.
func (m *Manager) DialUDP(ctx context.Context, network, address string) (net.Conn, error) {
	first, mode, poolLen, gen, _, err := m.selectProxy()
	if err == ErrDisabled {
		return m.baseDial(ctx, network, address)
	}
	if err != nil {
		return nil, err
	}

	conn, err := DialUDP(ctx, m.baseDial, first, address)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil || poolLen <= 1 {
		return nil, err
	}

	fallback, ok := m.failoverProxy(gen, mode, first.RawURL)
	if !ok {
		return nil, err
	}
	conn, retryErr := DialUDP(ctx, m.baseDial, fallback, address)
	if retryErr == nil {
		return conn, nil
	}
	return nil, retryErr
}

// ExchangeDNS resolves a raw DNS wire query over the active SOCKS5 proxy pool.
// Returns ErrDisabled when exit upstream is not active.
func (m *Manager) ExchangeDNS(ctx context.Context, query []byte) ([]byte, error) {
	first, mode, poolLen, gen, dnsServers, err := m.selectProxy()
	if err != nil {
		return nil, err
	}

	reply, err := ExchangeDNS(ctx, m.baseDial, first, query, dnsServers)
	if err == nil {
		return reply, nil
	}
	if ctx.Err() != nil || poolLen <= 1 {
		return nil, err
	}

	fallback, ok := m.failoverProxy(gen, mode, first.RawURL)
	if !ok {
		return nil, err
	}
	reply, retryErr := ExchangeDNS(ctx, m.baseDial, fallback, query, dnsServers)
	if retryErr == nil {
		return reply, nil
	}
	return nil, retryErr
}

func (m *Manager) selectProxy() (spec ProxySpec, mode string, poolLen int, gen uint64, dnsServers []string, err error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ProxySpec{}, "", 0, 0, nil, errors.New("exit upstream manager is closed")
	}
	if !m.enabled {
		return ProxySpec{}, "", 0, 0, nil, ErrDisabled
	}
	if len(m.pool) == 0 {
		return ProxySpec{}, "", 0, 0, nil, ErrNoProxy
	}
	// The published DNS slice is immutable; reconfiguration replaces it.
	return m.pickForDialLocked(), m.mode, len(m.pool), m.generation, m.dnsServers, nil
}

func (m *Manager) pickForDialLocked() ProxySpec {
	if m.mode == ModePerFlow {
		chosen, _ := pickRandomProxy(m.pool, "")
		return chosen
	}
	if m.hasActive {
		return m.active
	}
	chosen, _ := pickRandomProxy(m.pool, "")
	return chosen
}

func (m *Manager) failoverProxy(gen uint64, mode, failedRawURL string) (ProxySpec, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !m.enabled || m.generation != gen || len(m.pool) <= 1 {
		return ProxySpec{}, false
	}
	fallback, ok := pickRandomProxy(m.pool, failedRawURL)
	if !ok {
		return ProxySpec{}, false
	}
	if mode == ModeRandom {
		m.active = fallback
		m.hasActive = true
	}
	return fallback, true
}

func (m *Manager) runRefresher(ctx context.Context, gen uint64, sub2Raw string, interval time.Duration) {
	defer m.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.refreshOnce(ctx, gen, sub2Raw)
		}
	}
}

func (m *Manager) refreshOnce(ctx context.Context, gen uint64, sub2Raw string) {
	fetchCtx, cancel := context.WithTimeout(ctx, defaultSub2ProxyTimeout)
	defer cancel()

	fetched, err := FetchSub2ProxyPool(fetchCtx, m.httpCli, sub2Raw)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !m.enabled || m.generation != gen {
		return
	}
	if err != nil {
		m.lastError = err.Error()
		return
	}

	merged := mergeProxyPools(fetched, m.staticPool)
	if len(merged) == 0 {
		m.lastError = "sub2proxy feed returned no SOCKS5 proxies"
		return
	}

	m.pool = merged
	m.lastRefresh = time.Now().UTC()
	m.lastError = ""

	if m.hasActive {
		if updated, ok := findProxyByRawURL(m.pool, m.active.RawURL); ok {
			m.active = updated
			return
		}
	}
	next, _ := pickRandomProxy(m.pool, "")
	m.active = next
	m.hasActive = true
}

func (m *Manager) stopRefresherLocked() {
	if m.refreshCancel != nil {
		m.refreshCancel()
		m.refreshCancel = nil
	}
}

func (m *Manager) statusLocked() Status {
	if m.closed || !m.enabled {
		return Status{Enabled: false}
	}
	st := Status{
		Enabled:      true,
		Mode:         m.mode,
		Sub2ProxyURL: m.sub2ProxyShown,
		PoolSize:     len(m.pool),
		DNSServers:   slices.Clone(m.dnsServers),
		LastRefresh:  m.lastRefresh,
		LastError:    m.lastError,
	}
	if len(m.staticPool) > 0 {
		st.Proxies = make([]string, 0, len(m.staticPool))
		for _, spec := range m.staticPool {
			if redacted := spec.RedactedURL(); redacted != "" {
				st.Proxies = append(st.Proxies, redacted)
			}
		}
	}
	if m.hasActive && m.mode != ModePerFlow {
		st.ActiveProxy = m.active.RedactedURL()
		st.ActiveNodeName = m.active.NodeName
		st.ActivePool = m.active.PoolName
		st.ActiveGroup = m.active.GroupName
		st.ActiveExitIP = m.active.ExitIP
		st.ActiveCountry = m.active.Country
	}
	return st
}

func normalizeMode(raw string) (string, error) {
	mode := strings.TrimSpace(strings.ToLower(raw))
	switch mode {
	case "", ModeRandom:
		return ModeRandom, nil
	case ModePerFlow:
		return ModePerFlow, nil
	default:
		return "", fmt.Errorf("invalid exit upstream mode %q (expected %q or %q)", raw, ModeRandom, ModePerFlow)
	}
}

func mergeProxyPools(primary, fallback []ProxySpec) []ProxySpec {
	if len(primary) == 0 && len(fallback) == 0 {
		return nil
	}
	combined := make([]ProxySpec, 0, len(primary)+len(fallback))
	combined = append(combined, primary...)
	combined = append(combined, fallback...)
	return dedupeProxySpecs(combined)
}

func findProxyByRawURL(pool []ProxySpec, rawURL string) (ProxySpec, bool) {
	for _, spec := range pool {
		if spec.RawURL == rawURL {
			return spec, true
		}
	}
	return ProxySpec{}, false
}

func pickRandomProxy(pool []ProxySpec, excludeRawURL string) (ProxySpec, bool) {
	if len(pool) == 0 {
		return ProxySpec{}, false
	}
	excludeIdx := -1
	if excludeRawURL != "" {
		for i := range pool {
			if pool[i].RawURL == excludeRawURL {
				excludeIdx = i
				break
			}
		}
	}
	if excludeIdx < 0 {
		return pool[cryptoRandInt(len(pool))], true
	}
	if len(pool) <= 1 {
		return pool[0], false
	}
	idx := cryptoRandInt(len(pool) - 1)
	if idx >= excludeIdx {
		idx++
	}
	return pool[idx], true
}

func cryptoRandInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := crand.Int(crand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}
