package rendezvous

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	targetActiveBrokers     = 2
	defaultMinPunchInterval = 15 * time.Second
	defaultMaintainInterval = 5 * time.Second
	breakerFailureThreshold = 2
	maxTrackedPunchTargets  = 1024
)

var breakerCooldownSchedule = []time.Duration{
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
}

var (
	ErrRateLimited     = errors.New("rendezvous: punch beacon rate limited")
	ErrNoActiveBrokers = errors.New("rendezvous: no active mqtt brokers available")
	ErrProviderClosed  = errors.New("rendezvous: provider closed")
	ErrNoBrokers       = errors.New("rendezvous: at least one broker url is required")
)

// PoolConfig configures an MQTTPoolProvider.
type PoolConfig struct {
	RendezvousKey    []byte
	Brokers          []string
	Seed             []byte
	DialFunc         func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig        *tls.Config
	Now              func() time.Time
	MinPunchInterval time.Duration
	Logger           func(string, ...any)
}

type brokerBreaker struct {
	failures      int
	trips         int
	cooldownUntil time.Time
}

func (b *brokerBreaker) canAttempt(now time.Time) bool {
	return b.cooldownUntil.IsZero() || !now.Before(b.cooldownUntil)
}

func (b *brokerBreaker) recordSuccess() {
	b.failures = 0
	b.trips = 0
	b.cooldownUntil = time.Time{}
}

func (b *brokerBreaker) recordFailure(now time.Time) (tripped bool, cooldown time.Duration) {
	b.failures++
	if b.failures >= breakerFailureThreshold {
		idx := b.trips
		if idx >= len(breakerCooldownSchedule) {
			idx = len(breakerCooldownSchedule) - 1
		}
		cooldown = breakerCooldownSchedule[idx]
		b.cooldownUntil = now.Add(cooldown)
		b.trips++
		return true, cooldown
	}
	return false, 0
}

// MQTTPoolProvider implements Provider over a pool of untrusted public MQTT-over-WSS brokers.
type MQTTPoolProvider struct {
	key              []byte
	seed             []byte
	brokers          []string
	dialFunc         func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig        *tls.Config
	now              func() time.Time
	minPunchInterval time.Duration
	maintainInterval time.Duration
	keepAlive        time.Duration
	logger           func(string, ...any)

	seen *NonceCache

	mu          sync.Mutex
	started     bool
	closed      bool
	currentHour int64
	active      map[string]*mqttWSClient
	retired     []*mqttWSClient
	breakers    map[string]*brokerBreaker

	handlerMu sync.RWMutex
	handlers  []func(Beacon)

	punchMu   sync.Mutex
	lastPunch map[string]time.Time

	ctx       context.Context
	cancel    context.CancelFunc
	wakeup    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

var _ Provider = (*MQTTPoolProvider)(nil)

// NewMQTTPoolProvider creates a new MQTTPoolProvider from cfg.
func NewMQTTPoolProvider(cfg PoolConfig) (*MQTTPoolProvider, error) {
	if len(cfg.RendezvousKey) != RendezvousKeySize {
		return nil, ErrInvalidKey
	}

	rawBrokers := cfg.Brokers
	if len(rawBrokers) == 0 {
		rawBrokers = DefaultPublicBrokers
	}
	seenBroker := make(map[string]struct{}, len(rawBrokers))
	brokers := make([]string, 0, len(rawBrokers))
	for _, b := range rawBrokers {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		if _, dup := seenBroker[b]; dup {
			continue
		}
		seenBroker[b] = struct{}{}
		brokers = append(brokers, b)
	}
	if len(brokers) == 0 {
		return nil, ErrNoBrokers
	}

	keyCopy := append([]byte(nil), cfg.RendezvousKey...)
	var seedCopy []byte
	if len(cfg.Seed) > 0 {
		seedCopy = append([]byte(nil), cfg.Seed...)
	} else {
		seedCopy = append([]byte(nil), keyCopy...)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	minPunch := cfg.MinPunchInterval
	if minPunch <= 0 {
		minPunch = defaultMinPunchInterval
	}

	breakers := make(map[string]*brokerBreaker, len(brokers))
	for _, b := range brokers {
		breakers[b] = &brokerBreaker{}
	}

	return &MQTTPoolProvider{
		key:              keyCopy,
		seed:             seedCopy,
		brokers:          brokers,
		dialFunc:         cfg.DialFunc,
		tlsConfig:        cfg.TLSConfig,
		now:              nowFn,
		minPunchInterval: minPunch,
		maintainInterval: defaultMaintainInterval,
		keepAlive:        defaultMQTTKeepAlive,
		logger:           cfg.Logger,
		seen:             NewNonceCache(DefaultNonceCacheSize),
		active:           make(map[string]*mqttWSClient, targetActiveBrokers),
		breakers:         breakers,
		lastPunch:        make(map[string]time.Time),
		wakeup:           make(chan struct{}, 1),
	}, nil
}

func (p *MQTTPoolProvider) logf(format string, args ...any) {
	if p.logger != nil {
		p.logger(format, args...)
	}
}

// Start connects to up to two deterministically selected brokers and subscribes to current and previous hour topics.
func (p *MQTTPoolProvider) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrProviderClosed
	}
	if p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = true
	p.currentHour = HourSlot(p.now())
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.mu.Unlock()

	err := p.reconcileBrokers(ctx)

	p.mu.Lock()
	activeCount := len(p.active)
	closed := p.closed
	if !closed && activeCount > 0 {
		p.wg.Add(1)
		go p.maintainLoop()
	}
	p.mu.Unlock()

	if closed {
		return ErrProviderClosed
	}
	if activeCount == 0 {
		_ = p.Close()
		if err != nil {
			return err
		}
		return ErrNoActiveBrokers
	}

	return nil
}

// Subscribe registers a callback invoked once for each unique, authenticated beacon received.
func (p *MQTTPoolProvider) Subscribe(handler func(Beacon)) {
	if handler == nil {
		return
	}
	p.handlerMu.Lock()
	p.handlers = append(p.handlers, handler)
	p.handlerMu.Unlock()
}

// Publish encrypts and broadcasts a beacon across all active brokers.
// For BeaconPunch, a polite per-Target rate limit (MinPunchInterval) is enforced.
func (p *MQTTPoolProvider) Publish(ctx context.Context, b Beacon) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return ErrProviderClosed
	}
	p.mu.Unlock()

	now := p.now()

	if b.Kind == BeaconPunch {
		if err := p.checkPunchRateLimit(b.Target, now); err != nil {
			return err
		}
	}

	if b.Nonce == "" {
		nonce, err := newBeaconNonce()
		if err != nil {
			return fmt.Errorf("rendezvous: generate nonce: %w", err)
		}
		b.Nonce = nonce
	}

	topic, sealed, err := SealBeacon(p.key, b, now)
	if err != nil {
		return err
	}

	// Record our own nonce so broker echoes back to our subscription are ignored.
	p.seen.CheckAndRecord(b.Nonce, now, 2*ReplayWindow)

	clients := p.snapshotActiveClients()
	if len(clients) == 0 {
		_ = p.reconcileBrokers(ctx)
		clients = p.snapshotActiveClients()
		if len(clients) == 0 {
			return ErrNoActiveBrokers
		}
	}

	var (
		succeeded int
		lastErr   error
	)
	for _, entry := range clients {
		if err := entry.client.Publish(topic, sealed); err != nil {
			lastErr = err
			p.logf("rendezvous: publish to %s failed: %v", entry.url, err)
			p.failActiveBroker(entry.url, entry.client, err)
			continue
		}
		succeeded++
	}

	if succeeded == 0 {
		if lastErr != nil {
			return lastErr
		}
		return ErrNoActiveBrokers
	}
	return nil
}

// Close shuts down all broker connections and background goroutines cleanly. It is safe to call multiple times.
func (p *MQTTPoolProvider) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		cancel := p.cancel
		p.mu.Unlock()

		if cancel != nil {
			cancel()
		}

		// Close active clients first to unblock any in-flight operations, then wait for maintainLoop.
		p.closeAllClients()
		p.wg.Wait()
		// Close any clients that may have been connected/retired concurrently before maintainLoop exited.
		p.closeAllClients()
	})
	return nil
}

// ActiveBrokers returns the sorted URLs of currently connected brokers.
func (p *MQTTPoolProvider) ActiveBrokers() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.active))
	for u := range p.active {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// BrokerCooldownUntil returns the circuit-breaker cooldown deadline for brokerURL, or zero if not in cooldown.
func (p *MQTTPoolProvider) BrokerCooldownUntil(brokerURL string) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if br, ok := p.breakers[brokerURL]; ok {
		return br.cooldownUntil
	}
	return time.Time{}
}

type activeClientEntry struct {
	url    string
	client *mqttWSClient
}

func (p *MQTTPoolProvider) snapshotActiveClients() []activeClientEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]activeClientEntry, 0, len(p.active))
	for u, c := range p.active {
		out = append(out, activeClientEntry{url: u, client: c})
	}
	return out
}

func (p *MQTTPoolProvider) closeAllClients() {
	p.mu.Lock()
	toClose := make([]*mqttWSClient, 0, len(p.active)+len(p.retired))
	for u, c := range p.active {
		toClose = append(toClose, c)
		delete(p.active, u)
	}
	toClose = append(toClose, p.retired...)
	p.retired = nil
	p.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *MQTTPoolProvider) drainRetired() {
	p.mu.Lock()
	retired := p.retired
	p.retired = nil
	p.mu.Unlock()

	for _, c := range retired {
		_ = c.Close()
	}
}

func (p *MQTTPoolProvider) checkPunchRateLimit(target string, now time.Time) error {
	p.punchMu.Lock()
	defer p.punchMu.Unlock()

	if last, ok := p.lastPunch[target]; ok {
		if now.Sub(last) < p.minPunchInterval {
			return ErrRateLimited
		}
	}

	if len(p.lastPunch) >= maxTrackedPunchTargets {
		for k, ts := range p.lastPunch {
			if now.Sub(ts) >= p.minPunchInterval {
				delete(p.lastPunch, k)
			}
		}
	}
	p.lastPunch[target] = now
	return nil
}

func (p *MQTTPoolProvider) signalMaintain() {
	select {
	case p.wakeup <- struct{}{}:
	default:
	}
}

func (p *MQTTPoolProvider) maintainLoop() {
	defer p.wg.Done()

	ticker := time.NewTicker(p.maintainInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.wakeup:
		case <-ticker.C:
		}

		p.drainRetired()
		p.refreshHourSubscriptionsIfNeeded(p.ctx)
		_ = p.reconcileBrokers(p.ctx)
		p.drainRetired()
	}
}

func (p *MQTTPoolProvider) refreshHourSubscriptionsIfNeeded(ctx context.Context) {
	nowHour := HourSlot(p.now())

	p.mu.Lock()
	if p.closed || nowHour == p.currentHour {
		p.mu.Unlock()
		return
	}
	prevHour := p.currentHour
	p.currentHour = nowHour
	clients := make([]activeClientEntry, 0, len(p.active))
	for u, c := range p.active {
		clients = append(clients, activeClientEntry{url: u, client: c})
	}
	p.mu.Unlock()

	newTopics := p.topicsForHour(nowHour)
	var staleTopics []string
	for _, hour := range []int64{prevHour, prevHour - 1} {
		if hour != nowHour && hour != nowHour-1 {
			staleTopics = append(staleTopics, TopicForHour(p.key, hour))
		}
	}

	for _, entry := range clients {
		if err := entry.client.Subscribe(ctx, newTopics); err != nil {
			p.logf("rendezvous: hour rollover subscribe failed on %s: %v", entry.url, err)
			p.failActiveBroker(entry.url, entry.client, err)
			continue
		}
		if len(staleTopics) > 0 {
			if err := entry.client.Unsubscribe(ctx, staleTopics); err != nil {
				p.logf("rendezvous: hour rollover unsubscribe failed on %s: %v", entry.url, err)
			}
		}
	}
}

func (p *MQTTPoolProvider) topicsForHour(hourSlot int64) []string {
	return []string{
		TopicForHour(p.key, hourSlot),
		TopicForHour(p.key, hourSlot-1),
	}
}

func (p *MQTTPoolProvider) targetActiveCount() int {
	if len(p.brokers) < targetActiveBrokers {
		return len(p.brokers)
	}
	return targetActiveBrokers
}

func (p *MQTTPoolProvider) reconcileBrokers(ctx context.Context) error {
	target := p.targetActiveCount()
	now := p.now()
	dayIndex := now.UTC().Unix() / 86400
	ranked := rankBrokers(p.brokers, p.seed, dayIndex)

	var lastErr error
	for rank, brokerURL := range ranked {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return ErrProviderClosed
		}
		if len(p.active) >= target && rank >= target {
			p.mu.Unlock()
			return nil
		}
		if _, already := p.active[brokerURL]; already {
			p.mu.Unlock()
			continue
		}
		br := p.breakers[brokerURL]
		if br != nil && !br.canAttempt(p.now()) {
			p.mu.Unlock()
			continue
		}
		hourSlot := p.currentHour
		p.mu.Unlock()

		client, err := p.connectAndSubscribe(ctx, brokerURL, hourSlot)
		if err != nil {
			lastErr = err
			p.recordBrokerFailure(brokerURL, err)
			continue
		}

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = client.Close()
			continue
		}
		if client.closing.Load() {
			p.mu.Unlock()
			_ = client.Close()
			lastErr = ErrMQTTClosed
			p.recordBrokerFailure(brokerURL, ErrMQTTClosed)
			continue
		}
		if _, exists := p.active[brokerURL]; exists {
			p.mu.Unlock()
			_ = client.Close()
			continue
		}
		if len(p.active) >= target {
			// Make before break: keep yesterday's working path until a better
			// ranked broker is connected and subscribed.
			var replaceURL string
			for i := len(ranked) - 1; i > rank; i-- {
				if p.active[ranked[i]] != nil {
					replaceURL = ranked[i]
					break
				}
			}
			if replaceURL == "" {
				p.mu.Unlock()
				_ = client.Close()
				continue
			}
			p.retired = append(p.retired, p.active[replaceURL])
			delete(p.active, replaceURL)
		}
		p.active[brokerURL] = client
		if br := p.breakers[brokerURL]; br != nil {
			br.recordSuccess()
		}
		p.mu.Unlock()
	}

	return lastErr
}

func (p *MQTTPoolProvider) connectAndSubscribe(ctx context.Context, brokerURL string, hourSlot int64) (*mqttWSClient, error) {
	var clientRef *mqttWSClient
	var refMu sync.Mutex

	client, err := dialMQTTWS(ctx, mqttWSConfig{
		URL:       brokerURL,
		DialFunc:  p.dialFunc,
		TLSConfig: p.tlsConfig,
		KeepAlive: p.keepAlive,
		Logger:    p.logger,
		OnPublish: func(topic string, payload []byte) {
			p.handleIncoming(topic, payload)
		},
		OnDisconnect: func(discErr error) {
			refMu.Lock()
			c := clientRef
			refMu.Unlock()
			if c != nil {
				p.failActiveBroker(brokerURL, c, discErr)
			}
		},
	})
	if err != nil {
		return nil, err
	}

	refMu.Lock()
	clientRef = client
	refMu.Unlock()

	if err := client.Subscribe(ctx, p.topicsForHour(hourSlot)); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

func (p *MQTTPoolProvider) recordBrokerFailure(brokerURL string, err error) {
	now := p.now()
	p.mu.Lock()
	br := p.breakers[brokerURL]
	var tripped bool
	var cooldown time.Duration
	if br != nil {
		tripped, cooldown = br.recordFailure(now)
	}
	p.mu.Unlock()

	if tripped {
		p.logf("rendezvous: broker %s circuit breaker opened for %s after error: %v", brokerURL, cooldown, err)
	} else {
		p.logf("rendezvous: broker %s failed: %v", brokerURL, err)
	}
}

func (p *MQTTPoolProvider) failActiveBroker(brokerURL string, client *mqttWSClient, err error) {
	now := p.now()

	p.mu.Lock()
	cur, ok := p.active[brokerURL]
	if !ok || cur != client {
		p.mu.Unlock()
		return
	}
	delete(p.active, brokerURL)
	p.retired = append(p.retired, client)

	var tripped bool
	var cooldown time.Duration
	if br := p.breakers[brokerURL]; br != nil {
		tripped, cooldown = br.recordFailure(now)
	}
	closed := p.closed
	p.mu.Unlock()

	if tripped {
		p.logf("rendezvous: active broker %s tripped circuit breaker (%s): %v", brokerURL, cooldown, err)
	} else {
		p.logf("rendezvous: active broker %s disconnected: %v", brokerURL, err)
	}

	if !closed {
		p.signalMaintain()
	}
}

func (p *MQTTPoolProvider) handleIncoming(topic string, payload []byte) {
	b, err := OpenBeacon(p.key, topic, payload, p.now(), p.seen)
	if err != nil {
		return
	}

	p.handlerMu.RLock()
	if len(p.handlers) == 0 {
		p.handlerMu.RUnlock()
		return
	}
	handlers := make([]func(Beacon), len(p.handlers))
	copy(handlers, p.handlers)
	p.handlerMu.RUnlock()

	for _, h := range handlers {
		h(b)
	}
}

// rankBrokers deterministically orders brokers for the given seed and UTC day index using SHA-256.
func rankBrokers(brokers []string, seed []byte, dayIndex int64) []string {
	var dayBuf [8]byte
	binary.BigEndian.PutUint64(dayBuf[:], uint64(dayIndex))

	dayHash := sha256.New()
	dayHash.Write(seed)
	dayHash.Write(dayBuf[:])
	daySeed := dayHash.Sum(nil)

	type rankedBroker struct {
		url   string
		score [sha256.Size]byte
	}
	items := make([]rankedBroker, len(brokers))
	for i, b := range brokers {
		h := sha256.New()
		h.Write(daySeed)
		h.Write([]byte(b))
		var score [sha256.Size]byte
		h.Sum(score[:0])
		items[i] = rankedBroker{url: b, score: score}
	}

	sort.Slice(items, func(i, j int) bool {
		cmp := bytes.Compare(items[i].score[:], items[j].score[:])
		if cmp != 0 {
			return cmp < 0
		}
		return items[i].url < items[j].url
	})

	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.url
	}
	return out
}
