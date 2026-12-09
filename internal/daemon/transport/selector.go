package transport

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	PathActiveTTL           = 45 * time.Second
	DefaultFastProbeAfter   = 2500 * time.Millisecond
	DefaultBlackholeTimeout = 4500 * time.Millisecond
	fastProbeMinInterval    = 700 * time.Millisecond
	probeLossGrace          = 250 * time.Millisecond
	MaxCandidatesPerPeer    = 16
)

type endpointKey struct {
	proto types.TransportProto
	addr  string
}

func keyFor(ep types.Endpoint) endpointKey {
	return endpointKey{proto: ep.Proto, addr: ep.Addr}
}

// SanitizeCandidateEndpoint validates that ep carries a safe literal IP:Port (rejecting hostnames,
// port 0, overlay IPs, multicast/unspecified/link-local, and loopback unless allowLoopback is true).
func sanitizeCandidateEndpoint(ep types.Endpoint, allowLoopback bool, overlay types.Overlay) (types.Endpoint, bool) {
	if !ep.Proto.Valid() {
		return types.Endpoint{}, false
	}
	var ip netip.Addr
	var port uint16
	if ap, err := netip.ParseAddrPort(ep.Addr); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return types.Endpoint{}, false
		}
		ip = ap.Addr().Unmap()
		port = ap.Port()
		if overlay.Contains(ip) || (types.IsSpecialNonRoutableAddr(ip) && !(allowLoopback && ip.IsLoopback())) {
			return types.Endpoint{}, false
		}
		addrStr := ep.Addr
		// Reuse ep.Addr without allocating when already canonical IPv4 "a.b.c.d:port".
		if !ap.Addr().Is4() {
			addrStr = netip.AddrPortFrom(ip, port).String()
		} else if colon := strings.LastIndexByte(ep.Addr, ':'); colon < 0 || colon+1 >= len(ep.Addr) || ep.Addr[colon+1] == '0' {
			addrStr = netip.AddrPortFrom(ip, port).String()
		}
		return types.Endpoint{
			Proto: ep.Proto,
			Addr:  addrStr,
			IsLAN: ep.IsLAN && ip.IsPrivate(),
		}, true
	}

	host, portStr, err := net.SplitHostPort(ep.Addr)
	if err != nil {
		return types.Endpoint{}, false
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return types.Endpoint{}, false
	}
	ip, err = netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return types.Endpoint{}, false
	}
	ip = ip.Unmap()
	if overlay.Contains(ip) || (types.IsSpecialNonRoutableAddr(ip) && !(allowLoopback && ip.IsLoopback())) {
		return types.Endpoint{}, false
	}
	return types.Endpoint{
		Proto: ep.Proto,
		Addr:  netip.AddrPortFrom(ip, uint16(portNum)).String(),
		IsLAN: ep.IsLAN && ip.IsPrivate(),
	}, true
}

// PathQuality summarizes RTT, jitter, packet loss rate, and composite cost for a verified direct endpoint.
type PathQuality struct {
	Endpoint          types.Endpoint
	RTTMillis         float64
	ObservedRTTMillis float64 // RTT before applying the routing default.
	JitterMillis      float64
	LossRate          float64 // 0.0 .. 1.0 over sliding 16-probe window
	HasLossSample     bool
	Delivery          types.PathDelivery
	ReverseDelivery   types.PathDelivery
	Load              types.PathLoad
	ReverseLoad       types.PathLoad
	probeBlocked      bool
	EffectiveCostMs   float64
}

// RoutingLossRate also accounts for a sustained deficit in peer-confirmed
// delivery under load. Small differences can be due to packets in flight.
func (q PathQuality) RoutingLossRate() float64 {
	return q.ReverseDelivery.LossForRouting(q.Delivery.LossForRouting(max(q.LossRate, q.Load.Loss, q.ReverseLoad.Loss)))
}

func (q PathQuality) loadPenaltyMs() float64 {
	return max(q.Load.PenaltyMs(), q.ReverseLoad.PenaltyMs())
}

// PathMetrics tracks live latency, jitter, 16-slot RTT-aware probe loss, and blackhole state for a (Peer, Endpoint).
// Hot per-packet fields use atomics so RecordTx, RefreshVerifiedRx, and BestQuality run concurrently under s.mu.RLock().
type PathMetrics struct {
	Endpoint          types.Endpoint
	isLAN             atomic.Bool
	smoothedRTTMicros atomic.Int64
	jitterMicros      atomic.Int64
	lastRxNano        atomic.Int64
	lastProbeTxNano   atomic.Int64
	unansweredTxNano  atomic.Int64
	rxPackets         atomic.Uint64

	measurements       probeHistory
	verification       probeHistory
	pendingMeasurement probeSlot
	lastMeasuredTx     time.Time
	hasMeasuredRTT     bool
	tcpConnID          uint64 // Exact stream on which an authenticated probe was answered.
	delivery           pathDelivery
	load               pathLoad
	probeBlockedUntil  time.Time
	retry              candidateRetry
	// A protocol capability is a round-trip proof, not a lease on a live route.
	proofAt           time.Time
	proofProbe        time.Time
	proofConfirmation time.Time
}

func newPathMetrics(ep types.Endpoint) *PathMetrics {
	pm := &PathMetrics{Endpoint: ep}
	pm.delivery.epoch = nextDeliveryEpoch.Add(1)
	if ep.IsLAN {
		pm.isLAN.Store(true)
	}
	return pm
}

func (pm *PathMetrics) endpointSnapshot() types.Endpoint {
	ep := pm.Endpoint
	if pm.isLAN.Load() {
		ep.IsLAN = true
	}
	return ep
}

func (pm *PathMetrics) probeLossLocked(now time.Time) (float64, bool) {
	grace := probeLossGrace
	if rttGrace := time.Duration(pm.smoothedRTTMicros.Load()*3) * time.Microsecond; rttGrace > grace {
		grace = rttGrace
	}
	eligible := 0
	acked := 0
	idleMisses := 0
	for i := range pm.measurements.slots {
		sl := &pm.measurements.slots[i]
		if sl.id == 0 {
			continue
		}
		if sl.acked {
			eligible++
			acked++
		} else if now.Sub(sl.sentAt) >= grace {
			eligible++
			if sl.idle {
				idleMisses++
			}
		}
	}
	if idleMisses == 1 && eligible-acked == 1 {
		eligible--
	}
	if eligible == 0 {
		return 0, false
	}
	return float64(eligible-acked) / float64(eligible), true
}

// Quality computes cost from RTT, jitter, loss, and the existing LAN preference.
func (pm *PathMetrics) Quality(now time.Time, blackholeTimeout time.Duration) (PathQuality, bool) {
	nowNano := now.UnixNano()
	lastRx := pm.lastRxNano.Load()
	if lastRx == 0 || time.Duration(nowNano-lastRx) > PathActiveTTL {
		return PathQuality{}, false
	}
	unanswered := pm.unansweredTxNano.Load()
	if blackholeTimeout > 0 && unanswered != 0 && time.Duration(nowNano-unanswered) >= blackholeTimeout {
		return PathQuality{}, false
	}
	observedRTT := float64(pm.smoothedRTTMicros.Load()) / 1000.0
	rttMs := observedRTT
	if rttMs <= 0 {
		rttMs = 15.0
	}
	jitterMs := float64(pm.jitterMicros.Load()) / 1000.0
	loss, hasLossSample := pm.probeLossLocked(now)

	ep := pm.endpointSnapshot()
	quality := PathQuality{
		Endpoint:          ep,
		RTTMillis:         rttMs,
		ObservedRTTMillis: observedRTT,
		JitterMillis:      jitterMs,
		LossRate:          loss,
		HasLossSample:     hasLossSample,
	}
	if now.Before(pm.delivery.validUntil) {
		quality.Delivery = pm.delivery.quality
	}
	if now.Before(pm.delivery.reverseUntil) {
		quality.ReverseDelivery = pm.delivery.reverse
	}
	quality.Load = pm.load.quality(now)
	quality.probeBlocked = now.Before(pm.probeBlockedUntil)
	if now.Sub(pm.delivery.lastProbe) < 30*time.Second {
		quality.ReverseLoad = pm.delivery.lastReport.Load
	}
	quality.EffectiveCostMs = rttMs + 2*jitterMs + 300*quality.RoutingLossRate() + quality.loadPenaltyMs()
	if quality.probeBlocked {
		quality.EffectiveCostMs += 300
	}
	if ep.IsLAN {
		quality.EffectiveCostMs -= 4
	}
	return quality, true
}

// Selector maintains multi-protocol candidate endpoints and a preferred direct path per peer.
type Selector struct {
	mu               sync.RWMutex
	peers            map[types.PublicKey]map[endpointKey]*PathMetrics
	advertised       map[types.PublicKey]map[endpointKey]bool
	preferred        map[types.PublicKey]directPathSelection
	fastProbeAfter   time.Duration
	blackholeTimeout time.Duration
	allowLoopback    bool
	networks         *peerNetworks
	overlay          types.Overlay
}

func NewSelector() *Selector {
	return &Selector{
		peers:            make(map[types.PublicKey]map[endpointKey]*PathMetrics),
		advertised:       make(map[types.PublicKey]map[endpointKey]bool),
		preferred:        make(map[types.PublicKey]directPathSelection),
		fastProbeAfter:   DefaultFastProbeAfter,
		blackholeTimeout: DefaultBlackholeTimeout,
	}
}

func (s *Selector) SetAllowLoopback(allow bool) {
	s.mu.Lock()
	s.allowLoopback = allow
	s.mu.Unlock()
}

func (s *Selector) SetOverlay(overlay types.Overlay) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.overlay = overlay
	s.peers = make(map[types.PublicKey]map[endpointKey]*PathMetrics)
	s.advertised = make(map[types.PublicKey]map[endpointKey]bool)
	clear(s.preferred)
}

func (s *Selector) SanitizeEndpoint(ep types.Endpoint) (types.Endpoint, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sanitizeLocked(ep)
}

// Reset clears all peer candidate tables and active path metrics (e.g. on `acktierd down`).
func (s *Selector) Reset() {
	s.mu.Lock()
	s.peers = make(map[types.PublicKey]map[endpointKey]*PathMetrics)
	s.advertised = make(map[types.PublicKey]map[endpointKey]bool)
	clear(s.preferred)
	s.mu.Unlock()
}

func (s *Selector) SetBlackholeThresholds(fastProbeAfter, blackholeTimeout time.Duration) {
	s.mu.Lock()
	if fastProbeAfter > 0 {
		s.fastProbeAfter = fastProbeAfter
	}
	if blackholeTimeout > 0 {
		s.blackholeTimeout = blackholeTimeout
	}
	s.mu.Unlock()
}

func trimCandidatesLocked(m map[endpointKey]*PathMetrics) {
	nowNano := time.Now().UnixNano()
	for len(m) >= MaxCandidatesPerPeer {
		var victim endpointKey
		foundUnverified := false
		oldest := nowNano + int64(time.Hour)
		for k, pm := range m {
			lastRx := pm.lastRxNano.Load()
			if lastRx == 0 {
				victim = k
				foundUnverified = true
				break
			}
			if lastRx < oldest {
				oldest = lastRx
				victim = k
			}
		}
		if !foundUnverified && oldest > nowNano {
			break
		}
		delete(m, victim)
	}
}

// SyncCandidates merges advertised endpoints and reports set changes (not order).
// Paths on a removed host or a completely replaced transport need fresh proof.
func (s *Selector) SyncCandidates(peer types.PublicKey, authoritative []types.Endpoint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	previous := s.advertised[peer]
	cleanList := make([]types.Endpoint, 0, len(authoritative))
	current := make(map[endpointKey]bool, len(authoritative))
	activeHosts := make(map[string]bool, len(authoritative))
	activeTransports := make(map[types.TransportProto]bool)
	added := false
	for _, rawEp := range authoritative {
		ep, ok := s.sanitizeLocked(rawEp)
		if !ok {
			continue
		}
		key := keyFor(ep)
		added = added || !previous[key]
		current[key] = true
		cleanList = append(cleanList, ep)
		if h, _, err := net.SplitHostPort(ep.Addr); err == nil && h != "" {
			activeHosts[h] = true
		}
		activeTransports[ep.Proto] = true
	}

	m := s.peers[peer]
	if m == nil {
		m = make(map[endpointKey]*PathMetrics)
		s.peers[peer] = m
	}

	changed := added || len(current) != len(previous)
	if len(current) == 0 {
		// A control disconnect can temporarily clear every hint while the
		// peer is still exchanging packets. Retain the advertised identity
		// of live paths so a later nonempty replacement can withdraw them.
		removed := false
		now := time.Now()
		for k := range previous {
			if pm := m[k]; pm != nil {
				if _, live := pm.Quality(now, s.blackholeTimeout); live {
					continue
				}
			}
			delete(m, k)
			delete(previous, k)
			removed = true
		}
		return removed
	}
	if changed {
		resetCandidateRetries(m)
		s.advertised[peer] = current
		for k := range previous {
			if !current[k] {
				delete(m, k)
			}
		}
		prevHosts := make(map[string]bool, len(previous))
		replaced := make(map[types.TransportProto]bool)
		retained := make(map[types.TransportProto]bool)
		for k := range previous {
			host, _, _ := net.SplitHostPort(k.addr)
			prevHosts[host] = true
			if current[k] {
				retained[k.proto] = true
			} else if activeTransports[k.proto] {
				replaced[k.proto] = true
			}
		}
		for k := range m {
			// A roaming peer can prove its new endpoint before the control
			// map catches up. The matching advertisement confirms that path.
			if current[k] {
				continue
			}
			host, _, _ := net.SplitHostPort(k.addr)
			if (prevHosts[host] && !activeHosts[host]) || (replaced[k.proto] && !retained[k.proto]) {
				delete(m, k)
			}
		}
	}

	for _, ep := range cleanList {
		k := keyFor(ep)
		if existing, ok := m[k]; !ok {
			// Identical oversized maps must not evict cooldowns or proofs
			// while re-inserting addresses beyond the local table capacity.
			if !changed && len(m) >= MaxCandidatesPerPeer {
				continue
			}
			trimCandidatesLocked(m)
			m[k] = newPathMetrics(ep)
		} else if ep.IsLAN {
			existing.isLAN.Store(true)
		}
	}
	return changed
}

// SetCandidates merges additional candidate endpoints within per-peer capacity limits without evicting existing ones.
func (s *Selector) SetCandidates(peer types.PublicKey, endpoints []types.Endpoint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.peers[peer]
	if m == nil {
		m = make(map[endpointKey]*PathMetrics)
		s.peers[peer] = m
	}
	added := false
	for _, rawEp := range endpoints {
		ep, ok := s.sanitizeLocked(rawEp)
		if !ok {
			continue
		}
		k := keyFor(ep)
		if existing, exists := m[k]; !exists {
			trimCandidatesLocked(m)
			m[k] = newPathMetrics(ep)
			added = true
		} else if ep.IsLAN {
			existing.isLAN.Store(true)
		}
	}
	return added
}

// RecordTx records an outbound data transmission on ep and returns shouldFastProbe=true when
// continuous outbound traffic has gone unanswered for >= fastProbeAfter.
func (s *Selector) RecordTx(peer types.PublicKey, ep types.Endpoint) (shouldFastProbe bool) {
	if ep.Addr == "" || ep.Proto == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.peers[peer][keyFor(ep)]
	if pm == nil {
		return false
	}
	nowNano := time.Now().UnixNano()
	unanswered := pm.unansweredTxNano.Load()
	if unanswered == 0 {
		pm.unansweredTxNano.CompareAndSwap(0, nowNano)
		return false
	}
	if nowNano-unanswered >= int64(s.fastProbeAfter) {
		lastProbe := pm.lastProbeTxNano.Load()
		if nowNano-lastProbe >= int64(fastProbeMinInterval) && pm.lastProbeTxNano.CompareAndSwap(lastProbe, nowNano) {
			return true
		}
	}
	return false
}

// HasVerifiedEndpoint reports whether ep is currently an active, round-trip verified direct endpoint for peer.
func (s *Selector) HasVerifiedEndpoint(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.peers[peer]
	if m == nil {
		return false
	}
	pm := m[keyFor(ep)]
	if pm == nil {
		return false
	}
	_, alive := pm.Quality(time.Now(), s.blackholeTimeout)
	return alive
}

// VerifiedProtos lists currently usable transports for local forwarding.
func (s *Selector) VerifiedProtos(peer types.PublicKey) []types.TransportProto {
	return s.linkProtos(peer, types.Endpoint{}, false)
}

// ReportedProtos also retains capabilities not probed during idle maintenance.
// It must never be used to select an endpoint for an actual write.
func (s *Selector) ReportedProtos(peer types.PublicKey, primary types.Endpoint) []types.TransportProto {
	return s.linkProtos(peer, primary, true)
}

func (s *Selector) linkProtos(peer types.PublicKey, primary types.Endpoint, idle bool) []types.TransportProto {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.peers[peer]
	if len(m) == 0 {
		return nil
	}
	now := time.Now()
	var active [4]bool
	order := types.PeerTransports()
	for _, pm := range m {
		if pm.proofAt.IsZero() {
			continue
		}
		var ok bool
		if idle {
			ok = pm.reportable(now, keyFor(pm.Endpoint) == keyFor(primary))
		} else {
			_, ok = pm.Quality(now, s.blackholeTimeout)
		}
		if ok {
			for i, p := range order {
				if pm.Endpoint.Proto == p {
					active[i] = true
				}
			}
		}
	}
	var out []types.TransportProto
	for i, p := range order {
		if active[i] {
			out = append(out, p)
		}
	}
	return out
}

// RefreshVerifiedRx updates LastRx ONLY if ep is ALREADY verified for peer (preventing source-IP spoofing redirection).
func (s *Selector) RefreshVerifiedRx(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.peers[peer][keyFor(ep)]
	if pm == nil {
		return false
	}
	nowNano := time.Now().UnixNano()
	prevRx := pm.lastRxNano.Load()
	if prevRx == 0 || time.Duration(nowNano-prevRx) > PathActiveTTL {
		return false
	}
	// Keep the verification check and refresh under the same shared lock so
	// RecordSendFailure cannot be overwritten by an in-progress refresh.
	for nowNano > prevRx && !pm.lastRxNano.CompareAndSwap(prevRx, nowNano) {
		prevRx = pm.lastRxNano.Load()
	}
	if unanswered := pm.unansweredTxNano.Load(); unanswered != 0 && unanswered <= nowNano {
		pm.unansweredTxNano.CompareAndSwap(unanswered, 0)
	}
	pm.rxPackets.Add(1)
	return true
}

// RecordRx marks ep verified after a cryptographically round-trip-bound handshake ACK or test fixture.
func (s *Selector) RecordRx(peer types.PublicKey, rawEp types.Endpoint, rttSample time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.sanitizeLocked(rawEp)
	if !ok {
		return
	}
	s.applyMetricsLocked(s.ensurePathLocked(peer, ep), ep, time.Now(), rttSample)
}

// RecordSendFailure makes a failed path ineligible until a new verified reply.
func (s *Selector) RecordSendFailure(peer types.PublicKey, ep types.Endpoint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pm := s.peers[peer][keyFor(ep)]; pm != nil {
		return s.invalidatePathLocked(peer, pm)
	}
	return false
}

func (s *Selector) ensurePathLocked(peer types.PublicKey, ep types.Endpoint) *PathMetrics {
	k := keyFor(ep)
	m := s.peers[peer]
	if m == nil {
		m = make(map[endpointKey]*PathMetrics)
		s.peers[peer] = m
	}
	pm, ok := m[k]
	if !ok {
		trimCandidatesLocked(m)
		pm = newPathMetrics(ep)
		m[k] = pm
	}
	return pm
}

func (s *Selector) applyMetricsLocked(pm *PathMetrics, ep types.Endpoint, now time.Time, rttSample time.Duration) {
	pm.proofAt = now
	pm.proofProbe, pm.proofConfirmation = time.Time{}, time.Time{}
	pm.retry = candidateRetry{}
	if ep.IsLAN {
		pm.isLAN.Store(true)
	}
	pm.lastRxNano.Store(now.UnixNano())
	pm.unansweredTxNano.Store(0)
	pm.rxPackets.Add(1)

	if rttSample > 0 {
		sampleUs := rttSample.Microseconds()
		if sampleUs < 50 {
			sampleUs = 50
		}
		prevRTT := pm.smoothedRTTMicros.Load()
		if prevRTT == 0 {
			pm.smoothedRTTMicros.Store(sampleUs)
		} else {
			diff := sampleUs - prevRTT
			if diff < 0 {
				diff = -diff
			}
			pm.jitterMicros.Store((pm.jitterMicros.Load()*3 + diff) / 4)
			pm.smoothedRTTMicros.Store((prevRTT*3 + sampleUs) / 4)
		}
	}
}

func (s *Selector) OnLocalNetworkChange() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetNetworkProofsLocked()
}

// ResetPeerProofs clears verified direct-path proofs for peer while preserving
// its candidate addresses so direct probing can resume if a relay pin is cleared.
func (s *Selector) ResetPeerProofs(peer types.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.preferred, peer)
	for _, pm := range s.peers[peer] {
		pm.retry = candidateRetry{}
		pm.proofAt = time.Time{}
		pm.lastRxNano.Store(0)
		pm.unansweredTxNano.Store(0)
		pm.tcpConnID = 0
		pm.verification = probeHistory{}
		pm.measurements = probeHistory{}
		pm.pendingMeasurement = probeSlot{}
		pm.lastMeasuredTx = time.Time{}
		pm.hasMeasuredRTT = false
		pm.delivery.lastProbe = time.Time{}
		pm.delivery.lastReport = PathDeliveryReport{}
		pm.delivery.validUntil = time.Time{}
		pm.delivery.reverseUntil = time.Time{}
		pm.load = pathLoad{}
		pm.probeBlockedUntil = time.Time{}
	}
}

func (s *Selector) resetNetworkProofsLocked() {
	backdated := time.Now().Add(-s.fastProbeAfter).UnixNano()
	clear(s.preferred)
	for _, m := range s.peers {
		for _, pm := range m {
			pm.retry = candidateRetry{}
			pm.proofAt = time.Time{}
			pm.verification = probeHistory{}
			pm.measurements = probeHistory{}
			pm.pendingMeasurement = probeSlot{}
			pm.lastMeasuredTx = time.Time{}
			pm.hasMeasuredRTT = false
			pm.delivery.lastProbe = time.Time{}
			pm.delivery.lastReport = PathDeliveryReport{}
			pm.delivery.validUntil = time.Time{}
			pm.delivery.reverseUntil = time.Time{}
			pm.load = pathLoad{}
			pm.probeBlockedUntil = time.Time{}
			if pm.lastRxNano.Load() != 0 && pm.unansweredTxNano.Load() == 0 {
				pm.unansweredTxNano.Store(backdated)
			}
		}
	}
}

// EndpointQuality reports the quality of an exact verified direct endpoint.
func (s *Selector) EndpointQuality(peer types.PublicKey, ep types.Endpoint) (PathQuality, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.peers[peer][keyFor(ep)]
	if pm == nil {
		return PathQuality{}, false
	}
	return pm.Quality(time.Now(), s.blackholeTimeout)
}

func (s *Selector) BestEndpoint(peer types.PublicKey) (types.Endpoint, float64, bool) {
	q, ok := s.BestQuality(peer)
	if !ok {
		return types.Endpoint{}, 0, false
	}
	return q.Endpoint, q.RTTMillis, true
}

func (s *Selector) AllCandidates(peer types.PublicKey) []types.Endpoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.peers[peer]
	out := make([]types.Endpoint, 0, len(m))
	for _, pm := range m {
		out = append(out, pm.endpointSnapshot())
	}
	return out
}
