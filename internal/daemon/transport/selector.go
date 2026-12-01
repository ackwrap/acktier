package transport

import (
	"math"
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
	Endpoint        types.Endpoint
	RTTMillis       float64
	JitterMillis    float64
	LossRate        float64 // 0.0 .. 1.0 over sliding 16-probe window
	EffectiveCostMs float64 // RTT + 2*Jitter + 300*LossRate + ProtoPenalty + LANBonus
}

type probeSlot struct {
	id     uint64
	sentAt time.Time
	acked  bool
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

	probeSlots [16]probeSlot
	probeIdx   uint8
	tcpConnID  uint64 // Exact stream on which an authenticated probe was answered.
}

func newPathMetrics(ep types.Endpoint) *PathMetrics {
	pm := &PathMetrics{Endpoint: ep}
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

func (pm *PathMetrics) lossRateLocked(now time.Time) float64 {
	grace := probeLossGrace
	if rttGrace := time.Duration(pm.smoothedRTTMicros.Load()*3) * time.Microsecond; rttGrace > grace {
		grace = rttGrace
	}
	eligible := 0
	acked := 0
	for i := range pm.probeSlots {
		sl := pm.probeSlots[i]
		if sl.id == 0 {
			continue
		}
		if sl.acked {
			eligible++
			acked++
		} else if now.Sub(sl.sentAt) >= grace {
			eligible++
		}
	}
	if eligible == 0 || acked >= eligible {
		return 0
	}
	return float64(eligible-acked) / float64(eligible)
}

// Quality computes quality-adjusted path cost (RTT + 2*Jitter + 300ms*LossRate + ProtoPenalty + LANBonus).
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
	rttMs := float64(pm.smoothedRTTMicros.Load()) / 1000.0
	if rttMs <= 0 {
		rttMs = 15.0
	}
	jitterMs := float64(pm.jitterMicros.Load()) / 1000.0
	loss := pm.lossRateLocked(now)

	ep := pm.endpointSnapshot()
	var protoAdjust float64
	switch ep.Proto {
	case types.ProtoUDP:
		protoAdjust = 0.0
	case types.ProtoHY2:
		protoAdjust = 1.0
	case types.ProtoTCP:
		protoAdjust = 3.0
	case types.ProtoAnyTLS:
		protoAdjust = 5.0
	}
	if ep.IsLAN {
		protoAdjust -= 4.0
	}

	effCost := rttMs + 2.0*jitterMs + 300.0*loss + protoAdjust
	return PathQuality{
		Endpoint:        ep,
		RTTMillis:       rttMs,
		JitterMillis:    jitterMs,
		LossRate:        loss,
		EffectiveCostMs: effCost,
	}, true
}

// Selector maintains multi-protocol candidate endpoints per peer and dynamically chooses the lowest-cost active path.
type Selector struct {
	mu               sync.RWMutex
	peers            map[types.PublicKey]map[endpointKey]*PathMetrics
	advertised       map[types.PublicKey]map[endpointKey]bool
	fastProbeAfter   time.Duration
	blackholeTimeout time.Duration
	allowLoopback    bool
	overlay          types.Overlay
}

func NewSelector() *Selector {
	return &Selector{
		peers:            make(map[types.PublicKey]map[endpointKey]*PathMetrics),
		advertised:       make(map[types.PublicKey]map[endpointKey]bool),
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
}

func (s *Selector) SanitizeEndpoint(ep types.Endpoint) (types.Endpoint, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return sanitizeCandidateEndpoint(ep, s.allowLoopback, s.overlay)
}

// Reset clears all peer candidate tables and active path metrics (e.g. on `acktierd down`).
func (s *Selector) Reset() {
	s.mu.Lock()
	s.peers = make(map[types.PublicKey]map[endpointKey]*PathMetrics)
	s.advertised = make(map[types.PublicKey]map[endpointKey]bool)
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

// SyncCandidates merges advertised endpoints and reports whether any are new.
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
		ep, ok := sanitizeCandidateEndpoint(rawEp, s.allowLoopback, s.overlay)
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

	if len(current) > 0 && (added || len(current) != len(previous)) {
		s.advertised[peer] = current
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
			host, _, _ := net.SplitHostPort(k.addr)
			if (prevHosts[host] && !activeHosts[host]) || (replaced[k.proto] && !retained[k.proto]) {
				delete(m, k)
			}
		}
	}

	for _, ep := range cleanList {
		k := keyFor(ep)
		if existing, ok := m[k]; !ok {
			trimCandidatesLocked(m)
			m[k] = newPathMetrics(ep)
		} else if ep.IsLAN {
			existing.isLAN.Store(true)
		}
	}
	return added
}

// SetCandidates merges additional candidate endpoints within per-peer capacity limits without evicting existing ones.
func (s *Selector) SetCandidates(peer types.PublicKey, endpoints []types.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.peers[peer]
	if m == nil {
		m = make(map[endpointKey]*PathMetrics)
		s.peers[peer] = m
	}
	for _, rawEp := range endpoints {
		ep, ok := sanitizeCandidateEndpoint(rawEp, s.allowLoopback, s.overlay)
		if !ok {
			continue
		}
		k := keyFor(ep)
		if existing, exists := m[k]; !exists {
			trimCandidatesLocked(m)
			m[k] = newPathMetrics(ep)
		} else if ep.IsLAN {
			existing.isLAN.Store(true)
		}
	}
}

// RecordProbeSent tracks an outbound CSPRNG Ping probeID so Pong responses can be bound to in-flight requests
// and unanswered probes are factored into packet loss rate.
func (s *Selector) RecordProbeSent(peer types.PublicKey, rawEp types.Endpoint, probeID uint64) {
	if probeID == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := sanitizeCandidateEndpoint(rawEp, s.allowLoopback, s.overlay)
	if !ok {
		return
	}
	now := time.Now()
	k := keyFor(ep)
	m := s.peers[peer]
	if m == nil {
		m = make(map[endpointKey]*PathMetrics)
		s.peers[peer] = m
	}
	pm := m[k]
	if pm == nil {
		trimCandidatesLocked(m)
		pm = newPathMetrics(ep)
		m[k] = pm
	}
	pm.probeSlots[pm.probeIdx%16] = probeSlot{
		id:     probeID,
		sentAt: now,
		acked:  false,
	}
	pm.probeIdx++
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
	ep, ok := sanitizeCandidateEndpoint(rawEp, s.allowLoopback, s.overlay)
	if !ok {
		return
	}
	s.recordVerifiedLocked(peer, ep, rttSample)
}

// RecordSendFailure makes a failed path ineligible until a new verified reply.
func (s *Selector) RecordSendFailure(peer types.PublicKey, ep types.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pm := s.peers[peer][keyFor(ep)]; pm != nil {
		pm.invalidate()
	}
}

func (pm *PathMetrics) invalidate() {
	pm.lastRxNano.Store(0)
	pm.unansweredTxNano.Store(0)
	pm.tcpConnID = 0
}

// ValidateAndRecordProbeRx verifies that probeID matches an unacknowledged outbound probe sent to peer on rawEp
// (or another candidate of peer when NAT translates source port), consumes it once, and records RTT/Jitter
// and the verified TCP connection instance, if available.
func (s *Selector) ValidateAndRecordProbeRx(peer types.PublicKey, rawEp types.Endpoint, probeID, connID uint64, maxAge time.Duration) (rtt time.Duration, accepted bool) {
	age, ok, _ := s.ValidateAndRecordProbeRxExact(peer, rawEp, probeID, connID, maxAge)
	return age, ok
}

// ValidateAndRecordProbeRxExact matches an authenticated Pong and additionally
// reports exact=true only when the reply came from the exact IP:Port to which
// the outbound Ping was transmitted (excluding NAT-rebound fallback matches).
func (s *Selector) ValidateAndRecordProbeRxExact(peer types.PublicKey, rawEp types.Endpoint, probeID, connID uint64, maxAge time.Duration) (rtt time.Duration, accepted bool, exact bool) {
	if probeID == 0 {
		return 0, false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := sanitizeCandidateEndpoint(rawEp, s.allowLoopback, s.overlay)
	if !ok {
		return 0, false, false
	}
	if ep.Proto != types.ProtoTCP {
		connID = 0
	}
	m := s.peers[peer]
	if m == nil {
		return 0, false, false
	}
	now := time.Now()
	k := keyFor(ep)

	// 1. Exact endpoint match first
	if pm := m[k]; pm != nil {
		for i := range pm.probeSlots {
			if pm.probeSlots[i].id == probeID && !pm.probeSlots[i].acked {
				age := now.Sub(pm.probeSlots[i].sentAt)
				if age < 0 || (maxAge > 0 && age > maxAge) {
					return 0, false, false
				}
				pm.probeSlots[i].acked = true
				s.applyMetricsLocked(pm, ep, now, age)
				pm.tcpConnID = connID
				return age, true, true
			}
		}
	}

	// 2. Fallback: symmetric/port-translated NAT reply from the same protocol where we probed another port of peer
	for _, otherPM := range m {
		if otherPM.Endpoint.Proto != ep.Proto {
			continue
		}
		for i := range otherPM.probeSlots {
			if otherPM.probeSlots[i].id == probeID && !otherPM.probeSlots[i].acked {
				age := now.Sub(otherPM.probeSlots[i].sentAt)
				if age < 0 || (maxAge > 0 && age > maxAge) {
					return 0, false, false
				}
				otherPM.probeSlots[i].acked = true
				s.recordVerifiedLocked(peer, ep, age).tcpConnID = connID
				return age, true, false
			}
		}
	}
	return 0, false, false
}

// RecordProbeRx preserves compatibility for unit tests that explicitly record a probe sample.
func (s *Selector) RecordProbeRx(peer types.PublicKey, rawEp types.Endpoint, probeID uint64, rttSample time.Duration) {
	if probeID != 0 {
		if _, ok := s.ValidateAndRecordProbeRx(peer, rawEp, probeID, 0, 15*time.Second); ok {
			return
		}
	}
	s.RecordRx(peer, rawEp, rttSample)
}

func (s *Selector) recordVerifiedLocked(peer types.PublicKey, ep types.Endpoint, rttSample time.Duration) *PathMetrics {
	now := time.Now()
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
	s.applyMetricsLocked(pm, ep, now, rttSample)
	return pm
}

func (s *Selector) applyMetricsLocked(pm *PathMetrics, ep types.Endpoint, now time.Time, rttSample time.Duration) {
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
	backdated := time.Now().Add(-s.fastProbeAfter).UnixNano()
	for _, m := range s.peers {
		for _, pm := range m {
			if pm.lastRxNano.Load() != 0 && pm.unansweredTxNano.Load() == 0 {
				pm.unansweredTxNano.Store(backdated)
			}
		}
	}
	s.mu.Unlock()
}

// BestQuality returns the lowest-cost verified direct PathQuality for peer.
func (s *Selector) BestQuality(peer types.PublicKey) (PathQuality, bool) {
	return s.BestQualityForProto(peer, "")
}

// BestQualityForProto limits the normal verified-path search to one protocol.
// An empty protocol allows every transport.
func (s *Selector) BestQualityForProto(peer types.PublicKey, proto types.TransportProto) (PathQuality, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.peers[peer]
	if len(m) == 0 {
		return PathQuality{}, false
	}
	now := time.Now()
	bestCost := math.MaxFloat64
	var bestQ PathQuality
	found := false
	for _, pm := range m {
		if proto != "" && pm.Endpoint.Proto != proto {
			continue
		}
		q, alive := pm.Quality(now, s.blackholeTimeout)
		if alive && q.EffectiveCostMs < bestCost {
			bestCost = q.EffectiveCostMs
			bestQ = q
			found = true
		}
	}
	return bestQ, found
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
