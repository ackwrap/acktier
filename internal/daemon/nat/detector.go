package nat

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// Kind represents the classified NAT mapping behavior of the local network.
type Kind byte

const (
	KindUnknown    Kind = 0
	KindPublic     Kind = 1 // Public IP directly on local interface
	KindCone       Kind = 2 // Endpoint-Independent Mapping (Full / Restricted / Port-Restricted Cone)
	KindSymmetric  Kind = 3 // Endpoint-Dependent Mapping (Symmetric NAT)
	KindUDPBlocked Kind = 4 // Outbound UDP probes blocked
)

func (k Kind) String() string {
	switch k {
	case KindPublic:
		return "open-public"
	case KindCone:
		return "cone"
	case KindSymmetric:
		return "symmetric"
	case KindUDPBlocked:
		return "udp-blocked"
	default:
		return "unknown"
	}
}

// Summary adds the transport socket's public endpoints to the NAT diagnosis.
type Summary struct {
	types.NATReport
	PublicUDPAddr    string    `json:"publicUdpAddr,omitempty"`
	AltPublicUDPAddr string    `json:"altPublicUdpAddr,omitempty"`
	PortStep         int16     `json:"portStep,omitempty"`
	STUNLatencyMs    float64   `json:"stunLatencyMs,omitempty"`
	UPnPMappedUDP    string    `json:"upnpMappedUdp,omitempty"`
	UPnPMappedTCP    string    `json:"upnpMappedTcp,omitempty"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// STUNProtocol identifies the wire protocol used to query a STUN target.
type STUNProtocol uint8

const (
	// STUNProtoNative uses AckTier's native NATProbe framing (self-hosted acktier-server).
	STUNProtoNative STUNProtocol = 0
	// STUNProtoRFC5389 uses standard RFC 5389 STUN Binding Requests (public pool or standard STUN).
	STUNProtoRFC5389 STUNProtocol = 1
)

const (
	selfHostedFailoverMisses   = 3
	selfHostedRecoveryInterval = 2 * time.Minute
	stableSelfSTUNInterval     = time.Minute
	publicSTUNRefreshTTL       = 5 * time.Minute
	publicSTUNMaxJitter        = 90 * time.Second
	publicSTUNMinRetry         = 15 * time.Second
)

type STUNTarget struct {
	Address   string
	Protocol  STUNProtocol
	Public    bool
	alternate bool
	epoch     uint64
}

type stunObservation struct {
	server, mapped netip.AddrPort
	untranslated   bool
	fromPeer       bool
	publicSTUN     bool
	stableSelf     bool // Same mapping from this center target in two distinct rounds.
	observedAt     time.Time
}

// Keep each address family's two measurements independent even when a
// provider changes address family or a peer reflects another family.
type stunPair struct {
	primary, alternate stunObservation
}

func (p stunPair) ordered() stunPair {
	if !p.primary.mapped.IsValid() {
		return stunPair{primary: p.alternate}
	}
	return p
}

// Detector tracks endpoints for routing and measurements for diagnostics.
type Detector struct {
	mu                    sync.RWMutex
	primarySTUN           string
	altSTUN               string
	publicFallbackEnabled bool
	publicPool            *STUNPool
	publicJitter          time.Duration
	selfMisses            int
	lastSelfProbe         time.Time
	lastPunchDemand       time.Time
	lastSelfReply         time.Time
	lastNativeReply       time.Time
	lastPublicProbe       time.Time
	v4, v6                stunPair
	stunRTT               time.Duration
	kind                  Kind
	portStep              int16
	updatedAt             time.Time
	epoch                 uint64
	behavior              types.NATReport
	behaviorAt            time.Time
	lastBehaviorTry       time.Time
	behaviorDone          chan struct{}
}

func NewDetector() *Detector {
	return &Detector{kind: KindUnknown}
}

func (d *Detector) SetSTUNServers(primary, alt string) {
	d.mu.Lock()
	if d.primarySTUN != primary || d.altSTUN != alt {
		d.primarySTUN, d.altSTUN = primary, alt
		d.resetObservationsLocked()
	}
	d.mu.Unlock()
}

// SetPublicSTUNFallback enables or disables the multi-provider public RFC 5389 STUN
// fallback pool, deterministically seeded by seed (for example, the node public key).
func (d *Detector) SetPublicSTUNFallback(enabled bool, seed []byte, customServers []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.publicFallbackEnabled = enabled
	if d.publicPool != nil && (!enabled || !d.publicPool.sameConfig(seed, customServers)) {
		// Invalidate both cached mappings and in-flight requests for the old pool.
		d.publicPool = nil
		d.resetObservationsLocked()
	}
	if !enabled {
		d.publicPool = nil
		d.publicJitter = 0
		d.lastPublicProbe = time.Time{}
		return
	}
	if d.publicPool == nil {
		d.publicPool = NewSTUNPool(seed, customServers)
		d.publicJitter = deterministicJitter(seed, publicSTUNMaxJitter)
	}
}

// ResetObservations clears cached WAN observations when the host switches network interfaces (e.g. Wi-Fi -> Hotspot).
func (d *Detector) ResetObservations() {
	d.mu.Lock()
	d.resetObservationsLocked()
	d.mu.Unlock()
}

func (d *Detector) resetObservationsLocked() {
	d.v4, d.v6 = stunPair{}, stunPair{}
	d.kind = KindUnknown
	d.portStep = 0
	d.stunRTT = 0
	d.updatedAt = time.Time{}
	d.lastPublicProbe = time.Time{}
	d.lastSelfProbe = time.Time{}
	d.lastPunchDemand = time.Time{}
	d.selfMisses = 0
	d.lastSelfReply = time.Time{}
	d.lastNativeReply = time.Time{}
	if d.publicPool != nil {
		d.publicPool.resetHealth()
	}
	d.behavior = types.NATReport{}
	d.behaviorAt, d.lastBehaviorTry = time.Time{}, time.Time{}
	d.epoch++
}

func (d *Detector) isFailedOverLocked() bool {
	return d.primarySTUN != "" &&
		d.selfMisses >= selfHostedFailoverMisses &&
		d.publicFallbackEnabled &&
		d.publicPool != nil
}

func (d *Detector) selfTargetsLocked() [2]STUNTarget {
	return [2]STUNTarget{
		{Address: d.primarySTUN, Protocol: STUNProtoNative, Public: false, epoch: d.epoch},
		{Address: d.altSTUN, Protocol: STUNProtoNative, Public: false, alternate: true, epoch: d.epoch},
	}
}

func (d *Detector) publicTargetsLocked(now time.Time) [2]STUNTarget {
	if d.publicPool == nil {
		return [2]STUNTarget{}
	}
	pair := d.publicPool.SelectPair(now)
	var out [2]STUNTarget
	if pair[0] != "" {
		out[0] = STUNTarget{Address: pair[0], Protocol: STUNProtoRFC5389, Public: true, epoch: d.epoch}
	}
	if pair[1] != "" {
		out[1] = STUNTarget{Address: pair[1], Protocol: STUNProtoRFC5389, Public: true, alternate: true, epoch: d.epoch}
	}
	return out
}

func (d *Detector) STUNTargets() [2]STUNTarget {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.primarySTUN != "" {
		if d.isFailedOverLocked() {
			return d.publicTargetsLocked(time.Now())
		}
		return d.selfTargetsLocked()
	}
	if d.publicFallbackEnabled && d.publicPool != nil {
		return d.publicTargetsLocked(time.Now())
	}
	return d.selfTargetsLocked()
}

// ShouldProbePublicSTUN reports whether a public STUN probe is permitted at now
// under the polite steady-state TTL (5m + deterministic per-node jitter) and
// minimum retry interval (15s).
func (d *Detector) ShouldProbePublicSTUN(now time.Time) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.shouldProbePublicLocked(now, false)
}

func (d *Detector) shouldProbePublicLocked(now time.Time, manual bool) bool {
	if !d.publicFallbackEnabled || d.publicPool == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !d.lastPublicProbe.IsZero() && now.Sub(d.lastPublicProbe) < publicSTUNMinRetry {
		return false
	}
	if manual {
		return true // Skip the steady-state TTL only, never the shared retry budget.
	}
	for _, obs := range [...]stunObservation{d.v4.primary, d.v4.alternate, d.v6.primary, d.v6.alternate} {
		if (obs.publicSTUN || obs.fromPeer) && now.Sub(obs.observedAt) < publicSTUNRefreshTTL+d.publicJitter {
			return false
		}
	}
	return true
}

// ShouldProbeTargets returns the STUN targets to probe at now. Stable self-hosted
// mappings refresh once a minute; once failed over to public STUN, a recovery probe
// of self-hosted STUN is scheduled every 2 minutes, and public STUN targets are
// gated by ShouldProbePublicSTUN(now).
func (d *Detector) ShouldProbeTargets(now time.Time) [2]STUNTarget {
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.shouldProbeTargetsLocked(now, false)
}

// BeginSTUNRound atomically reserves the scheduled probes so concurrent netchecks
// and maintenance share the same public-provider retry budget.
func (d *Detector) BeginSTUNRound(now time.Time, manual bool) [2]STUNTarget {
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	targets := d.shouldProbeTargetsLocked(now, manual)
	for _, target := range targets {
		d.recordSTUNProbeSentLocked(target, now)
	}
	return targets
}

func (d *Detector) shouldProbeTargetsLocked(now time.Time, manual bool) [2]STUNTarget {
	if d.primarySTUN != "" {
		if !d.isFailedOverLocked() {
			if !manual && now.Sub(d.lastSelfProbe) < stableSelfSTUNInterval && d.stableSelfMappingLocked(now) {
				return [2]STUNTarget{}
			}
			return d.selfTargetsLocked()
		}
		if d.lastSelfProbe.IsZero() || now.Sub(d.lastSelfProbe) >= selfHostedRecoveryInterval {
			return d.selfTargetsLocked()
		}
		if d.shouldProbePublicLocked(now, manual) {
			return d.publicTargetsLocked(now)
		}
		return [2]STUNTarget{}
	}
	if d.publicFallbackEnabled && d.publicPool != nil {
		if d.shouldProbePublicLocked(now, manual) {
			return d.publicTargetsLocked(now)
		}
		return [2]STUNTarget{}
	}
	return d.selfTargetsLocked()
}

// A coordinated punch needs an up-to-date mapping on the normal maintenance
// tick. It need not start a separate STUN round for every peer or datagram.
func (d *Detector) NotePunchDemand(now time.Time) {
	d.mu.Lock()
	d.lastPunchDemand = now
	d.mu.Unlock()
}

func (d *Detector) stableSelfMappingLocked(now time.Time) bool {
	if d.selfMisses != 0 || now.Sub(d.lastPunchDemand) < stableSelfSTUNInterval {
		return false
	}
	found := false
	for _, obs := range []stunObservation{d.v4.primary, d.v4.alternate, d.v6.primary, d.v6.alternate} {
		if !isFreshDirectSTUN(obs, now) || obs.publicSTUN {
			continue
		}
		if !obs.stableSelf {
			return false
		}
		found = true
	}
	return found
}

// RecordSTUNProbeSent starts an attempt, including its DNS lookup.
func (d *Detector) RecordSTUNProbeSent(target STUNTarget, now time.Time) {
	if target.Address == "" {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recordSTUNProbeSentLocked(target, now)
}

func (d *Detector) recordSTUNProbeSentLocked(target STUNTarget, now time.Time) {
	if target.Address == "" || target.epoch != d.epoch {
		return
	}
	if target.Public {
		d.lastPublicProbe = now
		return
	}
	if target.alternate {
		return
	}
	d.lastSelfProbe = now
}

// RecordSTUNProbeTimeout records that a STUN probe to target timed out at now.
// Public targets feed their per-server circuit breaker; self-hosted primary
// targets advance consecutive miss tracking toward automatic failover.
func (d *Detector) RecordSTUNProbeTimeout(target STUNTarget, sentAt, now time.Time) {
	if target.Address == "" {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if target.epoch != d.epoch {
		return
	}
	if target.Public {
		if d.publicPool != nil {
			d.publicPool.RecordFailure(target.Address, now)
		}
		return
	}
	// The optional standard packet to a center shares the native attempt.
	// A reply to either protocol since that attempt started is a success.
	if target.alternate || target.Protocol != STUNProtoNative || !d.lastSelfReply.Before(sentAt) {
		return
	}
	d.selfMisses++
}

// RecordObservation ignores replies from probes sent before a network change.
func (d *Detector) RecordObservation(target STUNTarget, server, mapped netip.AddrPort, rtt time.Duration, localIPs []netip.Addr, localPort uint16) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if target.epoch != d.epoch || !mapped.IsValid() {
		return
	}
	mapped = netip.AddrPortFrom(mapped.Addr().Unmap(), mapped.Port())
	if server.IsValid() {
		server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	}
	now := time.Now()
	d.updatedAt = now
	d.discardStaleObservationsLocked(now)
	if rtt > 0 {
		d.stunRTT = rtt
	}
	if !target.Public {
		d.selfMisses = 0
		d.lastSelfReply = now
		if target.Protocol == STUNProtoNative {
			d.lastNativeReply = now
		}
	} else if d.publicPool != nil && target.Address != "" {
		d.publicPool.RecordSuccess(target.Address, now)
	}

	observation := stunObservation{
		server:       server,
		mapped:       mapped,
		untranslated: isPublicMapping(mapped, localIPs, localPort),
		publicSTUN:   target.Public,
		observedAt:   now,
	}
	pair := d.familyLocked(mapped.Addr())
	slot, other := &pair.primary, &pair.alternate
	if target.alternate {
		slot, other = other, slot
	}
	if !target.Public && !slot.publicSTUN && !slot.fromPeer && slot.server == server && slot.mapped == mapped {
		observation.stableSelf = slot.stableSelf || slot.observedAt.Before(d.lastSelfProbe)
	}
	*slot = observation
	if other.mapped.IsValid() && !other.fromPeer && other.publicSTUN != target.Public {
		*other = stunObservation{}
	}

	d.reclassifyLocked(localIPs)
}

// HasFreshNativeObservation reports whether the configured self-hosted STUN
// server recently answered AckTier's native NATProbe protocol.
func (d *Detector) HasFreshNativeObservation(now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return !d.lastNativeReply.IsZero() && now.Sub(d.lastNativeReply) < 2*time.Minute
}

// RecordPeerObservation ingests a peer-reflected WAN endpoint observation from a
// public unicast peer (Zero-STUN self-healing). Non-public peer sources (LAN,
// loopback, link-local, CGNAT, multicast) are rejected so local traffic never
// pollutes WAN detection.
func (d *Detector) RecordPeerObservation(peerAddr, observedLocal netip.AddrPort, localIPs []netip.Addr, localPort uint16) {
	if !peerAddr.IsValid() || !observedLocal.IsValid() || peerAddr.Port() == 0 || observedLocal.Port() == 0 {
		return
	}
	peerAddr = netip.AddrPortFrom(peerAddr.Addr().Unmap(), peerAddr.Port())
	observedLocal = netip.AddrPortFrom(observedLocal.Addr().Unmap(), observedLocal.Port())

	if !isPublicUnicast(peerAddr.Addr()) {
		return
	}
	onLocalInterface := slices.ContainsFunc(localIPs, func(ip netip.Addr) bool {
		return ip.Unmap() == observedLocal.Addr()
	})
	if !isPublicUnicast(observedLocal.Addr()) && !onLocalInterface {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	expired := d.discardStaleObservationsLocked(now)
	obs := stunObservation{
		server:       peerAddr,
		mapped:       observedLocal,
		untranslated: isPublicMapping(observedLocal, localIPs, localPort),
		fromPeer:     true,
		observedAt:   now,
	}

	modified := false
	pair := d.familyLocked(observedLocal.Addr())
	switch {
	case !pair.primary.mapped.IsValid():
		pair.primary = obs
		modified = true
	case pair.primary.fromPeer:
		if pair.primary.server.Addr() == peerAddr.Addr() {
			pair.primary = obs
			modified = true
		} else if !isFreshDirectSTUN(pair.alternate, now) {
			pair.alternate = obs
			modified = true
		}
	default:
		if pair.primary.server.Addr() != peerAddr.Addr() && !isFreshDirectSTUN(pair.alternate, now) {
			pair.alternate = obs
			modified = true
		}
	}

	if modified || expired {
		d.updatedAt = now
		d.reclassifyLocked(localIPs)
	}
}

// Never combine a new measurement with a mapping from a previous refresh period.
func (d *Detector) discardStaleObservationsLocked(now time.Time) bool {
	expired := false
	for _, obs := range []*stunObservation{&d.v4.primary, &d.v4.alternate, &d.v6.primary, &d.v6.alternate} {
		if obs.mapped.IsValid() && now.Sub(obs.observedAt) >= publicSTUNRefreshTTL {
			*obs = stunObservation{}
			expired = true
		}
	}
	return expired
}

func isFreshDirectSTUN(obs stunObservation, now time.Time) bool {
	return obs.mapped.IsValid() &&
		!obs.fromPeer &&
		!obs.observedAt.IsZero() &&
		now.Sub(obs.observedAt) < publicSTUNRefreshTTL
}

func isPublicUnicast(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() &&
		ip.IsGlobalUnicast() &&
		!ip.IsPrivate() &&
		!sharedIPv4Space.Contains(ip)
}

func (d *Detector) familyLocked(ip netip.Addr) *stunPair {
	if ip.Is4() {
		return &d.v4
	}
	return &d.v6
}

func (d *Detector) preferredPairLocked() stunPair {
	if v4 := d.v4.ordered(); v4.primary.mapped.IsValid() {
		return v4
	}
	return d.v6.ordered()
}

func (d *Detector) reclassifyLocked(localIPs []netip.Addr) {
	pair := d.preferredPairLocked()
	primary, alternate := pair.primary, pair.alternate
	d.kind, d.portStep = KindUnknown, 0
	if !primary.mapped.IsValid() {
		return
	}
	if slices.ContainsFunc(localIPs, func(ip netip.Addr) bool { return ip.Unmap() == primary.mapped.Addr() }) {
		d.kind = KindPublic
		return
	}
	if !alternate.mapped.IsValid() || primary.server == alternate.server {
		return
	}
	if primary.mapped == alternate.mapped {
		d.kind = KindCone
		return
	}
	d.kind = KindSymmetric
	if primary.mapped.Addr() == alternate.mapped.Addr() {
		step := int(alternate.mapped.Port()) - int(primary.mapped.Port())
		if step >= -64 && step <= 64 {
			d.portStep = int16(step)
		} else {
			d.portStep = 1
		}
	}
}

func (d *Detector) MarkUDPBlockedIfNoObservation() {
	d.mu.Lock()
	hasSTUN := d.primarySTUN != "" || (d.publicFallbackEnabled && d.publicPool != nil)
	if hasSTUN && !d.preferredPairLocked().primary.mapped.IsValid() {
		d.kind = KindUDPBlocked
	}
	d.mu.Unlock()
}

func (d *Detector) Snapshot() (Kind, int16, string, float64) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.kind, d.portStep, endpointString(d.preferredPairLocked().primary.mapped), float64(d.stunRTT.Microseconds()) / 1000.0
}

// MappedEndpoints returns one candidate per observed address family, IPv4 first.
func (d *Detector) MappedEndpoints() [2]netip.AddrPort {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return [2]netip.AddrPort{d.v4.ordered().primary.mapped, d.v6.ordered().primary.mapped}
}

func (d *Detector) FullSummary(upnpUDP, upnpTCP string) Summary {
	d.mu.RLock()
	defer d.mu.RUnlock()
	pair := d.preferredPairLocked()
	alt := pair.alternate.mapped
	if !alt.IsValid() && pair.primary.mapped.Addr().Is4() {
		alt = d.v6.ordered().primary.mapped
	}
	return Summary{
		NATReport:        d.reportLocked(time.Now()),
		PublicUDPAddr:    endpointString(pair.primary.mapped),
		AltPublicUDPAddr: endpointString(alt),
		PortStep:         d.portStep,
		STUNLatencyMs:    float64(d.stunRTT.Microseconds()) / 1000.0,
		UPnPMappedUDP:    upnpUDP,
		UPnPMappedTCP:    upnpTCP,
		UpdatedAt:        d.updatedAt,
	}
}

func endpointString(addr netip.AddrPort) string {
	if addr.IsValid() {
		return addr.String()
	}
	return ""
}
