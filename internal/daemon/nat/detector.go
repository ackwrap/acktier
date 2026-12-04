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

type STUNTarget struct {
	Address   string
	alternate bool
	epoch     uint64
}

type stunObservation struct {
	server, mapped netip.AddrPort
	untranslated   bool
}

// Detector tracks endpoints for routing and measurements for diagnostics.
type Detector struct {
	mu              sync.RWMutex
	primarySTUN     string
	altSTUN         string
	observedPrimary stunObservation
	observedAlt     stunObservation
	stunRTT         time.Duration
	kind            Kind
	portStep        int16
	updatedAt       time.Time
	epoch           uint64
	behavior        types.NATReport
	behaviorAt      time.Time
	lastBehaviorTry time.Time
	behaviorDone    chan struct{}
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

// ResetObservations clears cached WAN observations when the host switches network interfaces (e.g. Wi-Fi -> Hotspot).
func (d *Detector) ResetObservations() {
	d.mu.Lock()
	d.resetObservationsLocked()
	d.mu.Unlock()
}

func (d *Detector) resetObservationsLocked() {
	d.observedPrimary = stunObservation{}
	d.observedAlt = stunObservation{}
	d.kind = KindUnknown
	d.portStep = 0
	d.stunRTT = 0
	d.updatedAt = time.Time{}
	d.behavior = types.NATReport{}
	d.behaviorAt, d.lastBehaviorTry = time.Time{}, time.Time{}
	d.epoch++
}

func (d *Detector) STUNTargets() [2]STUNTarget {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return [2]STUNTarget{
		{Address: d.primarySTUN, epoch: d.epoch},
		{Address: d.altSTUN, alternate: true, epoch: d.epoch},
	}
}

// RecordObservation ignores replies from probes sent before a network change.
func (d *Detector) RecordObservation(target STUNTarget, server, mapped netip.AddrPort, rtt time.Duration, localIPs []netip.Addr, localPort uint16) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if target.epoch != d.epoch || !mapped.IsValid() {
		return
	}
	d.updatedAt = time.Now()
	if rtt > 0 {
		d.stunRTT = rtt
	}

	observation := stunObservation{server: server, mapped: mapped, untranslated: isPublicMapping(mapped, localIPs, localPort)}
	if target.alternate {
		d.observedAlt = observation
	} else {
		d.observedPrimary = observation
	}

	primary, alternate := d.observedPrimary, d.observedAlt
	d.kind, d.portStep = KindUnknown, 0
	if !primary.mapped.IsValid() {
		return
	}
	if slices.ContainsFunc(localIPs, func(ip netip.Addr) bool { return ip.Unmap() == primary.mapped.Addr() }) {
		d.kind = KindPublic
		return
	}
	if !alternate.mapped.IsValid() || primary.server == alternate.server ||
		primary.mapped.Addr().BitLen() != alternate.mapped.Addr().BitLen() {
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
	if d.primarySTUN != "" && !d.observedPrimary.mapped.IsValid() && !d.observedAlt.mapped.IsValid() {
		d.kind = KindUDPBlocked
	}
	d.mu.Unlock()
}

func (d *Detector) Snapshot() (Kind, int16, string, float64) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.kind, d.portStep, endpointString(d.observedPrimary.mapped), float64(d.stunRTT.Microseconds()) / 1000.0
}

func (d *Detector) FullSummary(upnpUDP, upnpTCP string) Summary {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return Summary{
		NATReport:        d.reportLocked(time.Now()),
		PublicUDPAddr:    endpointString(d.observedPrimary.mapped),
		AltPublicUDPAddr: endpointString(d.observedAlt.mapped),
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
