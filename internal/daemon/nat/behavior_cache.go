package nat

import (
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	behaviorRetryInterval = time.Minute
	behaviorReportTTL     = 3 * time.Minute
)

type BehaviorProbe struct {
	Primary, Alternate string
	epoch              uint64
}

// BeginBehaviorProbe coalesces a manual netcheck with automatic measurements.
// The caller must finish an allocated probe, including when it fails.
func (d *Detector) BeginBehaviorProbe(force bool) (probe *BehaviorProbe, inProgress <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.behaviorDone != nil {
		return nil, d.behaviorDone
	}
	now := time.Now()
	interval := behaviorRetryInterval
	if d.behavior.Type != "" && now.Sub(d.behaviorAt) < behaviorReportTTL && d.stableSelfMappingLocked(now) {
		interval = 2 * time.Minute
	}
	if d.primarySTUN == "" || d.altSTUN == "" || d.primarySTUN == d.altSTUN ||
		(!force && now.Sub(d.lastBehaviorTry) < interval) {
		return nil, nil
	}
	d.lastBehaviorTry = now
	d.behaviorDone = make(chan struct{})
	return &BehaviorProbe{Primary: d.primarySTUN, Alternate: d.altSTUN, epoch: d.epoch}, nil
}

func (d *Detector) FinishBehaviorProbe(probe *BehaviorProbe, report types.NATReport) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	close(d.behaviorDone)
	d.behaviorDone = nil
	if probe.epoch != d.epoch || report.Type == "" {
		return false
	}
	now := time.Now()
	previous := d.reportLocked(now)
	d.behavior, d.behaviorAt = report, now
	return d.reportLocked(now) != previous
}

func (d *Detector) Report() types.NATReport {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.reportLocked(time.Now())
}

func (d *Detector) reportLocked(now time.Time) types.NATReport {
	if d.behavior.Type != "" && now.Sub(d.behaviorAt) < behaviorReportTTL {
		return d.behavior
	}
	var mapping string
	pair := d.preferredPairLocked()
	primary, alternate := pair.primary, pair.alternate
	switch {
	case primary.untranslated || alternate.untranslated:
		mapping = types.NATMappingPublic
	case d.kind == KindSymmetric && primary.mapped.Addr().Is4():
		mapping = types.NATMappingDependent
	case d.kind == KindCone && primary.mapped.Addr().Is4():
		mapping = types.NATMappingUnchanged
		if primary.server.Addr() == alternate.server.Addr() {
			mapping = types.NATMappingSameAddress
		}
	case d.kind == KindUDPBlocked:
		mapping = types.NATMappingNoReply
	default:
		if primary.mapped.Addr().Is4() || alternate.mapped.Addr().Is4() {
			mapping = types.NATMappingSingleEndpoint
		}
	}
	return types.ClassifyNAT(mapping, "")
}
