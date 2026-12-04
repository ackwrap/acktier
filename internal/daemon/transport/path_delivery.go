package transport

import (
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	deliveryMinBytes = 128 << 10
	deliveryInterval = 4 * time.Second
	deliveryHold     = 75 * time.Second
)

var nextDeliveryEpoch atomic.Uint64

func init() {
	nextDeliveryEpoch.Store(uint64(time.Now().UnixNano()))
}

// PathDeliveryReport is an authenticated snapshot of bytes the other end
// actually decrypted from this transport endpoint.
type PathDeliveryReport struct {
	Epoch   uint64
	Bytes   uint64
	Sent    uint64
	HasSent bool
	Load    types.PathLoad
}

type pathDelivery struct {
	lastReceived   uint64
	reverseUntil   time.Time
	reverse        types.PathDelivery
	sent, received atomic.Uint64
	epoch          uint64
	lastProbe      time.Time
	lastSent       uint64
	lastReport     PathDeliveryReport
	validUntil     time.Time
	quality        types.PathDelivery
}

func (d *pathDelivery) observe(at time.Time, sent uint64, report PathDeliveryReport) {
	if report.Epoch == 0 || !at.After(d.lastProbe) {
		return
	}
	prev, previousSent, previousProbe := d.lastReport, d.lastSent, d.lastProbe
	previousReceived, received := d.lastReceived, d.received.Load()
	elapsed := at.Sub(previousProbe)
	if elapsed < deliveryInterval && report.Epoch == prev.Epoch {
		return
	}
	d.lastReport, d.lastSent, d.lastReceived, d.lastProbe = report, sent, received, at
	if prev.Epoch != report.Epoch || !report.HasSent || !prev.HasSent || report.Sent < prev.Sent || received < previousReceived {
		d.reverseUntil = time.Time{}
	} else if offered := report.Sent - prev.Sent; elapsed <= PathActiveTTL && offered >= deliveryMinBytes {
		d.reverse = deliverySample(offered, received-previousReceived, elapsed)
		d.reverseUntil = at.Add(deliveryHold)
	}
	if prev.Epoch != report.Epoch || report.Bytes < prev.Bytes || sent < previousSent {
		d.validUntil = time.Time{}
		return
	}
	offered := sent - previousSent
	if elapsed < deliveryInterval || elapsed > PathActiveTTL || offered < deliveryMinBytes {
		return
	}
	d.quality = deliverySample(offered, report.Bytes-prev.Bytes, elapsed)
	d.validUntil = at.Add(deliveryHold)
}

func deliverySample(offered, received uint64, elapsed time.Duration) types.PathDelivery {
	delivered := min(offered, received)
	return types.PathDelivery{
		SentMbps:      8 * float64(offered) / elapsed.Seconds() / 1e6,
		DeliveredMbps: 8 * float64(delivered) / elapsed.Seconds() / 1e6,
		Gap:           1 - float64(delivered)/float64(offered),
	}
}

// RecordPathTraffic counts payload bytes, excluding signaling, packets not
// handed to the transport, and frames that failed peer authentication.
func (s *Selector) RecordPathTraffic(peer types.PublicKey, ep types.Endpoint, sent, received uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if pm := s.peers[peer][keyFor(ep)]; pm != nil {
		if sent != 0 {
			pm.delivery.sent.Add(sent)
		}
		if received != 0 {
			pm.delivery.received.Add(received)
		}
	}
}

func (s *Selector) PathDeliveryReport(peer types.PublicKey, ep types.Endpoint) PathDeliveryReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if pm := s.peers[peer][keyFor(ep)]; pm != nil {
		return PathDeliveryReport{
			Epoch: pm.delivery.epoch, Bytes: pm.delivery.received.Load(),
			Sent: pm.delivery.sent.Load(), HasSent: true,
			Load: pm.load.quality(time.Now()),
		}
	}
	return PathDeliveryReport{}
}
