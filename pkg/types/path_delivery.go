package types

// PathDelivery describes a recent interval with enough outbound business
// traffic to measure delivery. It is not an idle bandwidth estimate or a
// counter of the underlying transport's retransmissions.
type PathDelivery struct {
	SentMbps      float64 `json:"sentMbps"`
	DeliveredMbps float64 `json:"deliveredMbps"`
	Gap           float64 `json:"gap"`
}

func (d PathDelivery) LossForRouting(probeLoss float64) float64 {
	if d.SentMbps <= 0 || d.Gap < 0.10 {
		return probeLoss
	}
	return max(probeLoss, min(d.Gap, 1))
}

// PathLoad is a short-burst estimate, useful for identifying slow or congested
// links without claiming to measure a fast link's peak capacity.
type PathLoad struct {
	Mbps float64 `json:"mbps"`
	Loss float64 `json:"loss"`
}

func (l PathLoad) PenaltyMs() float64 {
	if l == (PathLoad{}) {
		return 0
	}
	// Cost to deliver 16 KiB, with a free allowance for fast paths.
	return min(200, max(0, (16*1024*8.0/1000)/max(l.Mbps, 0.25)-12))
}
