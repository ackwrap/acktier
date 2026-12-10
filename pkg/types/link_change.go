package types

import (
	"math"
	"slices"
)

type LinkChange uint8

const (
	LinksUnchanged LinkChange = iota
	LinkMetricsChanged
	LinkStructureChanged
)

// CompareReportedLinks compares against the last confirmed baseline, so small
// changes can accumulate. A nil incoming list keeps the previous report.
func CompareReportedLinks(previous, current []PeerLink) LinkChange {
	if current == nil {
		return LinksUnchanged
	}
	if previous == nil || len(previous) != len(current) {
		return LinkStructureChanged
	}
	old := make(map[PublicKey]PeerLink, len(previous))
	for _, link := range previous {
		old[link.Target] = link
	}
	change := LinksUnchanged
	for _, link := range current {
		prev, ok := old[link.Target]
		if !ok || prev.Proto != link.Proto || !slices.Equal(prev.Protos, link.Protos) {
			return LinkStructureChanged
		}
		cost := prev.EffectiveCostMs()
		diff := math.Abs(link.EffectiveCostMs() - cost)
		if prev.DatagramBudget != link.DatagramBudget || diff > 15 && diff > 0.35*cost {
			change = LinkMetricsChanged
		}
	}
	return change
}
