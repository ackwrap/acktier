package engine

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

var errOverlayConflict = errors.New("overlay address conflict")

func (e *Engine) overlayPlan() types.Overlay {
	if p := e.overlay.Load(); p != nil {
		return *p
	}
	return types.Overlay{}
}

func (e *Engine) setOverlay(p types.Overlay) {
	if p == e.overlayPlan() {
		return
	}
	e.overlay.Store(&p)
	e.selector.SetOverlay(p)
	if e.underlay != nil {
		e.underlay.SetOverlay(p)
	}
}

func (e *Engine) isOverlayAddr(addr netip.Addr) bool {
	return e.overlayPlan().Contains(addr)
}

func (e *Engine) isMagicDNS(addr netip.Addr) bool {
	return e.overlayPlan().IsDNSAddr(addr)
}

func overlayHostRoutes(nm types.NetMap) []netip.Prefix {
	routes := make([]netip.Prefix, 0, 2*len(nm.Peers)+2)
	dns4, dns6 := nm.Overlay.DNSAddrs()
	if nm.Self.IPv4.Is4() {
		routes = append(routes, netip.PrefixFrom(dns4, 32))
	}
	if nm.Self.IPv6.Is6() {
		routes = append(routes, netip.PrefixFrom(dns6, 128))
	}
	for _, p := range nm.Peers {
		if p.IPv4.Is4() {
			routes = append(routes, netip.PrefixFrom(p.IPv4, 32))
		}
		if p.IPv6.Is6() {
			routes = append(routes, netip.PrefixFrom(p.IPv6, 128))
		}
	}
	return routes
}

func overlayConflict(plan types.Overlay, physical *underlay.Snapshot) error {
	if plan == (types.Overlay{}) || physical == nil {
		return nil
	}
	for _, paths := range [][]underlay.Route{physical.Routes, physical.OtherRoutes} {
		for _, route := range paths {
			if route.Prefix.Bits() <= 0 {
				continue
			}
			if plan.IPv4Pool.Overlaps(route.Prefix) {
				return fmt.Errorf("overlay IPv4 pool %s conflicts with an existing route %s on interface %d: %w", plan.IPv4Pool, route.Prefix, route.Interface, errOverlayConflict)
			}
			if plan.IPv6Pool.Overlaps(route.Prefix) {
				return fmt.Errorf("overlay IPv6 pool %s conflicts with an existing route %s on interface %d: %w", plan.IPv6Pool, route.Prefix, route.Interface, errOverlayConflict)
			}
		}
	}
	return nil
}
