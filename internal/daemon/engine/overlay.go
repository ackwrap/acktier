package engine

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

var errOverlayConflict = errors.New("overlay address conflict")

// isOnlyOverlayConflict reports whether err is non-nil and every underlying
// error is an errOverlayConflict, so real system-network failures are never masked.
func isOnlyOverlayConflict(err error) bool {
	if err == nil {
		return false
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		errs := multi.Unwrap()
		if len(errs) == 0 {
			return false
		}
		for _, sub := range errs {
			if !isOnlyOverlayConflict(sub) {
				return false
			}
		}
		return true
	}
	if wrapped := errors.Unwrap(err); wrapped != nil {
		return err == errOverlayConflict || isOnlyOverlayConflict(wrapped)
	}
	return errors.Is(err, errOverlayConflict)
}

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

func (e *Engine) overlayConflict(plan types.Overlay, physical *underlay.Snapshot) error {
	if plan == (types.Overlay{}) || physical == nil {
		return nil
	}
	for _, paths := range [][]underlay.Route{physical.Routes, physical.OtherRoutes} {
		for _, route := range paths {
			if route.Prefix.Bits() <= 0 || !plan.Overlaps(route.Prefix) {
				continue
			}
			if e.kernelGateway != nil && e.kernelGateway.OwnsReturnRoute(route) {
				continue
			}
			family, pool := "IPv6", plan.IPv6Pool.String()
			if route.Prefix.Addr().Is4() {
				family, pool = "IPv4", plan.IPv4RangeString()
			}
			return fmt.Errorf("overlay %s pool %s conflicts with an existing route %s on interface %d: %w", family, pool, route.Prefix, route.Interface, errOverlayConflict)
		}
	}
	return nil
}
