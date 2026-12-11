package tun

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
)

// SystemDevice separates interface addresses from the routes owned by AckTier.
// Existing custom PacketDevices can continue to use Device.Configure.
type SystemDevice interface {
	Device
	ConfigureAddresses(ipv4, ipv6 netip.Prefix) error
	SyncRoutes(desired []netip.Prefix) error
	SyncNetwork(RoutePlan) error
}

type RoutePlan struct {
	Prefixes           []netip.Prefix
	Exit               bool
	AllowLAN           bool
	BlockL2Outbound    bool
	BlockDirectBypass  bool
	ExitNoFallback     bool
	PreserveKillSwitch bool
	ExitBypass         []netip.Prefix
	UnderlayPeers      []netip.Addr
	Physical           []underlay.Route
	Overlay            types.Overlay
}

type routeTarget struct {
	dev     string
	index   int
	gateway netip.Addr
}

type routeSet map[netip.Prefix]routeTarget

func (s routeSet) removeIPv6() {
	for prefix := range s {
		if prefix.Addr().Is6() {
			delete(s, prefix)
		}
	}
}

func (s *routeSet) sync(desired routeSet, add func(netip.Prefix, routeTarget, bool) error, remove func(netip.Prefix, routeTarget) error) error {
	if *s == nil {
		*s = make(routeSet)
	}
	var changes []netip.Prefix
	for prefix, target := range desired {
		if old, exists := (*s)[prefix]; !exists || old != target {
			changes = append(changes, prefix)
		}
	}
	slices.SortFunc(changes, func(a, b netip.Prefix) int {
		return cmp.Or(cmp.Compare(b.Bits(), a.Bits()), a.Addr().Compare(b.Addr()))
	})
	// Install new routes first. On partial failure keep accurate ownership
	// so the next synchronization or shutdown can retry just the difference.
	for _, prefix := range changes {
		_, replace := (*s)[prefix]
		if err := add(prefix, desired[prefix], replace); err != nil {
			return err
		}
		(*s)[prefix] = desired[prefix]
	}
	var errs error
	for prefix, target := range *s {
		if _, keep := desired[prefix]; keep {
			continue
		}
		if err := remove(prefix, target); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		delete(*s, prefix)
	}
	return errs
}

func captureRoutes(plan RoutePlan) routeSet {
	if !plan.Exit {
		return baseRoutes(plan.Prefixes, "")
	}
	physical := make(map[netip.Prefix]bool, len(plan.Physical))
	for _, route := range plan.Physical {
		if p := route.Prefix.Masked(); p.Bits() > 0 {
			physical[p] = true
		}
	}
	bypass := exitLANPrefixes(plan)
	explicit := bypass
	if plan.AllowLAN {
		plan.AllowLAN = false
		explicit = exitLANPrefixes(plan)
	}
	desired := make(routeSet)
	capture := func(p netip.Prefix, excluded []netip.Prefix) {
		for _, part := range prefixOutside(p, excluded) {
			addCaptureRoute(desired, physical, part)
		}
	}
	for _, p := range plan.Prefixes {
		if p.IsValid() {
			addCaptureRoute(desired, physical, p.Masked())
		}
	}
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		// Connected routes outrank the capture defaults on their own. Keep
		// the default capture in place if a physical LAN disappears.
		capture(netip.MustParsePrefix(cidr), explicit)
	}
	for p := range physical {
		if !types.IsSpecialNonRoutableAddr(p.Addr()) {
			capture(p, bypass)
		}
	}
	return desired
}

// Split routes that would otherwise tie or conflict with a physical route.
func addCaptureRoute(desired routeSet, physical map[netip.Prefix]bool, prefix netip.Prefix) {
	if !physical[prefix] || prefix.IsSingleIP() {
		desired[prefix] = routeTarget{}
		return
	}
	for _, half := range splitPrefix(prefix) {
		addCaptureRoute(desired, physical, half)
	}
}

func baseRoutes(prefixes []netip.Prefix, device string) routeSet {
	desired := make(routeSet, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			desired[p.Masked()] = routeTarget{dev: device}
		}
	}
	return desired
}

func splitPrefix(p netip.Prefix) [2]netip.Prefix {
	addr := p.Masked().Addr()
	right := addr.AsSlice()
	right[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	other, _ := netip.AddrFromSlice(right)
	return [2]netip.Prefix{netip.PrefixFrom(addr, p.Bits()+1), netip.PrefixFrom(other, p.Bits()+1)}
}

func runRouteCommand(command string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err == nil {
		// Darwin route can exit successfully even when its routing-socket
		// operation failed.
		if command == "route" && strings.Contains(text, "route: writing to routing socket:") {
			return fmt.Errorf("route %s: %s", strings.Join(args, " "), text)
		}
		return nil
	}
	return fmt.Errorf("%s %s: %w: %s", command, strings.Join(args, " "), err, text)
}
