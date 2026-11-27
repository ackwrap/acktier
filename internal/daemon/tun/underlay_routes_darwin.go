package tun

import (
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/ackwrap/acktier/internal/daemon/underlay"
	"github.com/ackwrap/acktier/pkg/types"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type darwinScopeKey struct {
	prefix netip.Prefix
	index  int
}

type darwinScopedPath struct {
	name    string
	gateway netip.Addr
}

// IP_BOUND_IF needs a route in the bound interface's scope on macOS.
// Installing global utun routes can hide previously usable unscoped
// physical paths. Mirror them inside their own scope before takeover.
func (d *darwinTUN) syncDarwinScopes(physical []underlay.Route, overlay types.Overlay) error {
	if d.scopes == nil {
		if d.hosts.lock == nil {
			return nil
		}
		var err error
		d.scopes, err = ownedDarwinScopes()
		if err != nil {
			return err
		}
	}
	desired := make(map[darwinScopeKey]darwinScopedPath, len(physical))
	for _, r := range physical {
		addr := r.Prefix.Addr()
		if !r.Prefix.IsValid() || (r.Prefix.Bits() != 0 && (types.IsSpecialNonRoutableAddr(addr) || overlay.Contains(addr))) {
			continue
		}
		iface, err := net.InterfaceByIndex(r.Interface)
		if err != nil || iface.Name == d.name {
			continue
		}
		key := darwinScopeKey{r.Prefix, iface.Index}
		if _, ok := desired[key]; !ok {
			desired[key] = darwinScopedPath{iface.Name, r.Gateway}
		}
	}
	var errs error
	for key, target := range desired {
		old, owned := d.scopes[key]
		if owned && old == target {
			continue
		}
		if owned {
			if err := setDarwinScope("delete", key, old); err != nil {
				errs = errors.Join(errs, err)
				continue
			}
			delete(d.scopes, key)
		}
		if err := setDarwinScope("add", key, target); err != nil {
			if strings.Contains(err.Error(), "File exists") {
				// A preexisting scope, for example a backup default
				// installed by configd, remains owned by the OS.
				continue
			}
			errs = errors.Join(errs, err)
			continue
		}
		d.scopes[key] = target
	}
	for key, target := range d.scopes {
		if _, keep := desired[key]; keep {
			continue
		}
		if err := setDarwinScope("delete", key, target); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		delete(d.scopes, key)
	}
	return errs
}

func setDarwinScope(op string, key darwinScopeKey, path darwinScopedPath) error {
	family := "-inet"
	if key.prefix.Addr().Is6() {
		family = "-inet6"
	}
	args := []string{"-n", op, family, "-ifscope", path.name}
	if key.prefix.IsSingleIP() {
		args = append(args, "-host", key.prefix.Addr().String())
	} else {
		args = append(args, "-net", key.prefix.String())
	}
	if path.gateway.IsValid() {
		gateway := path.gateway
		if gateway.Is6() && gateway.IsLinkLocalUnicast() {
			gateway = gateway.WithZone(path.name)
		}
		args = append(args, gateway.String())
	} else {
		args = append(args, "-interface", path.name)
	}
	args = append(args, "-proto1", "-proto2")
	if op == "delete" {
		marked, err := hasDarwinScopeMark(key)
		if err != nil || !marked {
			return err
		}
	}
	err := runRouteCommand("route", args...)
	if op == "delete" && err != nil && strings.Contains(err.Error(), "not in table") {
		return nil
	}
	return err
}

func hasDarwinScopeMark(key darwinScopeKey) (bool, error) {
	owned, err := ownedDarwinScopes()
	_, ok := owned[key]
	return ok, err
}

func ownedDarwinScopes() (map[darwinScopeKey]darwinScopedPath, error) {
	data, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, data)
	if err != nil {
		return nil, err
	}
	owned := make(map[darwinScopeKey]darwinScopedPath)
	for _, m := range messages {
		r, ok := m.(*route.RouteMessage)
		flags := underlay.DarwinScopeFlags | unix.RTF_IFSCOPE
		if !ok || r.Flags&flags != flags || len(r.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst := darwinRouteIP(r.Addrs[unix.RTAX_DST])
		if !dst.IsValid() {
			continue
		}
		bits := dst.BitLen()
		mask := darwinRouteIP(r.Addrs[unix.RTAX_NETMASK])
		if r.Flags&unix.RTF_HOST == 0 {
			if mask.IsValid() {
				bits, _ = net.IPMask(mask.AsSlice()).Size()
			} else if dst.IsUnspecified() {
				bits = 0
			}
		}
		iface, err := net.InterfaceByIndex(r.Index)
		if err != nil {
			continue
		}
		key := darwinScopeKey{netip.PrefixFrom(dst, bits).Masked(), r.Index}
		var gateway netip.Addr
		if r.Flags&unix.RTF_GATEWAY != 0 {
			gateway = darwinRouteIP(r.Addrs[unix.RTAX_GATEWAY])
		}
		owned[key] = darwinScopedPath{iface.Name, gateway}
	}
	return owned, nil
}
