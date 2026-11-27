package tun

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/ackwrap/acktier/internal/secfile"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const darwinRouteDir = "/var/run/acktier"
const darwinRouteJournal = darwinRouteDir + "/displaced-hosts.json"

type darwinHostRoutes struct {
	lock  *os.File
	saved map[netip.Prefix]darwinHostRoute
}

type darwinHostRoute struct {
	Interface string
	Index     int
	Gateway   netip.Addr
	Static    bool
	OwnScope  bool
}

func (h *darwinHostRoutes) prepare(exit bool) error {
	if h.lock != nil {
		return nil
	}
	if !exit {
		if _, err := os.Lstat(darwinRouteJournal); os.IsNotExist(err) {
			return nil
		}
	}
	if err := secfile.EnsurePrivateDir(darwinRouteDir); err != nil {
		return err
	}
	lock, err := os.OpenFile(darwinRouteDir+"/exit-routes.lock", os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		return fmt.Errorf("another process owns macOS exit routing: %w", err)
	}
	h.lock = lock
	defer func() {
		if err != nil {
			_ = lock.Close()
			h.lock, h.saved = nil, nil
		}
	}()
	h.saved = make(map[netip.Prefix]darwinHostRoute)
	if err = secfile.CheckPrivateFile(darwinRouteJournal); os.IsNotExist(err) {
		err = nil
		return nil
	}
	if err != nil {
		return err
	}
	var data []byte
	if data, err = os.ReadFile(darwinRouteJournal); err != nil {
		return err
	}
	if err = json.Unmarshal(data, &h.saved); err != nil {
		return err
	}
	// On restart the old utun and its routes are gone, but the original
	// global host routes may still need to be restored.
	for prefix := range h.saved {
		if err = h.restore(prefix); err != nil {
			return err
		}
	}
	return nil
}

func (h *darwinHostRoutes) displace(prefix netip.Prefix) error {
	original, err := findDarwinHostRoute(prefix, 0)
	if err != nil || original.Index == 0 {
		return errors.Join(fmt.Errorf("cannot preserve the physical host route %s", prefix), err)
	}
	scoped, err := findDarwinHostRoute(prefix, original.Index)
	if err != nil {
		return err
	}
	if scoped.Index != 0 && scoped.Gateway != original.Gateway {
		return fmt.Errorf("physical host route %s has a different scoped gateway", prefix)
	}
	original.OwnScope = scoped.Index == 0
	h.saved[prefix] = original
	if err := h.persist(); err != nil {
		delete(h.saved, prefix)
		return err
	}
	if original.OwnScope {
		if err := physicalDarwinHostRoute("add", prefix, original, true); err != nil {
			original.OwnScope = false
			h.saved[prefix] = original
			return errors.Join(err, h.restore(prefix))
		}
	}
	if err := physicalDarwinHostRoute("delete", prefix, original, false); err != nil {
		return errors.Join(err, h.restore(prefix))
	}
	return nil
}

func (h *darwinHostRoutes) releaseUnused(active routeSet) error {
	var errs error
	for prefix := range h.saved {
		if _, keep := active[prefix]; !keep {
			errs = errors.Join(errs, h.restore(prefix))
		}
	}
	return errs
}

func (h *darwinHostRoutes) restore(prefix netip.Prefix) error {
	original := h.saved[prefix]
	global, err := findDarwinHostRoute(prefix, 0)
	if err != nil {
		return err
	}
	if iface, err := net.InterfaceByIndex(original.Index); global.Index == 0 && err == nil &&
		iface.Name == original.Interface && iface.Flags&net.FlagUp != 0 {
		if err := physicalDarwinHostRoute("add", prefix, original, false); err != nil &&
			!strings.Contains(err.Error(), "Network is unreachable") {
			return err
		}
	}
	if original.OwnScope {
		scoped, err := findDarwinHostRoute(prefix, original.Index)
		if err != nil {
			return err
		}
		if scoped.Interface == original.Interface && scoped.Gateway == original.Gateway {
			if err := physicalDarwinHostRoute("delete", prefix, original, true); err != nil {
				return err
			}
		}
	}
	delete(h.saved, prefix)
	if err := h.persist(); err != nil {
		h.saved[prefix] = original
		return err
	}
	return nil
}

func (h *darwinHostRoutes) persist() error {
	if len(h.saved) == 0 {
		err := os.Remove(darwinRouteJournal)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data, err := json.Marshal(h.saved)
	if err != nil {
		return err
	}
	return secfile.WritePrivate(darwinRouteJournal, data)
}

func physicalDarwinHostRoute(op string, prefix netip.Prefix, physical darwinHostRoute, scoped bool) error {
	family := "-inet"
	if prefix.Addr().Is6() {
		family = "-inet6"
	}
	args := []string{"-n", op, family}
	if scoped {
		args = append(args, "-ifscope", physical.Interface)
	}
	args = append(args, "-host", prefix.Addr().String())
	if physical.Gateway.IsValid() {
		args = append(args, physical.Gateway.String())
	} else {
		args = append(args, "-interface", physical.Interface)
	}
	if !physical.Static && op == "add" {
		args = append(args, "-nostatic")
	}
	return runRouteCommand("route", args...)
}

// A zero scope refers to the global routing table. Scoped clones created
// by the kernel for individual connections are not configured host routes.
func findDarwinHostRoute(prefix netip.Prefix, scope int) (darwinHostRoute, error) {
	family := unix.AF_INET
	if prefix.Addr().Is6() {
		family = unix.AF_INET6
	}
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return darwinHostRoute{}, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return darwinHostRoute{}, err
	}
	for _, message := range messages {
		r, ok := message.(*route.RouteMessage)
		if !ok || len(r.Addrs) <= unix.RTAX_NETMASK || r.Flags&unix.RTF_HOST == 0 ||
			r.Flags&(unix.RTF_WASCLONED|unix.RTF_LLINFO) != 0 ||
			(scope == 0) != (r.Flags&unix.RTF_IFSCOPE == 0) || (scope != 0 && r.Index != scope) ||
			darwinRouteIP(r.Addrs[unix.RTAX_DST]) != prefix.Addr() {
			continue
		}
		if r.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			return darwinHostRoute{}, fmt.Errorf("cannot replace system reject route %s", prefix)
		}
		iface, err := net.InterfaceByIndex(r.Index)
		if err != nil {
			return darwinHostRoute{}, err
		}
		physical := darwinHostRoute{Interface: iface.Name, Index: iface.Index, Static: r.Flags&unix.RTF_STATIC != 0}
		if r.Flags&unix.RTF_GATEWAY != 0 {
			physical.Gateway = darwinRouteIP(r.Addrs[unix.RTAX_GATEWAY])
			if !physical.Gateway.IsValid() {
				return darwinHostRoute{}, fmt.Errorf("cannot preserve gateway for host route %s", prefix)
			}
			if physical.Gateway.IsLinkLocalUnicast() && physical.Gateway.Is6() {
				physical.Gateway = physical.Gateway.WithZone(iface.Name)
			}
		}
		return physical, nil
	}
	return darwinHostRoute{}, nil
}

func darwinRouteIP(addr route.Addr) netip.Addr {
	switch a := addr.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP)
	default:
		return netip.Addr{}
	}
}
