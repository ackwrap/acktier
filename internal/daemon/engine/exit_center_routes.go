package engine

import (
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// exitCenterRoutes caches only addresses of the locally configured control
// origin. They are effective exit exceptions, not persisted user settings.
type exitCenterRoutes struct {
	host        string
	prefixes    []netip.Prefix
	nextRefresh time.Time
}

func (c *exitCenterRoutes) resolve(ctx context.Context, serverURL string, lookup func(context.Context, string, string) ([]netip.Addr, error)) []netip.Prefix {
	center, err := url.Parse(serverURL)
	if err != nil || center.User != nil || (center.Scheme != "http" && center.Scheme != "https") {
		*c = exitCenterRoutes{}
		return nil
	}
	host := strings.ToLower(center.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil {
		*c = exitCenterRoutes{}
		return centerHostPrefixes([]netip.Addr{addr})
	}
	if !hostNeedsUnderlayDNS(host) {
		*c = exitCenterRoutes{}
		return nil
	}
	now := time.Now()
	if c.host == host && now.Before(c.nextRefresh) {
		return c.prefixes
	}
	*c = exitCenterRoutes{host: host, nextRefresh: now.Add(defaultExitGuardVerifyInterval)}
	if addresses, err := lookup(ctx, "ip", host); err == nil {
		c.prefixes = centerHostPrefixes(addresses)
	}
	return c.prefixes
}

func centerHostPrefixes(addresses []netip.Addr) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, addr := range addresses {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.Zone() != "" || types.IsSpecialNonRoutableAddr(addr) {
			continue
		}
		prefix := netip.PrefixFrom(addr, addr.BitLen())
		if !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes
}
