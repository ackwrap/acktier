package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestExitCenterRoutesRefreshOnlyConfiguredHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var cache exitCenterRoutes
		var calls int
		lookup := func(_ context.Context, family, host string) ([]netip.Addr, error) {
			if family != "ip" || host != "center.example" {
				t.Fatalf("unexpected center lookup %q %q", family, host)
			}
			calls++
			switch calls {
			case 1:
				return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8::9"), netip.IPv4Unspecified()}, nil
			case 2:
				return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
			default:
				return nil, errors.New("physical DNS unavailable")
			}
		}
		resolve := func(url string) []netip.Prefix { return cache.resolve(t.Context(), url, lookup) }
		const center = "https://center.example:15662"
		want := []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32"), netip.MustParsePrefix("2001:db8::9/128")}
		if got := resolve(center); !slices.Equal(got, want) {
			t.Fatalf("center host prefixes = %v, want %v", got, want)
		}
		if got := resolve(center); !slices.Equal(got, want) || calls != 1 {
			t.Fatalf("center lookup repeated before its refresh interval")
		}
		time.Sleep(defaultExitGuardVerifyInterval)
		if got := resolve(center); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")}) {
			t.Fatalf("refreshed center host prefixes = %v", got)
		}
		time.Sleep(defaultExitGuardVerifyInterval)
		if got := resolve(center); len(got) != 0 {
			t.Fatalf("stale addresses remained after a failed lookup: %v", got)
		}
		if got := resolve("https://[2001:db8::77]:15662"); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("2001:db8::77/128")}) || calls != 3 {
			t.Fatalf("literal center was not routed without DNS: %v", got)
		}
	})
}
