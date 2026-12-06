package transport

import (
	"net/netip"
	"slices"
	"testing"
)

func TestFilterPreferredIPv6(t *testing.T) {
	mustAddr := netip.MustParseAddr

	t.Run("filters invalid non-public and deprecated addresses and prefers stable over temporary", func(t *testing.T) {
		stableA := mustAddr("2409:8a00:1234:5678::1")
		stableB := mustAddr("2606:4700:4700::1111")
		tempA := mustAddr("2001:db8:abcd::99")
		tempB := mustAddr("2409:8a00:1234:5678::abcd")
		deprecatedStable := mustAddr("2409:8a00:1234:5678::dead")
		deprecatedTemp := mustAddr("2409:8a00:1234:5678::beef")

		cands := []IPv6Candidate{
			{}, // invalid
			{Addr: mustAddr("203.0.113.10")},
			{Addr: mustAddr("::ffff:203.0.113.10")},
			{Addr: mustAddr("::")},
			{Addr: mustAddr("::1")},
			{Addr: mustAddr("fe80::1")},
			{Addr: mustAddr("fe80::2%eth0")},
			{Addr: mustAddr("ff02::1")},
			{Addr: mustAddr("fc00::1")},
			{Addr: mustAddr("fd7a:115c:a1e0::1")},
			{Addr: deprecatedStable, Deprecated: true},
			{Addr: deprecatedTemp, Deprecated: true, Temporary: true},
			{Addr: tempB, Temporary: true},
			{Addr: tempA, Temporary: true},
			{Addr: stableB, Temporary: false},
			{Addr: stableA, Temporary: false},
			// Duplicate of stableA marked temporary should not demote or duplicate it.
			{Addr: stableA, Temporary: true},
		}

		got := FilterPreferredIPv6(cands, 4)
		want := []netip.Addr{stableA, stableB, tempA, tempB}
		if !slices.Equal(got, want) {
			t.Fatalf("FilterPreferredIPv6() = %v, want %v", got, want)
		}
	})

	t.Run("enforces maxCount cap and default cap of 2", func(t *testing.T) {
		cands := []IPv6Candidate{
			{Addr: mustAddr("2409:8a00::3"), Temporary: true},
			{Addr: mustAddr("2409:8a00::2"), Temporary: false},
			{Addr: mustAddr("2409:8a00::1"), Temporary: false},
			{Addr: mustAddr("2409:8a00::4"), Temporary: false},
		}

		gotDefault := FilterPreferredIPv6(cands, 0)
		wantDefault := []netip.Addr{mustAddr("2409:8a00::1"), mustAddr("2409:8a00::2")}
		if !slices.Equal(gotDefault, wantDefault) {
			t.Fatalf("default cap got %v, want %v", gotDefault, wantDefault)
		}

		gotOne := FilterPreferredIPv6(cands, 1)
		wantOne := []netip.Addr{mustAddr("2409:8a00::1")}
		if !slices.Equal(gotOne, wantOne) {
			t.Fatalf("cap=1 got %v, want %v", gotOne, wantOne)
		}
	})

	t.Run("uses temporary global IPv6 when no stable IPv6 exists", func(t *testing.T) {
		tempOnly := mustAddr("2409:8a00:cafe::1")
		cands := []IPv6Candidate{
			{Addr: mustAddr("2409:8a00:dead::1"), Deprecated: true},
			{Addr: tempOnly, Temporary: true},
		}
		got := FilterPreferredIPv6(cands, 2)
		want := []netip.Addr{tempOnly}
		if !slices.Equal(got, want) {
			t.Fatalf("temp-only got %v, want %v", got, want)
		}
	})

	t.Run("parses Linux proc net if_inet6 flags cleanly", func(t *testing.T) {
		sample := "" +
			"24098a00123456780000000000000001 02 40 00 80 eth0\n" +
			"24098a00123456780000000000000002 02 40 00 20 eth0\n" +
			"24098a00123456780000000000000003 02 40 00 01 eth0\n" +
			"24098a00123456780000000000000004 02 40 00 21 eth0\n" +
			"fe8000000000000002155dfffe123456 02 40 20 80 eth0\n" +
			"00000000000000000000000000000001 01 80 10 80 lo\n" +
			"malformed line with too few fields\n" +
			"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz 02 40 00 80 eth0\n"

		stableAddr := mustAddr("2409:8a00:1234:5678::1")
		deprecatedAddr := mustAddr("2409:8a00:1234:5678::2")
		tempAddr := mustAddr("2409:8a00:1234:5678::3")
		deprecatedTempAddr := mustAddr("2409:8a00:1234:5678::4")
		linkLocalAddr := mustAddr("fe80::215:5dff:fe12:3456")

		classified := classifyInterfaceIPv6FromProc(sample, "eth0", []netip.Addr{
			deprecatedAddr,
			tempAddr,
			deprecatedTempAddr,
			linkLocalAddr,
			stableAddr,
		})

		if len(classified) != 5 {
			t.Fatalf("classified len = %d, want 5", len(classified))
		}
		if !classified[0].Deprecated || classified[0].Temporary {
			t.Fatalf("deprecatedAddr flags = %+v, want Deprecated=true Temporary=false", classified[0])
		}
		if classified[1].Deprecated || !classified[1].Temporary {
			t.Fatalf("tempAddr flags = %+v, want Deprecated=false Temporary=true", classified[1])
		}
		if !classified[2].Deprecated || !classified[2].Temporary {
			t.Fatalf("deprecatedTempAddr flags = %+v, want Deprecated=true Temporary=true", classified[2])
		}
		if classified[4].Deprecated || classified[4].Temporary {
			t.Fatalf("stableAddr flags = %+v, want Deprecated=false Temporary=false", classified[4])
		}

		got := FilterPreferredIPv6(classified, 2)
		want := []netip.Addr{stableAddr, tempAddr}
		if !slices.Equal(got, want) {
			t.Fatalf("FilterPreferredIPv6(from proc) = %v, want %v", got, want)
		}

		// Unknown interface falls back gracefully without dropping valid addresses.
		fallback := classifyInterfaceIPv6FromProc(sample, "wlan9", []netip.Addr{stableAddr})
		if len(fallback) != 1 || fallback[0].Deprecated || fallback[0].Temporary || fallback[0].Addr != stableAddr {
			t.Fatalf("unknown iface fallback = %+v, want clean candidate", fallback)
		}
	})

	t.Run("PreferredPublicIPv6Addrs returns only valid global unicast IPv6", func(t *testing.T) {
		addrs := PreferredPublicIPv6Addrs("", 2)
		for _, addr := range addrs {
			if !isPreferredPublicIPv6(addr) {
				t.Fatalf("PreferredPublicIPv6Addrs returned non-public IPv6 address: %v", addr)
			}
		}
	})
}
