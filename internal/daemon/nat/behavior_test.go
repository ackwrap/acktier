package nat_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/nat"
	"github.com/ackwrap/acktier/internal/server/relay"
	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func listenProbeUDP(t *testing.T, address string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type filteredProbeConn struct {
	net.PacketConn
	primary        netip.AddrPort
	logicalAlt     netip.AddrPort
	wireAlt        netip.AddrPort
	sent           map[netip.AddrPort]bool
	allowOtherPort bool
	allowOtherIP   bool
	dropAlternate  bool
	changesMapping bool
}

func (c *filteredProbeConn) WriteTo(pkt []byte, to net.Addr) (int, error) {
	target := to.(*net.UDPAddr).AddrPort()
	c.sent[target] = true
	if target == c.logicalAlt {
		to = net.UDPAddrFromAddrPort(c.wireAlt)
	}
	return c.PacketConn.WriteTo(pkt, to)
}

func (c *filteredProbeConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return n, from, err
		}
		sender := from.(*net.UDPAddr).AddrPort()
		if sender == c.wireAlt {
			sender = c.logicalAlt
			from = net.UDPAddrFromAddrPort(sender)
		}
		if sender == c.primary {
			return n, from, nil
		}
		if c.dropAlternate || (!c.sent[sender] &&
			!(c.allowOtherPort && sender.Addr() == c.primary.Addr()) && !c.allowOtherIP) {
			continue
		}
		if c.changesMapping {
			if reply, ok := protocol.DecodeNATProbeReply(buf[:n]); ok && !reply.FromAlternate {
				reply.Mapped = netip.AddrPortFrom(reply.Mapped.Addr(), reply.Mapped.Port()^1)
				n = copy(buf, protocol.EncodeNATProbeReply(reply))
			}
		}
		return n, from, nil
	}
}

func TestProbeBehavior(t *testing.T) {
	primary := listenProbeUDP(t, "127.0.0.1:0")
	port := listenProbeUDP(t, "127.0.0.1:0")
	address := listenProbeUDP(t, "127.0.0.1:0")
	primaryAddr := primary.LocalAddr().(*net.UDPAddr).AddrPort()
	portAddr := port.LocalAddr().(*net.UDPAddr).AddrPort()
	logicalAlt := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.2"), portAddr.Port())
	wireAlt := address.LocalAddr().(*net.UDPAddr).AddrPort()
	go relay.ServeSTUNLoop(port)
	go relay.ServeSTUNLoop(address)
	go relay.ServeSTUNWithAlternates(primary, relay.STUNAlternates{Port: port, Address: address})

	tests := []struct {
		name                          string
		twoAddresses                  bool
		allowOtherPort, allowOtherIP  bool
		dropAlternate, changesMapping bool
		want                          types.NATReport
	}{
		{name: "full cone", twoAddresses: true, allowOtherPort: true, allowOtherIP: true,
			want: types.NATReport{Type: "full-cone", Mapping: types.NATMappingIndependent, Filtering: types.NATFilteringIndependent}},
		{name: "address restricted cone", twoAddresses: true, allowOtherPort: true,
			want: types.NATReport{Type: "address-restricted-cone", Mapping: types.NATMappingIndependent, Filtering: types.NATFilteringAddressRestricted}},
		{name: "port restricted cone", twoAddresses: true,
			want: types.NATReport{Type: "port-restricted-cone", Mapping: types.NATMappingIndependent, Filtering: types.NATFilteringPortRestricted}},
		{name: "port restriction on one IP",
			want: types.NATReport{Type: "port-restricted", Mapping: types.NATMappingSameAddress, Filtering: types.NATFilteringPortRestricted}},
		{name: "no full cone claim on one IP", allowOtherPort: true,
			want: types.NATReport{Type: "unconfirmed", Mapping: types.NATMappingSameAddress, Filtering: types.NATFilteringOtherPortAllowed}},
		{name: "symmetric mapping", changesMapping: true,
			want: types.NATReport{Type: "symmetric", Mapping: types.NATMappingDependent, Filtering: types.NATFilteringPortRestricted}},
		{name: "unreachable alternate", dropAlternate: true,
			want: types.NATReport{Type: "unconfirmed", Mapping: types.NATMappingSingleEndpoint}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			alt := portAddr
			if tc.twoAddresses {
				alt = logicalAlt
			}
			newSocket := func() *filteredProbeConn {
				return &filteredProbeConn{
					PacketConn: listenProbeUDP(t, "127.0.0.1:0"), primary: primaryAddr, sent: make(map[netip.AddrPort]bool),
					logicalAlt: logicalAlt, wireAlt: wireAlt,
					allowOtherPort: tc.allowOtherPort, allowOtherIP: tc.allowOtherIP,
					dropAlternate: tc.dropAlternate, changesMapping: tc.changesMapping,
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			mapping, filtering := newSocket(), newSocket()
			if got := nat.ProbeBehavior(ctx, mapping, filtering, primaryAddr, alt, nil); got != tc.want {
				t.Fatalf("probe = %+v, want %+v", got, tc.want)
			}
		})
	}
}
