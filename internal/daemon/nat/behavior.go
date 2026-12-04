package nat

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const behaviorProbeWait = 300 * time.Millisecond

type filterObservation uint8

const (
	filterUntested filterObservation = iota
	filterReceived
	filterMissing
)

// ProbeBehavior uses separate fresh sockets. Sending to an alternate opens
// a filtering permission. Conversely, an unsolicited alternate reply can
// create a conntrack entry that changes a subsequent mapping on that socket.
func ProbeBehavior(ctx context.Context, mappingConn, filteringConn net.PacketConn, primary, alternate netip.AddrPort, localIPs []netip.Addr) types.NATReport {
	if !primary.Addr().Is4() || !alternate.Addr().Is4() || primary == alternate {
		return types.NATReport{}
	}
	mainMapping := queryNATBaseline(ctx, mappingConn, primary).Mapped
	if !mainMapping.IsValid() || ctx.Err() != nil {
		return types.NATReport{}
	}

	var portTarget, addressTarget netip.AddrPort
	if primary.Port() != alternate.Port() {
		portTarget = netip.AddrPortFrom(primary.Addr(), alternate.Port())
	}
	if primary.Addr() != alternate.Addr() {
		addressTarget = alternate
	}
	portMapped := queryNATMapping(ctx, mappingConn, portTarget)
	addrMapped := queryNATMapping(ctx, mappingConn, addressTarget)
	var localPort uint16
	if addr, ok := mappingConn.LocalAddr().(*net.UDPAddr); ok {
		localPort = addr.AddrPort().Port()
	}
	mapping := probeMapping(mainMapping, portMapped, addrMapped, localIPs, localPort)
	baseline := queryNATBaseline(ctx, filteringConn, primary)
	var filtering string
	if baseline.Mapped.IsValid() {
		portFilter := testNATFilter(ctx, filteringConn, primary, portTarget, baseline, protocol.NATProbeChangePort)
		addrFilter := testNATFilter(ctx, filteringConn, primary, addressTarget, baseline, protocol.NATProbeChangeAddress)
		filtering = probeFiltering(portFilter, addrFilter, portMapped.IsValid(), addrMapped.IsValid())
	}
	return types.ClassifyNAT(mapping, filtering)
}

func queryNATBaseline(ctx context.Context, conn net.PacketConn, target netip.AddrPort) protocol.NATProbeReply {
	for range 2 {
		reply, _ := queryNATProbe(ctx, conn, target, netip.AddrPort{}, protocol.NATProbeRequest{})
		if reply.Mapped.IsValid() {
			return reply
		}
	}
	return protocol.NATProbeReply{}
}

func testNATFilter(ctx context.Context, conn net.PacketConn, primary, alternate netip.AddrPort, baseline protocol.NATProbeReply, change protocol.NATProbeChange) filterObservation {
	if !alternate.IsValid() {
		return filterUntested
	}
	for range 2 {
		req := protocol.NATProbeRequest{Cookie: baseline.Cookie, Change: change}
		ack, received := queryNATProbe(ctx, conn, primary, alternate, req)
		if ack.Mapped != baseline.Mapped || !ack.AlternateSent {
			return filterUntested
		}
		if received {
			return filterReceived
		}
	}
	return filterMissing
}

func queryNATMapping(ctx context.Context, conn net.PacketConn, target netip.AddrPort) netip.AddrPort {
	if !target.IsValid() {
		return netip.AddrPort{}
	}
	reply, _ := queryNATProbe(ctx, conn, target, netip.AddrPort{}, protocol.NATProbeRequest{})
	return reply.Mapped
}

var sharedIPv4Space = netip.MustParsePrefix("100.64.0.0/10")

func isPublicMapping(mapped netip.AddrPort, localIPs []netip.Addr, localPort uint16) bool {
	ip := mapped.Addr()
	return ip.Is4() && mapped.Port() == localPort && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!sharedIPv4Space.Contains(ip) && slices.ContainsFunc(localIPs, func(local netip.Addr) bool { return local.Unmap() == ip })
}

func probeMapping(mapped, portMapped, addrMapped netip.AddrPort, localIPs []netip.Addr, localPort uint16) string {
	switch {
	case portMapped.IsValid() && mapped != portMapped, addrMapped.IsValid() && mapped != addrMapped:
		return types.NATMappingDependent
	case isPublicMapping(mapped, localIPs, localPort):
		return types.NATMappingPublic
	case portMapped.IsValid() && addrMapped.IsValid():
		return types.NATMappingIndependent
	case portMapped.IsValid():
		return types.NATMappingSameAddress
	case addrMapped.IsValid():
		return types.NATMappingUnchanged
	default:
		return types.NATMappingSingleEndpoint
	}
}

func probeFiltering(port, addr filterObservation, portReachable, addrReachable bool) string {
	switch {
	case port == filterReceived && addr == filterReceived:
		return types.NATFilteringIndependent
	case port == filterReceived && addr == filterMissing && addrReachable:
		return types.NATFilteringAddressRestricted
	case addr == filterReceived:
		return types.NATFilteringOtherAddrAllowed
	case port == filterMissing && portReachable:
		return types.NATFilteringPortRestricted
	case port == filterReceived:
		return types.NATFilteringOtherPortAllowed
	case addr == filterMissing && addrReachable:
		return types.NATFilteringOtherAddrBlocked
	default:
		return ""
	}
}

func queryNATProbe(ctx context.Context, conn net.PacketConn, target, alternate netip.AddrPort, req protocol.NATProbeRequest) (ack protocol.NATProbeReply, alternateReceived bool) {
	if ctx.Err() != nil {
		return ack, false
	}
	deadline := time.Now().Add(behaviorProbeWait)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return ack, false
	}
	rand.Read(req.Token[:])
	if _, err := conn.WriteTo(protocol.EncodeNATProbeRequest(req), net.UDPAddrFromAddrPort(target)); err != nil {
		return ack, false
	}
	var alternateMapping netip.AddrPort
	var buf [128]byte
	for ctx.Err() == nil {
		n, from, err := conn.ReadFrom(buf[:])
		if err != nil {
			break
		}
		source, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		src := netip.AddrPortFrom(source.AddrPort().Addr().Unmap(), uint16(source.Port))
		reply, ok := protocol.DecodeNATProbeReply(buf[:n])
		if !ok || !reply.Mapped.Addr().Is4() || reply.Token != req.Token {
			continue
		}
		switch {
		case src == target && !reply.FromAlternate:
			ack = reply
			if !alternate.IsValid() || !ack.AlternateSent {
				return ack, false
			}
		case src == alternate && reply.FromAlternate:
			alternateMapping = reply.Mapped
		}
		if ack.AlternateSent && alternateMapping == ack.Mapped {
			return ack, true
		}
	}
	return ack, false
}
