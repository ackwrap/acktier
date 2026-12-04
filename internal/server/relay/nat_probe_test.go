package relay

import (
	"net"
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
)

type probeReplyRecorder struct {
	net.PacketConn
	replies []protocol.NATProbeReply
}

func (c *probeReplyRecorder) WriteTo(pkt []byte, _ net.Addr) (int, error) {
	reply, _ := protocol.DecodeNATProbeReply(pkt)
	c.replies = append(c.replies, reply)
	return len(pkt), nil
}

func TestNATAlternateRequiresValidatedSource(t *testing.T) {
	primary, alternate := &probeReplyRecorder{}, &probeReplyRecorder{}
	sources := STUNAlternates{Port: alternate}
	key := newNATProbeKey()
	source := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234"))
	other := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1235"))
	req := protocol.NATProbeRequest{Change: protocol.NATProbeChangePort}

	serveNATProbe(primary, sources, key, protocol.EncodeNATProbeRequest(req), source)
	if len(alternate.replies) != 0 || len(primary.replies) != 1 || primary.replies[0].AlternateSent {
		t.Fatal("unauthenticated request emitted an alternate reply")
	}
	req.Cookie = primary.replies[0].Cookie
	serveNATProbe(primary, sources, key, protocol.EncodeNATProbeRequest(req), other)
	if len(alternate.replies) != 0 || primary.replies[1].AlternateSent {
		t.Fatal("return-path cookie could be reused from a different port")
	}

	serveNATProbe(primary, sources, key, protocol.EncodeNATProbeRequest(req), source)
	if len(alternate.replies) != 1 || !alternate.replies[0].FromAlternate || !primary.replies[2].AlternateSent {
		t.Fatal("valid return-path cookie did not trigger the alternate probe")
	}
}
