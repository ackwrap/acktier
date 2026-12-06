package relay

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
)

// STUNAlternates are listeners on the same public IP with a different port,
// and on a different public IP, respectively.
type STUNAlternates struct {
	Port, Address net.PacketConn
}

type natProbeKey [32]byte

func newNATProbeKey() (key natProbeKey) {
	rand.Read(key[:])
	return key
}

func (key *natProbeKey) cookie(mapped netip.AddrPort, slot int64) [16]byte {
	var data [14]byte
	ip := mapped.Addr().As4()
	copy(data[:4], ip[:])
	binary.BigEndian.PutUint16(data[4:6], mapped.Port())
	binary.BigEndian.PutUint64(data[6:], uint64(slot))
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(data[:])
	return [16]byte(mac.Sum(nil)[:16])
}

func serveNATProbe(conn net.PacketConn, alternates STUNAlternates, key natProbeKey, pkt []byte, source net.Addr) {
	if protocol.IsSTUNPacket(pkt) {
		txID, ok := protocol.DecodeSTUNBindingRequest(pkt)
		if !ok {
			return
		}
		addr, ok := source.(*net.UDPAddr)
		if !ok || addr == nil {
			return
		}
		mapped := addr.AddrPort()
		ip := mapped.Addr().Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || mapped.Port() == 0 {
			return
		}
		if resp := protocol.EncodeSTUNBindingResponse(txID, netip.AddrPortFrom(ip, mapped.Port())); resp != nil {
			_, _ = conn.WriteTo(resp, source)
		}
		return
	}
	req, ok := protocol.DecodeNATProbeRequest(pkt)
	if !ok {
		return
	}
	addr, ok := source.(*net.UDPAddr)
	if !ok {
		return
	}
	mapped := addr.AddrPort()
	ip := mapped.Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || mapped.Port() == 0 {
		return
	}
	mapped = netip.AddrPortFrom(ip, mapped.Port())
	if !ip.Is4() {
		_, _ = conn.WriteTo(protocol.EncodeNATProbeReply(protocol.NATProbeReply{Token: req.Token, Mapped: mapped}), source)
		return
	}
	slot := time.Now().Unix() / 30
	cookie := key.cookie(mapped, slot)
	reply := protocol.NATProbeReply{Token: req.Token, Cookie: cookie, Mapped: mapped}
	var alternate net.PacketConn
	switch req.Change {
	case protocol.NATProbeChangePort:
		alternate = alternates.Port
	case protocol.NATProbeChangeAddress:
		alternate = alternates.Address
	}
	if alternate != nil {
		// Require proof the caller received our direct reply on this IP:port
		// before emitting any response from a different source.
		previous := key.cookie(mapped, slot-1)
		if hmac.Equal(req.Cookie[:], cookie[:]) || hmac.Equal(req.Cookie[:], previous[:]) {
			alternateReply := protocol.NATProbeReply{Token: req.Token, Mapped: mapped, FromAlternate: true}
			_, err := alternate.WriteTo(protocol.EncodeNATProbeReply(alternateReply), source)
			reply.AlternateSent = err == nil
		}
	}
	_, _ = conn.WriteTo(protocol.EncodeNATProbeReply(reply), source)
}
