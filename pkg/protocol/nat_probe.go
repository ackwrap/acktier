package protocol

import (
	"encoding/binary"
	"net/netip"
)

type NATProbeChange byte

const (
	NATProbeDirect NATProbeChange = iota
	NATProbeChangePort
	NATProbeChangeAddress
)

const (
	packetNATProbe      PacketType = 0x07
	PacketNATProbeReply PacketType = 0x08

	natProbeAlternateSent byte = 1
	natProbeFromAlternate byte = 2

	// The IPv4 datagram is larger than both potential replies combined,
	// including the UDP and IP headers.
	natProbeRequestSize = 128
	natProbeReplyBase   = HeaderMinSize + 16 + 16 + 2
)

type NATProbeRequest struct {
	Token  [16]byte
	Cookie [16]byte
	Change NATProbeChange
}

type NATProbeReply struct {
	Token         [16]byte
	Cookie        [16]byte
	Mapped        netip.AddrPort
	AlternateSent bool
	FromAlternate bool
}

func EncodeNATProbeRequest(req NATProbeRequest) []byte {
	pkt := make([]byte, natProbeRequestSize)
	WriteHeader(pkt, packetNATProbe, byte(req.Change))
	copy(pkt[4:20], req.Token[:])
	copy(pkt[20:36], req.Cookie[:])
	return pkt
}

func DecodeNATProbeRequest(pkt []byte) (NATProbeRequest, bool) {
	kind, flags, body, err := ParseHeader(pkt)
	if err != nil || kind != packetNATProbe || len(pkt) != natProbeRequestSize || NATProbeChange(flags) > NATProbeChangeAddress {
		return NATProbeRequest{}, false
	}
	return NATProbeRequest{Token: [16]byte(body[:16]), Cookie: [16]byte(body[16:32]), Change: NATProbeChange(flags)}, true
}

func EncodeNATProbeReply(reply NATProbeReply) []byte {
	ip := reply.Mapped.Addr().Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || reply.Mapped.Port() == 0 {
		return nil
	}
	var flags byte
	if reply.FromAlternate {
		flags = natProbeFromAlternate
	} else if reply.AlternateSent {
		flags = natProbeAlternateSent
	}
	addr := ip.AsSlice()
	pkt := make([]byte, natProbeReplyBase+len(addr))
	WriteHeader(pkt, PacketNATProbeReply, flags)
	copy(pkt[4:20], reply.Token[:])
	copy(pkt[20:36], reply.Cookie[:])
	binary.BigEndian.PutUint16(pkt[36:38], reply.Mapped.Port())
	copy(pkt[38:], addr)
	return pkt
}

func DecodeNATProbeReply(pkt []byte) (NATProbeReply, bool) {
	kind, flags, body, err := ParseHeader(pkt)
	if err != nil || kind != PacketNATProbeReply ||
		(len(pkt) != natProbeReplyBase+4 && len(pkt) != natProbeReplyBase+16) ||
		(flags != 0 && flags != natProbeAlternateSent && flags != natProbeFromAlternate) {
		return NATProbeReply{}, false
	}
	ip, _ := netip.AddrFromSlice(body[34:])
	reply := NATProbeReply{
		Token:         [16]byte(body[:16]),
		Cookie:        [16]byte(body[16:32]),
		Mapped:        netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(body[32:34])),
		AlternateSent: flags == natProbeAlternateSent,
		FromAlternate: flags == natProbeFromAlternate,
	}
	return reply, reply.Mapped.Port() != 0 && !reply.Mapped.Addr().IsUnspecified()
}
