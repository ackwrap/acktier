package pktutil

import "encoding/binary"

func (p ParsedPacket) IsEchoRequest() bool {
	return p.transportLength >= 8 && p.ICMPCode == 0 &&
		((p.Proto == ProtoICMPv4 && p.ICMPType == 8) || (p.Proto == ProtoICMPv6 && p.ICMPType == 128))
}

func (p ParsedPacket) IsEchoReply() bool {
	return p.transportLength >= 8 && p.ICMPCode == 0 &&
		((p.Proto == ProtoICMPv4 && p.ICMPType == 0) || (p.Proto == ProtoICMPv6 && p.ICMPType == 129))
}

// ICMPErrorQuote returns the initiating packet metadata in a supported ICMP
// error. The outer destination must be the sender of the quoted packet; the
// outer source can be an intermediate router.
func (p ParsedPacket) ICMPErrorQuote() (ParsedPacket, bool) {
	switch p.Proto {
	case ProtoICMPv4:
		if !(p.ICMPType == 3 && p.ICMPCode <= 15) && !(p.ICMPType == 11 && p.ICMPCode <= 1) {
			return ParsedPacket{}, false
		}
	case ProtoICMPv6:
		if p.ICMPType != 2 || p.ICMPCode != 0 {
			return ParsedPacket{}, false
		}
	default:
		return ParsedPacket{}, false
	}
	quote, err := parse(p.Payload, true)
	if err != nil || quote.Version != p.Version || quote.SrcIP != p.DstIP {
		return ParsedPacket{}, false
	}
	if quote.Proto != ProtoTCP && quote.Proto != ProtoUDP && quote.Proto != ProtoGRE && !quote.IsEchoRequest() {
		return ParsedPacket{}, false
	}
	return quote, true
}

// BuildPacketTooBig reports the tunnel MTU to the sender of raw. It caps the
// quote so the error itself fits the minimum IPv6 MTU and never needs fragments.
func BuildPacketTooBig(raw []byte, mtu int) []byte {
	p, err := Parse(raw)
	if err != nil || mtu <= 0 || mtu > 65535 {
		return nil
	}
	quoteLen := min(p.transportOffset+p.transportLength, 1232)
	if p.Version == 4 {
		quoteLen = min(quoteLen, 548)
	}
	icmp := make([]byte, 8+quoteLen)
	copy(icmp[8:], raw[:quoteLen])
	if p.Version == 4 {
		icmp[0], icmp[1] = 3, 4
		binary.BigEndian.PutUint16(icmp[6:8], uint16(mtu))
		binary.BigEndian.PutUint16(icmp[2:4], checksum(0, icmp))
	} else {
		icmp[0] = 2
		binary.BigEndian.PutUint32(icmp[4:8], uint32(mtu))
		binary.BigEndian.PutUint16(icmp[2:4], pseudoHeaderChecksum(p.DstIP, p.SrcIP, ProtoICMPv6, icmp))
	}
	proto := ProtoICMPv4
	if p.Version == 6 {
		proto = ProtoICMPv6
	}
	return wrapL3(p.DstIP, p.SrcIP, proto, icmp)
}
