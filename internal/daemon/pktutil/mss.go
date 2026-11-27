package pktutil

import "encoding/binary"

// ClampTCPMSS lowers an existing MSS option in a SYN or SYN-ACK in place and
// repairs the TCP checksum. The budget uses the inner IP MTU; TCP will account
// for extra IP and TCP options when it segments data.
func ClampTCPMSS(raw []byte, mtu int) bool {
	p, err := Parse(raw)
	if err != nil || p.Proto != ProtoTCP || p.TCPFlags&TCPFlagSYN == 0 {
		return false
	}
	maxMSS := mtu - 40
	if p.Version == 6 {
		maxMSS = mtu - 60
	}
	if maxMSS <= 0 || maxMSS >= 65535 {
		return false
	}

	segment := raw[p.transportOffset : p.transportOffset+p.transportLength]
	options := segment[20 : int(segment[12]>>4)*4]
	for len(options) > 0 {
		switch options[0] {
		case 0: // End of list.
			return false
		case 1: // NOP.
			options = options[1:]
			continue
		}
		if len(options) < 2 || options[1] < 2 || int(options[1]) > len(options) {
			return false
		}
		size := int(options[1])
		if options[0] == 2 && size == 4 {
			if int(binary.BigEndian.Uint16(options[2:4])) <= maxMSS {
				return false
			}
			binary.BigEndian.PutUint16(options[2:4], uint16(maxMSS))
			clear(segment[16:18])
			binary.BigEndian.PutUint16(segment[16:18], pseudoHeaderChecksum(p.SrcIP, p.DstIP, ProtoTCP, segment))
			return true
		}
		options = options[size:]
	}
	return false
}
