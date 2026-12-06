package protocol

import (
	"encoding/binary"
	"net/netip"
)

const (
	// STUNMagicCookie is the fixed RFC 5389 / RFC 8489 STUN magic cookie.
	STUNMagicCookie uint32 = 0x2112A442
	// STUNHeaderSize is the fixed 20-byte STUN message header size.
	STUNHeaderSize = 20

	STUNBindingRequest         uint16 = 0x0001
	STUNBindingSuccessResponse uint16 = 0x0101

	stunAttrMappedAddress    uint16 = 0x0001
	stunAttrXORMappedAddress uint16 = 0x0020

	stunFamilyIPv4 byte = 0x01
	stunFamilyIPv6 byte = 0x02

	stunAttrHeaderSize = 4
	stunIPv4AddrLen    = 8  // Reserved(1) + Family(1) + Port(2) + IPv4(4)
	stunIPv6AddrLen    = 20 // Reserved(1) + Family(1) + Port(2) + IPv6(16)
)

// STUNTransactionID is the 96-bit RFC 5389 / RFC 8489 STUN transaction identifier.
type STUNTransactionID [12]byte

// IsSTUNPacket reports whether pkt is a structurally valid RFC 5389 / RFC 8489
// STUN UDP datagram.
func IsSTUNPacket(pkt []byte) bool {
	if len(pkt) < STUNHeaderSize {
		return false
	}
	if pkt[0]&0xC0 != 0 {
		return false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != STUNMagicCookie {
		return false
	}
	msgLen := binary.BigEndian.Uint16(pkt[2:4])
	if msgLen&3 != 0 {
		return false
	}
	return STUNHeaderSize+int(msgLen) == len(pkt)
}

// EncodeSTUNBindingRequest encodes a 20-byte RFC 5389 Binding Request.
func EncodeSTUNBindingRequest(txID STUNTransactionID) []byte {
	pkt := make([]byte, STUNHeaderSize)
	binary.BigEndian.PutUint16(pkt[0:2], STUNBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], STUNMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt
}

// DecodeSTUNBindingRequest validates pkt as a STUN Binding Request and returns
// its transaction ID.
func DecodeSTUNBindingRequest(pkt []byte) (STUNTransactionID, bool) {
	if !IsSTUNPacket(pkt) || binary.BigEndian.Uint16(pkt[0:2]) != STUNBindingRequest {
		return STUNTransactionID{}, false
	}
	var txID STUNTransactionID
	copy(txID[:], pkt[8:20])
	return txID, true
}

// EncodeSTUNBindingResponse encodes a STUN Binding Success Response containing
// an XOR-MAPPED-ADDRESS attribute for mapped. It returns nil if mapped has an
// invalid or unspecified IP address or port 0.
func EncodeSTUNBindingResponse(txID STUNTransactionID, mapped netip.AddrPort) []byte {
	ip := mapped.Addr().Unmap().WithZone("")
	port := mapped.Port()
	if !ip.IsValid() || ip.IsUnspecified() || port == 0 {
		return nil
	}

	var (
		family  byte
		attrLen int
	)
	if ip.Is4() {
		family = stunFamilyIPv4
		attrLen = stunIPv4AddrLen
	} else {
		family = stunFamilyIPv6
		attrLen = stunIPv6AddrLen
	}

	msgLen := stunAttrHeaderSize + attrLen
	pkt := make([]byte, STUNHeaderSize+msgLen)
	binary.BigEndian.PutUint16(pkt[0:2], STUNBindingSuccessResponse)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(msgLen))
	binary.BigEndian.PutUint32(pkt[4:8], STUNMagicCookie)
	copy(pkt[8:20], txID[:])

	attr := pkt[STUNHeaderSize:]
	binary.BigEndian.PutUint16(attr[0:2], stunAttrXORMappedAddress)
	binary.BigEndian.PutUint16(attr[2:4], uint16(attrLen))
	attr[4] = 0
	attr[5] = family
	binary.BigEndian.PutUint16(attr[6:8], port^uint16(STUNMagicCookie>>16))

	if ip.Is4() {
		addr4 := ip.As4()
		for i := range addr4 {
			attr[8+i] = addr4[i] ^ pkt[4+i]
		}
	} else {
		addr16 := ip.As16()
		for i := range addr16 {
			attr[8+i] = addr16[i] ^ pkt[4+i]
		}
	}
	return pkt
}

// DecodeSTUNBindingResponse validates pkt as a STUN Binding Success Response
// and extracts its transaction ID and mapped address. XOR-MAPPED-ADDRESS is
// preferred over MAPPED-ADDRESS when both are present.
func DecodeSTUNBindingResponse(pkt []byte) (STUNTransactionID, netip.AddrPort, bool) {
	if !IsSTUNPacket(pkt) || binary.BigEndian.Uint16(pkt[0:2]) != STUNBindingSuccessResponse {
		return STUNTransactionID{}, netip.AddrPort{}, false
	}

	var txID STUNTransactionID
	copy(txID[:], pkt[8:20])

	var (
		xorAddr    netip.AddrPort
		hasXOR     bool
		mappedAddr netip.AddrPort
		hasMapped  bool
	)

	off := STUNHeaderSize
	for off < len(pkt) {
		if off+stunAttrHeaderSize > len(pkt) {
			return STUNTransactionID{}, netip.AddrPort{}, false
		}
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		valStart := off + stunAttrHeaderSize
		valEnd := valStart + attrLen
		paddedLen := (attrLen + 3) &^ 3
		if valStart+paddedLen > len(pkt) {
			return STUNTransactionID{}, netip.AddrPort{}, false
		}

		val := pkt[valStart:valEnd]
		switch attrType {
		case stunAttrXORMappedAddress:
			if !hasXOR {
				if addr, ok := parseSTUNAddrAttr(val, pkt[4:20], true); ok {
					xorAddr = addr
					hasXOR = true
				}
			}
		case stunAttrMappedAddress:
			if !hasMapped {
				if addr, ok := parseSTUNAddrAttr(val, nil, false); ok {
					mappedAddr = addr
					hasMapped = true
				}
			}
		}

		off = valStart + paddedLen
	}

	if hasXOR {
		return txID, xorAddr, true
	}
	if hasMapped {
		return txID, mappedAddr, true
	}
	return STUNTransactionID{}, netip.AddrPort{}, false
}

func parseSTUNAddrAttr(val, mask []byte, xor bool) (netip.AddrPort, bool) {
	if len(val) < 4 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(STUNMagicCookie >> 16)
	}
	if port == 0 {
		return netip.AddrPort{}, false
	}

	var ip netip.Addr
	switch val[1] {
	case stunFamilyIPv4:
		if len(val) != stunIPv4AddrLen {
			return netip.AddrPort{}, false
		}
		var b [4]byte
		copy(b[:], val[4:8])
		if xor {
			for i := range b {
				b[i] ^= mask[i]
			}
		}
		ip = netip.AddrFrom4(b)
	case stunFamilyIPv6:
		if len(val) != stunIPv6AddrLen {
			return netip.AddrPort{}, false
		}
		var b [16]byte
		copy(b[:], val[4:20])
		if xor {
			for i := range b {
				b[i] ^= mask[i]
			}
		}
		ip = netip.AddrFrom16(b).Unmap()
	default:
		return netip.AddrPort{}, false
	}

	if !ip.IsValid() || ip.IsUnspecified() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, port), true
}
