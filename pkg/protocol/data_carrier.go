package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	dataFlagIP       byte = 1 << 0
	DataFlagPriority byte = 1 << 1
	DataFlowSlotMax       = 64

	innerMarkerExitDNS   byte = 0xa1
	innerMarkerCtrlProxy byte = 0xa2
	innerMarkerExitStrm  byte = 0xa3
)

// Priority frames carry no slot. One unused priority/slot combination encodes
// bulk slot 64, leaving the legacy unclassified IP flag (0x01) unchanged.
func EncodeDataFlags(isIP, priority bool, flowSlot uint8) byte {
	var f byte
	if isIP {
		f |= dataFlagIP
	}
	if priority {
		return f | DataFlagPriority
	}
	if flowSlot > DataFlowSlotMax {
		flowSlot = 1 + flowSlot%DataFlowSlotMax
	}
	if flowSlot == DataFlowSlotMax {
		return f | DataFlagPriority | 1<<2
	}
	return f | (flowSlot << 2)
}

// DecodeDataFlags unpacks PacketData's flags byte.
func DecodeDataFlags(flags byte) (isIP, priority bool, flowSlot uint8) {
	if flags&^dataFlagIP == DataFlagPriority|1<<2 {
		return flags&dataFlagIP != 0, false, DataFlowSlotMax
	}
	return flags&dataFlagIP != 0, flags&DataFlagPriority != 0, flags >> 2
}

// MeshDatagramOverhead budgets for the full authenticated hop header even
// before a compact circuit is established, plus the source and return lists.
func MeshDatagramOverhead(hops int) int {
	list := 1 + (1+types.KeySize)*min(max(hops-1, 0), MaxSourceRouteHops)
	return meshForwardHeaderSize + ControlAuthTagSize + 2*list
}

// IPDataFlags classifies a payload when no peer-specific state is available.
func IPDataFlags(p []byte) byte {
	return classifyData(p, nil, 0, 0)
}

func classifyData(p []byte, hints *FlowHints, preferred uint8, sec int64) byte {
	if len(p) >= 20 && p[0]>>4 == 4 && p[0]&15 >= 5 {
		ihl := int(p[0]&15) * 4
		if ihl <= len(p) && int(binary.BigEndian.Uint16(p[2:4])) == len(p) {
			if binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
				return dataFlagIP // fragments need not contain a transport header
			}
			return classifyIPFlow(p[9], p[12:16], p[16:20], p[ihl:], len(p), hints, preferred, sec)
		}
	}
	if len(p) >= 40 && p[0]>>4 == 6 && 40+int(binary.BigEndian.Uint16(p[4:6])) == len(p) {
		nextHdr, l4, ok := skipIPv6ExtensionHeaders(p[6], p[40:])
		if !ok {
			return EncodeDataFlags(true, false, 0)
		}
		return classifyIPFlow(nextHdr, p[8:24], p[24:40], l4, len(p), hints, preferred, sec)
	}
	// Non-IP tunnel payloads keep dataFlagIP == 0 so QUIC/HY2 always uses reliable streams.
	if len(p) >= 24 && p[0] == innerMarkerExitStrm && p[1] == 0x01 {
		if p[2] >= 1 && p[2] <= 6 {
			streamID := binary.BigEndian.Uint64(p[4:12])
			return EncodeDataFlags(false, false, hints.slot(max(mixFlow64(streamID), 1), preferred, sec, p[2] == 1, p[2] == 5 || p[2] == 6))
		}
	}
	if (len(p) >= 10 && p[0] == innerMarkerExitDNS) || (len(p) >= 12 && p[0] == innerMarkerCtrlProxy) {
		return EncodeDataFlags(false, true, 0)
	}
	return 0
}

func skipIPv6ExtensionHeaders(nextHdr byte, l4 []byte) (byte, []byte, bool) {
	const maxExt = 4
	for range maxExt {
		switch nextHdr {
		case 0, 60: // Hop-by-Hop, Destination Options
			if len(l4) < 8 {
				return 0, nil, false
			}
			hdrLen := (int(l4[1]) + 1) * 8
			if len(l4) < hdrLen {
				return 0, nil, false
			}
			nextHdr = l4[0]
			l4 = l4[hdrLen:]
		case 43: // Routing Header (only benign 0-segments-left)
			if len(l4) < 8 || l4[3] != 0 {
				return 0, nil, false
			}
			hdrLen := (int(l4[1]) + 1) * 8
			if len(l4) < hdrLen {
				return 0, nil, false
			}
			nextHdr = l4[0]
			l4 = l4[hdrLen:]
		case 44: // Fragment Header (8 bytes; only offset == 0 carries L4 header)
			if len(l4) < 8 || binary.BigEndian.Uint16(l4[2:4])&0xfff8 != 0 {
				return 0, nil, false
			}
			nextHdr = l4[0]
			l4 = l4[8:]
		default:
			return nextHdr, l4, true
		}
	}
	return nextHdr, l4, true
}

func classifyL4Flow(proto byte, srcIP, dstIP, l4 []byte, totalLen int) (priority bool, key uint64) {
	switch proto {
	case 1, 58: // ICMPv4, ICMPv6 (Echo ping, PMTUD PTB, etc.)
		return true, 0
	case 6: // TCP
		if len(l4) < 20 {
			return false, 0
		}
		srcPort := binary.BigEndian.Uint16(l4[0:2])
		dstPort := binary.BigEndian.Uint16(l4[2:4])
		if srcPort == 53 || dstPort == 53 {
			return true, 0
		}
		return false, symmetricTupleHash(proto, srcIP, dstIP, srcPort, dstPort)
	case 17: // UDP
		if len(l4) < 8 {
			return false, 0
		}
		srcPort := binary.BigEndian.Uint16(l4[0:2])
		dstPort := binary.BigEndian.Uint16(l4[2:4])
		if srcPort == 53 || dstPort == 53 || srcPort == 123 || dstPort == 123 || totalLen <= 160 {
			return true, 0
		}
		return false, symmetricTupleHash(proto, srcIP, dstIP, srcPort, dstPort)
	default:
		return false, 0
	}
}

func classifyIPFlow(proto byte, src, dst, l4 []byte, size int, h *FlowHints, preferred uint8, sec int64) byte {
	prio, key := classifyL4Flow(proto, src, dst, l4, size)
	var opening, closing bool
	if proto == 6 && len(l4) >= 20 {
		opening = l4[13]&0x12 == 0x02 // initial SYN
		closing = l4[13]&0x05 != 0    // FIN or RST
	}
	return EncodeDataFlags(true, prio, h.slot(key, preferred, sec, opening, closing))
}

func symmetricTupleHash(proto byte, ipA, ipB []byte, portA, portB uint16) uint64 {
	swap := false
	for i := 0; i < len(ipA) && i < len(ipB); i++ {
		if ipA[i] != ipB[i] {
			swap = ipA[i] > ipB[i]
			break
		}
	}
	if !swap && portA > portB {
		equal := true
		for i := 0; i < len(ipA) && i < len(ipB); i++ {
			if ipA[i] != ipB[i] {
				equal = false
				break
			}
		}
		if equal {
			swap = true
		}
	}
	if swap {
		ipA, ipB = ipB, ipA
		portA, portB = portB, portA
	}
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64) ^ uint64(proto)
	h *= prime64
	for _, b := range ipA {
		h = (h ^ uint64(b)) * prime64
	}
	for _, b := range ipB {
		h = (h ^ uint64(b)) * prime64
	}
	h = (h ^ uint64(portA>>8)) * prime64
	h = (h ^ uint64(portA&0xff)) * prime64
	h = (h ^ uint64(portB>>8)) * prime64
	h = (h ^ uint64(portB&0xff)) * prime64
	return max(mixFlow64(h), 1)
}

func mixFlow64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func slotFromHash64(h uint64) uint8 {
	return uint8(1 + h%DataFlowSlotMax)
}

func unwrapMeshInnerHeader(pkt []byte) (PacketType, byte, int, bool) {
	kind, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return 0, 0, 0, false
	}
	var start, tag int
	switch kind {
	case PacketMeshCircuitData:
		start, tag = MeshCircuitHeaderSize, ControlAuthTagSize
	case PacketMeshBound:
		start = MeshBoundHeaderSize
	case PacketMeshForward, PacketMeshFast:
		start, tag = meshForwardHeaderSize, ControlAuthTagSize
	default:
		return 0, 0, 0, false
	}
	end := len(pkt) - tag
	if end < start+HeaderMinSize {
		return 0, 0, 0, false
	}
	if kind != PacketMeshCircuitData && flags&(MeshFlagSourceRoute|MeshFlagReturnRoute) != 0 {
		keyStart := HeaderMinSize
		if kind != PacketMeshBound {
			keyStart += types.KeySize // previous hop
		}
		if end < keyStart+2*types.KeySize {
			return 0, 0, 0, false
		}
		src := types.PublicKey(pkt[keyStart : keyStart+types.KeySize])
		dst := types.PublicKey(pkt[keyStart+types.KeySize : keyStart+2*types.KeySize])
		for _, r := range [...]struct {
			flag   byte
			target types.PublicKey
		}{{MeshFlagSourceRoute, dst}, {MeshFlagReturnRoute, src}} {
			if flags&r.flag == 0 {
				continue
			}
			_, n, err := parseSourceRoute(pkt[start:end], r.target, false)
			if err != nil || end-start-n < HeaderMinSize {
				return 0, 0, 0, false
			}
			start += n
		}
	}
	inner, hint, _, err := ParseHeader(pkt[start:end])
	if err != nil {
		return 0, 0, 0, false
	}
	return inner, hint, end - start, true
}

// CarriesIPData classifies a frame for unreliable transport. It does not
// authenticate the envelope; receivers must still run their normal decoders.
func CarriesIPData(pkt []byte) bool {
	return datagramEligible(pkt, true)
}

// LegacyDatagramEligible reports whether a peer predating flow hints accepts
// this exact wire frame as a datagram. Never rewrite a signed mesh envelope.
func LegacyDatagramEligible(pkt []byte) bool {
	return datagramEligible(pkt, false)
}

func datagramEligible(pkt []byte, flowHints bool) bool {
	kind, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return false
	}
	size := len(pkt)
	if kind != PacketData {
		var ok bool
		kind, flags, size, ok = unwrapMeshInnerHeader(pkt)
		if !ok {
			return false
		}
	}
	return kind == PacketData && size >= DataWireOverhead &&
		(flags == dataFlagIP || flowHints && flags&dataFlagIP != 0)
}

// ClassifyWireFrame inspects an outer or mesh-wrapped wire frame in O(1) without
// decryption and returns whether it belongs on the low-latency fast lane (priority)
// or an opaque bulk flow slot (1..64).
func ClassifyWireFrame(pkt []byte) (priority bool, flowSlot uint8) {
	kind, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return false, 0
	}
	switch kind {
	case PacketData:
		_, prio, slot := DecodeDataFlags(flags)
		return prio, slot
	case PacketMeshCircuitData, PacketMeshBound, PacketMeshForward, PacketMeshFast:
		inner, hint, _, ok := unwrapMeshInnerHeader(pkt)
		if !ok {
			return false, 0
		}
		if inner == PacketData {
			_, prio, slot := DecodeDataFlags(hint)
			return prio, slot
		}
		return true, 0
	default:
		// Control, handshake, Ping/Pong, MeshBind, CircuitSetup, PathLoad, etc.
		return true, 0
	}
}
