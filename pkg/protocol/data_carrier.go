package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	dataFlagIP       byte = 1 << 0
	DataFlagPriority byte = 1 << 1
	dataFlowSlotMask byte = 0x3F // 6 bits -> 0 (unassigned/fast) or 1..63 (bulk flow slot)
	DataFlowSlotMax       = 63

	innerMarkerExitDNS   byte = 0xa1
	innerMarkerCtrlProxy byte = 0xa2
	innerMarkerExitStrm  byte = 0xa3
)

// EncodeDataFlags packs L3 carrier hint, priority bit, and flow slot (0..63) into PacketData's flags byte.
func EncodeDataFlags(isIP, priority bool, flowSlot uint8) byte {
	var f byte
	if isIP {
		f |= dataFlagIP
	}
	if priority {
		f |= DataFlagPriority
	}
	if flowSlot > DataFlowSlotMax {
		flowSlot = uint8(1 + int(flowSlot)%DataFlowSlotMax)
	}
	return f | (flowSlot << 2)
}

// DecodeDataFlags unpacks PacketData's flags byte.
func DecodeDataFlags(flags byte) (isIP, priority bool, flowSlot uint8) {
	return flags&dataFlagIP != 0, flags&DataFlagPriority != 0, (flags >> 2) & dataFlowSlotMask
}

// MeshDatagramOverhead budgets for the full authenticated hop header even
// before a compact circuit is established, plus the source and return lists.
func MeshDatagramOverhead(hops int) int {
	list := 1 + (1+types.KeySize)*min(max(hops-1, 0), MaxSourceRouteHops)
	return meshForwardHeaderSize + ControlAuthTagSize + 2*list
}

// IPDataFlags computes a zero-overhead transport hint for PacketData's header flags byte:
//   - Bit 0 (dataFlagIP): set for valid L3 IPv4/IPv6 packets (unreliable QUIC datagram eligible);
//   - Bit 1 (DataFlagPriority): set for ICMP, DNS/NTP, small interactive UDP, and inner control RPCs;
//   - Bits 2..7 (1..63): canonical bidirectional flow slot so forward and return legs of an
//     application TCP/UDP stream or exitstream share a consistent lane hint without decrypting at relays.
func IPDataFlags(p []byte) byte {
	if len(p) >= 20 && p[0]>>4 == 4 && p[0]&15 >= 5 {
		ihl := int(p[0]&15) * 4
		if ihl <= len(p) && int(binary.BigEndian.Uint16(p[2:4])) == len(p) {
			prio, slot := classifyL4Flow(p[9], p[12:16], p[16:20], p[ihl:], len(p))
			return EncodeDataFlags(true, prio, slot)
		}
	}
	if len(p) >= 40 && p[0]>>4 == 6 && 40+int(binary.BigEndian.Uint16(p[4:6])) == len(p) {
		prio, slot := classifyL4Flow(p[6], p[8:24], p[24:40], p[40:], len(p))
		return EncodeDataFlags(true, prio, slot)
	}
	// Non-IP tunnel payloads keep dataFlagIP == 0 so QUIC/HY2 always uses reliable streams.
	if len(p) >= 24 && p[0] == innerMarkerExitStrm && p[1] == 0x01 {
		kind := p[2]
		switch kind {
		case 1, 2, 4, 6: // KindOpen, KindOpenAck, KindAck, KindRst
			return EncodeDataFlags(false, true, 0)
		case 3, 5: // KindData, KindFin
			streamID := binary.BigEndian.Uint64(p[4:12])
			return EncodeDataFlags(false, false, slotFromHash64(mixFlow64(streamID)))
		}
	}
	if (len(p) >= 10 && p[0] == innerMarkerExitDNS) || (len(p) >= 12 && p[0] == innerMarkerCtrlProxy) {
		return EncodeDataFlags(false, true, 0)
	}
	return 0
}

func classifyL4Flow(proto byte, srcIP, dstIP, l4 []byte, totalLen int) (priority bool, slot uint8) {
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
		return false, symmetricTupleSlot(proto, srcIP, dstIP, srcPort, dstPort)
	case 17: // UDP
		if len(l4) < 8 {
			return false, 0
		}
		srcPort := binary.BigEndian.Uint16(l4[0:2])
		dstPort := binary.BigEndian.Uint16(l4[2:4])
		if srcPort == 53 || dstPort == 53 || srcPort == 123 || dstPort == 123 || totalLen <= 160 {
			return true, 0
		}
		return false, symmetricTupleSlot(proto, srcIP, dstIP, srcPort, dstPort)
	default:
		return false, 0
	}
}

func symmetricTupleSlot(proto byte, ipA, ipB []byte, portA, portB uint16) uint8 {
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
	return slotFromHash64(mixFlow64(h))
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
		_, _, n, err := decodeMeshRoutes(pkt[start:end], flags&MeshFlagSourceRoute != 0, flags&MeshFlagReturnRoute != 0, src, dst)
		if err != nil || end-start-n < HeaderMinSize {
			return 0, 0, 0, false
		}
		start += n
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
	kind, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return false
	}
	if kind == PacketData {
		return flags&dataFlagIP != 0 && len(pkt) >= DataWireOverhead
	}
	inner, hint, innerLen, ok := unwrapMeshInnerHeader(pkt)
	return ok && inner == PacketData && hint&dataFlagIP != 0 && innerLen >= DataWireOverhead
}

// ClassifyWireFrame inspects an outer or mesh-wrapped wire frame in O(1) without
// decryption and returns whether it belongs on the low-latency fast lane (priority)
// or a deterministic bulk flow slot (1..63).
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
