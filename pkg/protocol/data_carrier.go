package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const dataFlagIP byte = 1

// MeshDatagramOverhead budgets for the full authenticated hop header even
// before a compact circuit is established, plus the source and return lists.
func MeshDatagramOverhead(hops int) int {
	list := 1 + (1+types.KeySize)*min(max(hops-1, 0), MaxSourceRouteHops)
	return meshForwardHeaderSize + ControlAuthTagSize + 2*list
}

// IPDataFlags is a transport hint. Non-IP payloads in PacketData (including
// exit streams and control proxy traffic) keep their reliable delivery.
func IPDataFlags(p []byte) byte {
	if len(p) >= 20 && p[0]>>4 == 4 && p[0]&15 >= 5 && int(p[0]&15)*4 <= len(p) && int(binary.BigEndian.Uint16(p[2:4])) == len(p) {
		return dataFlagIP
	}
	if len(p) >= 40 && p[0]>>4 == 6 && 40+int(binary.BigEndian.Uint16(p[4:6])) == len(p) {
		return dataFlagIP
	}
	return 0
}

// CarriesIPData classifies a frame for unreliable transport. It does not
// authenticate the envelope; receivers must still run their normal decoders.
func CarriesIPData(pkt []byte) bool {
	kind, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return false
	}
	var start, tag int
	switch kind {
	case PacketData:
		return flags == dataFlagIP && len(pkt) >= DataWireOverhead
	case PacketMeshCircuitData:
		start, tag = MeshCircuitHeaderSize, ControlAuthTagSize
	case PacketMeshBound:
		start = MeshBoundHeaderSize
	case PacketMeshForward, PacketMeshFast:
		start, tag = meshForwardHeaderSize, ControlAuthTagSize
	default:
		return false
	}
	end := len(pkt) - tag
	if end < start+DataWireOverhead {
		return false
	}
	if kind != PacketMeshCircuitData && flags&(MeshFlagSourceRoute|MeshFlagReturnRoute) != 0 {
		keyStart := HeaderMinSize
		if kind != PacketMeshBound {
			keyStart += types.KeySize // previous hop
		}
		src := types.PublicKey(pkt[keyStart : keyStart+types.KeySize])
		dst := types.PublicKey(pkt[keyStart+types.KeySize : keyStart+2*types.KeySize])
		_, _, n, err := decodeMeshRoutes(pkt[start:end], flags&MeshFlagSourceRoute != 0, flags&MeshFlagReturnRoute != 0, src, dst)
		if err != nil || end-start-n < DataWireOverhead {
			return false
		}
		start += n
	}
	inner, hint, _, err := ParseHeader(pkt[start:end])
	return err == nil && inner == PacketData && hint == dataFlagIP
}
