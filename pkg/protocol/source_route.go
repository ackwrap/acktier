package protocol

import (
	"errors"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	// MeshFlagSourceRoute marks PacketMeshForward, PacketMeshBound, and PacketMeshFast
	// frames that carry remaining downstream hop/protocol directives right after the fixed header.
	MeshFlagSourceRoute byte = 0x80
	meshHopTTLMask      byte = 0x7F

	MaxSourceRouteHops = 4

	meshHopHasPeerBit byte = 0x80
	meshHopProtoMask  byte = 0x7F
)

var ErrInvalidSourceRoute = errors.New("protocol: invalid mesh source route")

// MeshRouteHop specifies one remaining downstream hop directive in a source-routed mesh frame.
// A zero Peer (or Peer == frame.Target) refers to the final destination on the last hop.
type MeshRouteHop struct {
	Peer  types.PublicKey
	Proto types.TransportProto
}

func encodeMeshProtoCode(proto types.TransportProto) (byte, error) {
	switch proto {
	case "", "auto":
		return 0, nil
	case types.ProtoUDP:
		return 1, nil
	case types.ProtoTCP:
		return 2, nil
	case types.ProtoHY2:
		return 3, nil
	case types.ProtoAnyTLS:
		return 4, nil
	default:
		return 0, ErrInvalidSourceRoute
	}
}

func decodeMeshProtoCode(code byte) (types.TransportProto, error) {
	switch code {
	case 0:
		return "", nil
	case 1:
		return types.ProtoUDP, nil
	case 2:
		return types.ProtoTCP, nil
	case 3:
		return types.ProtoHY2, nil
	case 4:
		return types.ProtoAnyTLS, nil
	default:
		return "", ErrInvalidSourceRoute
	}
}

// MeshSourceRouteWireSize returns the encoded byte length of route (0 when route is empty).
func MeshSourceRouteWireSize(route []MeshRouteHop, target types.PublicKey) (int, error) {
	if len(route) == 0 {
		return 0, nil
	}
	if len(route) > MaxSourceRouteHops {
		return 0, ErrInvalidSourceRoute
	}
	size := 1 // hop count
	for i, h := range route {
		if _, err := encodeMeshProtoCode(h.Proto); err != nil {
			return 0, err
		}
		isFinalTarget := h.Peer.IsZero() || h.Peer == target
		if isFinalTarget {
			if i != len(route)-1 {
				return 0, ErrInvalidSourceRoute
			}
			size++
		} else {
			size += 1 + types.KeySize
		}
	}
	return size, nil
}

func encodeSourceRouteInto(dst []byte, route []MeshRouteHop, target types.PublicKey) (int, error) {
	if len(route) == 0 {
		return 0, nil
	}
	if len(route) > MaxSourceRouteHops {
		return 0, ErrInvalidSourceRoute
	}
	dst[0] = byte(len(route))
	off := 1
	for i, h := range route {
		code, err := encodeMeshProtoCode(h.Proto)
		if err != nil {
			return 0, err
		}
		isFinalTarget := h.Peer.IsZero() || h.Peer == target
		if isFinalTarget {
			if i != len(route)-1 {
				return 0, ErrInvalidSourceRoute
			}
			dst[off] = code
			off++
		} else {
			dst[off] = meshHopHasPeerBit | code
			off++
			copy(dst[off:off+types.KeySize], h.Peer[:])
			off += types.KeySize
		}
	}
	return off, nil
}

func decodeSourceRoute(src []byte, target types.PublicKey) ([]MeshRouteHop, int, error) {
	if len(src) < 2 {
		return nil, 0, ErrShortPacket
	}
	count := int(src[0])
	if count <= 0 || count > MaxSourceRouteHops {
		return nil, 0, ErrInvalidSourceRoute
	}
	off := 1
	out := make([]MeshRouteHop, count)
	for i := range count {
		if off >= len(src) {
			return nil, 0, ErrShortPacket
		}
		desc := src[off]
		off++
		proto, err := decodeMeshProtoCode(desc & meshHopProtoMask)
		if err != nil {
			return nil, 0, err
		}
		var peer types.PublicKey
		if desc&meshHopHasPeerBit != 0 {
			if off+types.KeySize > len(src) {
				return nil, 0, ErrShortPacket
			}
			copy(peer[:], src[off:off+types.KeySize])
			off += types.KeySize
			if peer.IsZero() {
				return nil, 0, ErrInvalidSourceRoute
			}
			if peer == target {
				peer = types.PublicKey{}
			}
		} else if i != count-1 {
			return nil, 0, ErrInvalidSourceRoute
		}
		out[i] = MeshRouteHop{Peer: peer, Proto: proto}
	}
	return out, off, nil
}
