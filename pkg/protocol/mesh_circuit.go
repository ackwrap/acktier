package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	PacketMeshCircuitSetup PacketType = 0x17
	PacketMeshCircuitData  PacketType = 0x18

	MeshCircuitAuthHop  byte = 0
	MeshCircuitAuthGMAC byte = 1

	meshCircuitPhaseShift            = 6
	meshCircuitFlagSourceRoute       = byte(1 << 5)
	meshCircuitFlagReturnRoute       = byte(1 << 4)
	meshCircuitTTLMask               = byte((1 << 4) - 1)
	meshCircuitRouteFlagStrictReturn = byte(1 << 0)
	meshCircuitSetupSize             = HeaderMinSize + 3*types.KeySize + 8 + 2*16 + 1
	MeshCircuitHeaderSize            = HeaderMinSize + 16 + 8 + 8 // Header(4) + CircuitID(16) + SentAt(8) + Sequence(8)
)

// MeshCircuitDataFrame holds a decoded, unverified per-hop authenticated
// circuit data frame. Callers MUST verify Tag over Signed and check Sequence
// against a per-hop replay window before forwarding or delivering Inner.
type MeshCircuitDataFrame struct {
	ID       MeshCircuitID
	Flags    byte
	SentAt   int64
	Sequence uint64
	Inner    []byte
	Tag      [ControlAuthTagSize]byte
	Signed   []byte
}

// MeshCircuitID is a short-lived, receiver-issued capability for one bound
// path. It does not authenticate the inner bytes; the destination does that.
type MeshCircuitID [16]byte

// MeshCircuitRoute is established by authenticated setup, never by the data frame.
// Fixed-size Hops keeps MeshCircuitRoute comparable so it can serve directly in map keys.
type MeshCircuitRoute struct {
	Source, Target types.PublicKey
	TTL            byte
	StrictReturn   bool
	HopCount       uint8
	Hops           [MaxSourceRouteHops]MeshRouteHop
	ReturnCount    uint8
	ReturnHops     [MaxSourceRouteHops]MeshRouteHop
}

func NewMeshCircuitRoute(source, target types.PublicKey, ttl byte, route []MeshRouteHop, ret ...MeshRouteHop) MeshCircuitRoute {
	out := MeshCircuitRoute{Source: source, Target: target, TTL: ttl}
	n := min(len(route), MaxSourceRouteHops)
	out.HopCount = uint8(n)
	for i := range n {
		h := route[i]
		if h.Peer == target {
			h.Peer = types.PublicKey{}
		}
		if h.Proto == "auto" {
			h.Proto = ""
		}
		out.Hops[i] = h
	}
	rn := min(len(ret), MaxSourceRouteHops)
	out.ReturnCount = uint8(rn)
	for i := range rn {
		h := ret[i]
		if h.Peer == source {
			h.Peer = types.PublicKey{}
		}
		if h.Proto == "auto" {
			h.Proto = ""
		}
		out.ReturnHops[i] = h
	}
	return out
}

func (r MeshCircuitRoute) SourceRoute() []MeshRouteHop {
	if r.HopCount == 0 || int(r.HopCount) > len(r.Hops) {
		return nil
	}
	out := make([]MeshRouteHop, r.HopCount)
	copy(out, r.Hops[:r.HopCount])
	return out
}

func (r MeshCircuitRoute) ReturnRoute() []MeshRouteHop {
	if r.ReturnCount == 0 || int(r.ReturnCount) > len(r.ReturnHops) {
		return nil
	}
	out := make([]MeshRouteHop, r.ReturnCount)
	copy(out, r.ReturnHops[:r.ReturnCount])
	return out
}

type MeshCircuitPhase byte

const (
	MeshCircuitOpen MeshCircuitPhase = iota
	MeshCircuitChallenge
	MeshCircuitConfirm
	MeshCircuitReady
)

// MeshCircuitSetup establishes a forwarding binding on one hop. Renewing an
// active ID needs only Open and Ready. A new ID must be echoed in a signed Confirm.
type MeshCircuitSetup struct {
	MeshCircuitRoute
	Phase  MeshCircuitPhase
	Sender types.PublicKey
	SentAt int64
	Nonce  [16]byte
	ID     MeshCircuitID
}

func (s MeshCircuitSetup) valid() bool {
	return !s.Sender.IsZero() && !s.Source.IsZero() && !s.Target.IsZero() &&
		s.Source != s.Target && s.TTL > 0 && s.TTL <= DefaultHopTTL &&
		int(s.HopCount) <= MaxSourceRouteHops && int(s.ReturnCount) <= MaxSourceRouteHops &&
		s.SentAt > 0 && s.Nonce != [16]byte{} && s.Phase <= MeshCircuitReady &&
		(s.Phase == MeshCircuitOpen || s.ID != (MeshCircuitID{}))
}

func EncodeMeshCircuitSetup(s MeshCircuitSetup, next types.PublicKey, sign func(types.PublicKey, []byte) ([ControlAuthTagSize]byte, error)) ([]byte, error) {
	if !s.valid() || sign == nil {
		return nil, ErrControlUnauth
	}
	route := s.SourceRoute()
	ret := s.ReturnRoute()
	routeLen, retLen, err := meshRoutesWireSize(route, ret, s.Source, s.Target)
	if err != nil {
		return nil, err
	}
	extLen := routeLen + retLen
	bodyLen := meshCircuitSetupSize + extLen
	pkt := make([]byte, bodyLen+ControlAuthTagSize)
	flags := (s.TTL & meshCircuitTTLMask) | byte(s.Phase)<<meshCircuitPhaseShift
	if routeLen > 0 {
		flags |= meshCircuitFlagSourceRoute
	}
	if retLen > 0 {
		flags |= meshCircuitFlagReturnRoute
	}
	WriteHeader(pkt, PacketMeshCircuitSetup, flags)
	copy(pkt[4:36], s.Sender[:])
	copy(pkt[36:68], s.Source[:])
	copy(pkt[68:100], s.Target[:])
	binary.BigEndian.PutUint64(pkt[100:108], uint64(s.SentAt))
	copy(pkt[108:124], s.Nonce[:])
	copy(pkt[124:140], s.ID[:])
	var routeFlags byte
	if s.StrictReturn {
		routeFlags |= meshCircuitRouteFlagStrictReturn
	}
	pkt[140] = routeFlags
	if extLen > 0 {
		if _, err := encodeMeshRoutesInto(pkt[meshCircuitSetupSize:bodyLen], route, ret, s.Source, s.Target); err != nil {
			return nil, err
		}
	}
	tag, err := sign(next, pkt[:bodyLen])
	if err != nil {
		return nil, err
	}
	copy(pkt[bodyLen:], tag[:])
	return pkt, nil
}

func DecodeMeshCircuitSetup(pkt []byte, verify func(types.PublicKey, []byte, [ControlAuthTagSize]byte) bool) (MeshCircuitSetup, error) {
	var s MeshCircuitSetup
	pType, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return s, err
	}
	hasRoute := (flags & meshCircuitFlagSourceRoute) != 0
	hasReturn := (flags & meshCircuitFlagReturnRoute) != 0
	if pType != PacketMeshCircuitSetup || len(pkt) > MaxFrameSize {
		return s, ErrShortPacket
	}
	if !hasRoute && !hasReturn && len(pkt) != meshCircuitSetupSize+ControlAuthTagSize {
		return s, ErrShortPacket
	}
	if (hasRoute || hasReturn) && len(pkt) < meshCircuitSetupSize+2+ControlAuthTagSize {
		return s, ErrShortPacket
	}
	bodyLen := len(pkt) - ControlAuthTagSize
	s.Phase = MeshCircuitPhase(flags >> meshCircuitPhaseShift)
	s.TTL = flags & meshCircuitTTLMask
	s.Sender = types.PublicKey(pkt[4:36])
	s.Source = types.PublicKey(pkt[36:68])
	s.Target = types.PublicKey(pkt[68:100])
	s.SentAt = int64(binary.BigEndian.Uint64(pkt[100:108]))
	s.Nonce = [16]byte(pkt[108:124])
	s.ID = MeshCircuitID(pkt[124:140])
	routeFlags := pkt[140]
	if routeFlags&^meshCircuitRouteFlagStrictReturn != 0 {
		return MeshCircuitSetup{}, ErrInvalidSourceRoute
	}
	s.StrictReturn = routeFlags&meshCircuitRouteFlagStrictReturn != 0
	tag := [ControlAuthTagSize]byte(pkt[bodyLen:])
	if !s.valid() || verify == nil || !verify(s.Sender, pkt[:bodyLen], tag) {
		return MeshCircuitSetup{}, ErrControlUnauth
	}
	if hasRoute || hasReturn {
		route, ret, n, decErr := decodeMeshRoutes(pkt[meshCircuitSetupSize:bodyLen], hasRoute, hasReturn, s.Source, s.Target)
		if decErr != nil || meshCircuitSetupSize+n != bodyLen {
			return MeshCircuitSetup{}, ErrShortPacket
		}
		strict := s.StrictReturn
		s.MeshCircuitRoute = NewMeshCircuitRoute(s.Source, s.Target, s.TTL, route, ret...)
		s.StrictReturn = strict
	}
	return s, nil
}

func prepareMeshCircuitDataInto(dst []byte, flags byte, id MeshCircuitID, sentAt int64, seq uint64, inner []byte) ([]byte, int, error) {
	signedLen := MeshCircuitHeaderSize + len(inner)
	total := signedLen + ControlAuthTagSize
	if total > MaxFrameSize {
		return nil, 0, ErrFrameTooLarge
	}
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	WriteHeader(dst, PacketMeshCircuitData, flags)
	copy(dst[HeaderMinSize:HeaderMinSize+16], id[:])
	binary.BigEndian.PutUint64(dst[HeaderMinSize+16:HeaderMinSize+24], uint64(sentAt))
	binary.BigEndian.PutUint64(dst[HeaderMinSize+24:MeshCircuitHeaderSize], seq)
	if len(inner) != 0 && &dst[MeshCircuitHeaderSize] != &inner[0] {
		copy(dst[MeshCircuitHeaderSize:signedLen], inner)
	}
	return dst, signedLen, nil
}

func EncodeMeshCircuitDataInto(
	dst []byte, id MeshCircuitID, sentAt int64, seq uint64, inner []byte,
	next types.PublicKey, sign func(types.PublicKey, []byte) ([ControlAuthTagSize]byte, error),
) ([]byte, error) {
	if sign == nil || seq == 0 {
		return nil, ErrControlUnauth
	}
	dst, signedLen, err := prepareMeshCircuitDataInto(dst, MeshCircuitAuthHop, id, sentAt, seq, inner)
	if err != nil {
		return nil, err
	}
	tag, err := sign(next, dst[:signedLen])
	if err != nil {
		return nil, err
	}
	copy(dst[signedLen:], tag[:])
	return dst, nil
}

func EncodeMeshCircuitDataGMACInto(
	dst []byte, id MeshCircuitID, sentAt int64, seq uint64, inner []byte,
	next types.PublicKey, sign func(types.PublicKey, int64, uint64, []byte) ([ControlAuthTagSize]byte, error),
) ([]byte, error) {
	if sign == nil || seq == 0 {
		return nil, ErrControlUnauth
	}
	dst, signedLen, err := prepareMeshCircuitDataInto(dst, MeshCircuitAuthGMAC, id, sentAt, seq, inner)
	if err != nil {
		return nil, err
	}
	tag, err := sign(next, sentAt, seq, dst[:signedLen])
	if err != nil {
		return nil, err
	}
	copy(dst[signedLen:], tag[:])
	return dst, nil
}

func DecodeMeshCircuitData(pkt []byte) (MeshCircuitDataFrame, error) {
	pType, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return MeshCircuitDataFrame{}, err
	}
	if pType != PacketMeshCircuitData || (flags != MeshCircuitAuthHop && flags != MeshCircuitAuthGMAC) ||
		len(pkt) < MeshCircuitHeaderSize+DataHeaderSize+ControlAuthTagSize || len(pkt) > MaxFrameSize {
		return MeshCircuitDataFrame{}, ErrShortPacket
	}
	signedLen := len(pkt) - ControlAuthTagSize
	return MeshCircuitDataFrame{
		ID:       MeshCircuitID(pkt[HeaderMinSize : HeaderMinSize+16]),
		Flags:    flags,
		SentAt:   int64(binary.BigEndian.Uint64(pkt[HeaderMinSize+16 : HeaderMinSize+24])),
		Sequence: binary.BigEndian.Uint64(pkt[HeaderMinSize+24 : MeshCircuitHeaderSize]),
		Inner:    pkt[MeshCircuitHeaderSize:signedLen],
		Tag:      [ControlAuthTagSize]byte(pkt[signedLen:]),
		Signed:   pkt[:signedLen],
	}, nil
}
