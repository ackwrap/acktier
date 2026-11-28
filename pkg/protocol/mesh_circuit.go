package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	PacketMeshCircuitSetup PacketType = 0x17
	PacketMeshCircuitData  PacketType = 0x18

	meshCircuitPhaseShift = 6
	meshCircuitSetupSize  = HeaderMinSize + 3*types.KeySize + 8 + 2*16
	MeshCircuitHeaderSize = HeaderMinSize + 16
)

// MeshCircuitID is a short-lived, receiver-issued capability for one bound
// path. It does not authenticate the inner bytes; the destination does that.
type MeshCircuitID [16]byte

// MeshCircuitRoute is established by authenticated setup, never by the data frame.
type MeshCircuitRoute struct {
	Source, Target types.PublicKey
	TTL            byte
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
		s.SentAt > 0 && s.Nonce != [16]byte{} && s.Phase <= MeshCircuitReady &&
		(s.Phase == MeshCircuitOpen || s.ID != (MeshCircuitID{}))
}

func EncodeMeshCircuitSetup(s MeshCircuitSetup, next types.PublicKey, sign func(types.PublicKey, []byte) ([ControlAuthTagSize]byte, error)) ([]byte, error) {
	if !s.valid() || sign == nil {
		return nil, ErrControlUnauth
	}
	pkt := make([]byte, meshCircuitSetupSize+ControlAuthTagSize)
	WriteHeader(pkt, PacketMeshCircuitSetup, s.TTL|byte(s.Phase)<<meshCircuitPhaseShift)
	copy(pkt[4:36], s.Sender[:])
	copy(pkt[36:68], s.Source[:])
	copy(pkt[68:100], s.Target[:])
	binary.BigEndian.PutUint64(pkt[100:108], uint64(s.SentAt))
	copy(pkt[108:124], s.Nonce[:])
	copy(pkt[124:140], s.ID[:])
	tag, err := sign(next, pkt[:meshCircuitSetupSize])
	if err != nil {
		return nil, err
	}
	copy(pkt[meshCircuitSetupSize:], tag[:])
	return pkt, nil
}

func DecodeMeshCircuitSetup(pkt []byte, verify func(types.PublicKey, []byte, [ControlAuthTagSize]byte) bool) (MeshCircuitSetup, error) {
	var s MeshCircuitSetup
	pType, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return s, err
	}
	if pType != PacketMeshCircuitSetup || len(pkt) != meshCircuitSetupSize+ControlAuthTagSize {
		return s, ErrShortPacket
	}
	s.Phase = MeshCircuitPhase(flags >> meshCircuitPhaseShift)
	s.TTL = flags & ((1 << meshCircuitPhaseShift) - 1)
	s.Sender = types.PublicKey(pkt[4:36])
	s.Source = types.PublicKey(pkt[36:68])
	s.Target = types.PublicKey(pkt[68:100])
	s.SentAt = int64(binary.BigEndian.Uint64(pkt[100:108]))
	s.Nonce = [16]byte(pkt[108:124])
	s.ID = MeshCircuitID(pkt[124:140])
	tag := [ControlAuthTagSize]byte(pkt[meshCircuitSetupSize:])
	if !s.valid() || verify == nil || !verify(s.Sender, pkt[:meshCircuitSetupSize], tag) {
		return MeshCircuitSetup{}, ErrControlUnauth
	}
	return s, nil
}

func EncodeMeshCircuitDataInto(dst []byte, id MeshCircuitID, inner []byte) ([]byte, error) {
	total := MeshCircuitHeaderSize + len(inner)
	if total > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	WriteHeader(dst, PacketMeshCircuitData, 0)
	copy(dst[HeaderMinSize:MeshCircuitHeaderSize], id[:])
	if len(inner) != 0 && &dst[MeshCircuitHeaderSize] != &inner[0] {
		copy(dst[MeshCircuitHeaderSize:], inner)
	}
	return dst, nil
}

func DecodeMeshCircuitData(pkt []byte) (MeshCircuitID, []byte, error) {
	pType, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return MeshCircuitID{}, nil, err
	}
	if pType != PacketMeshCircuitData || flags != 0 ||
		len(pkt) < MeshCircuitHeaderSize+DataHeaderSize || len(pkt) > MaxFrameSize {
		return MeshCircuitID{}, nil, ErrShortPacket
	}
	id := MeshCircuitID(pkt[HeaderMinSize:MeshCircuitHeaderSize])
	return id, pkt[MeshCircuitHeaderSize:], nil
}
