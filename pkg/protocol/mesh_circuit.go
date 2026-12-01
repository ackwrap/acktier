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

	meshCircuitPhaseShift = 6
	meshCircuitSetupSize  = HeaderMinSize + 3*types.KeySize + 8 + 2*16
	MeshCircuitHeaderSize = HeaderMinSize + 16 + 8 + 8 // Header(4) + CircuitID(16) + SentAt(8) + Sequence(8)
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
