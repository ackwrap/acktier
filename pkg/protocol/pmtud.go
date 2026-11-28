package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	PacketMTUProbe    PacketType = 0x19 // Padded authenticated Path MTU Discovery probe.
	PacketMTUProbeAck PacketType = 0x1A // Compact authenticated Path MTU Discovery acknowledgement.

	mtuProbeBaseBodySize = HeaderMinSize + types.KeySize + 8 + 2 + 8 // 54 bytes
	// DataWireOverhead matches DataHeaderSize(20) + AES-GCM tag(16) so a padded
	// PacketMTUProbe for targetMTU has the exact same outer UDP size as a
	// targetMTU-byte inner IP packet wrapped in PacketData.
	DataWireOverhead = DataHeaderSize + 16
)

// MTUProbe carries an authenticated PMTUD probe or acknowledgement.
type MTUProbe struct {
	Sender    types.PublicKey
	ProbeID   uint64
	TargetMTU uint16
	SentAt    int64
}

// EncodeMTUProbe encodes a padded authenticated PMTUD probe whose total wire
// length equals targetMTU + DataWireOverhead.
func EncodeMTUProbe(probe MTUProbe, next types.PublicKey, sign func(next types.PublicKey, body []byte) ([ControlAuthTagSize]byte, error)) ([]byte, error) {
	if sign == nil || probe.Sender.IsZero() || probe.ProbeID == 0 {
		return nil, ErrControlUnauth
	}
	totalLen := int(probe.TargetMTU) + DataWireOverhead
	minLen := mtuProbeBaseBodySize + ControlAuthTagSize
	if totalLen < minLen || totalLen > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	bodyLen := totalLen - ControlAuthTagSize
	out := make([]byte, totalLen)
	WriteHeader(out, PacketMTUProbe, 0)
	copy(out[4:36], probe.Sender[:])
	binary.BigEndian.PutUint64(out[36:44], probe.ProbeID)
	binary.BigEndian.PutUint16(out[44:46], probe.TargetMTU)
	binary.BigEndian.PutUint64(out[46:54], uint64(probe.SentAt))
	tag, err := sign(next, out[:bodyLen])
	if err != nil {
		return nil, err
	}
	copy(out[bodyLen:], tag[:])
	return out, nil
}

// DecodeMTUProbeWithVerifier verifies and decodes a padded PacketMTUProbe.
func DecodeMTUProbeWithVerifier(pkt []byte, verify func(sender types.PublicKey, body []byte, tag [ControlAuthTagSize]byte) bool) (MTUProbe, error) {
	var probe MTUProbe
	pType, _, _, err := ParseHeader(pkt)
	if err != nil {
		return probe, err
	}
	if pType != PacketMTUProbe || len(pkt) < mtuProbeBaseBodySize+ControlAuthTagSize || len(pkt) > MaxFrameSize {
		return probe, ErrShortPacket
	}
	copy(probe.Sender[:], pkt[4:36])
	probe.ProbeID = binary.BigEndian.Uint64(pkt[36:44])
	probe.TargetMTU = binary.BigEndian.Uint16(pkt[44:46])
	probe.SentAt = int64(binary.BigEndian.Uint64(pkt[46:54]))
	if probe.Sender.IsZero() || probe.ProbeID == 0 || len(pkt) != int(probe.TargetMTU)+DataWireOverhead {
		return probe, ErrControlUnauth
	}
	bodyLen := len(pkt) - ControlAuthTagSize
	tag := [ControlAuthTagSize]byte(pkt[bodyLen:])
	if verify == nil || !verify(probe.Sender, pkt[:bodyLen], tag) {
		return probe, ErrControlUnauth
	}
	return probe, nil
}

// EncodeMTUProbeAck encodes a compact (70-byte) authenticated PMTUD acknowledgement.
func EncodeMTUProbeAck(ack MTUProbe, next types.PublicKey, sign func(next types.PublicKey, body []byte) ([ControlAuthTagSize]byte, error)) ([]byte, error) {
	if sign == nil || ack.Sender.IsZero() || ack.ProbeID == 0 {
		return nil, ErrControlUnauth
	}
	out := make([]byte, mtuProbeBaseBodySize+ControlAuthTagSize)
	WriteHeader(out, PacketMTUProbeAck, 0)
	copy(out[4:36], ack.Sender[:])
	binary.BigEndian.PutUint64(out[36:44], ack.ProbeID)
	binary.BigEndian.PutUint16(out[44:46], ack.TargetMTU)
	binary.BigEndian.PutUint64(out[46:54], uint64(ack.SentAt))
	tag, err := sign(next, out[:mtuProbeBaseBodySize])
	if err != nil {
		return nil, err
	}
	copy(out[mtuProbeBaseBodySize:], tag[:])
	return out, nil
}

// DecodeMTUProbeAckWithVerifier verifies and decodes a PacketMTUProbeAck.
func DecodeMTUProbeAckWithVerifier(pkt []byte, verify func(sender types.PublicKey, body []byte, tag [ControlAuthTagSize]byte) bool) (MTUProbe, error) {
	var ack MTUProbe
	pType, _, _, err := ParseHeader(pkt)
	if err != nil {
		return ack, err
	}
	if pType != PacketMTUProbeAck || len(pkt) != mtuProbeBaseBodySize+ControlAuthTagSize {
		return ack, ErrShortPacket
	}
	copy(ack.Sender[:], pkt[4:36])
	ack.ProbeID = binary.BigEndian.Uint64(pkt[36:44])
	ack.TargetMTU = binary.BigEndian.Uint16(pkt[44:46])
	ack.SentAt = int64(binary.BigEndian.Uint64(pkt[46:54]))
	if ack.Sender.IsZero() || ack.ProbeID == 0 {
		return ack, ErrControlUnauth
	}
	tag := [ControlAuthTagSize]byte(pkt[mtuProbeBaseBodySize:])
	if verify == nil || !verify(ack.Sender, pkt[:mtuProbeBaseBodySize], tag) {
		return ack, ErrControlUnauth
	}
	return ack, nil
}
