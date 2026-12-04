package protocol

import (
	"encoding/binary"

	"github.com/ackwrap/acktier/pkg/types"
)

const (
	PacketPathLoad    PacketType = 0x1B
	PathLoadFrames               = 16
	PathLoadFrameSize            = 1200
)

// PathLoadFrame is one datagram-sized frame in a fixed, authenticated burst.
// It is handled only on direct paths and never generates a per-frame reply.
type PathLoadFrame struct {
	Sender types.PublicKey
	ID     uint64
	SentAt int64
	Index  uint8
}

func EncodePathLoadFrame(frame PathLoadFrame, target types.PublicKey, sign func(types.PublicKey, []byte) ([ControlAuthTagSize]byte, error)) ([]byte, error) {
	out := make([]byte, PathLoadFrameSize)
	WriteHeader(out, PacketPathLoad, FlagControlAuth)
	copy(out[4:36], frame.Sender[:])
	binary.BigEndian.PutUint64(out[36:44], frame.ID)
	binary.BigEndian.PutUint64(out[44:52], uint64(frame.SentAt))
	out[52] = frame.Index
	bodyEnd := len(out) - ControlAuthTagSize
	tag, err := sign(target, out[:bodyEnd])
	if err != nil {
		return nil, err
	}
	copy(out[bodyEnd:], tag[:])
	return out, nil
}

func DecodePathLoadFrame(pkt []byte, verify func(types.PublicKey, []byte, [ControlAuthTagSize]byte) bool) (PathLoadFrame, bool) {
	kind, flags, _, err := ParseHeader(pkt)
	if err != nil || kind != PacketPathLoad || flags != FlagControlAuth || len(pkt) != PathLoadFrameSize {
		return PathLoadFrame{}, false
	}
	var frame PathLoadFrame
	copy(frame.Sender[:], pkt[4:36])
	frame.ID = binary.BigEndian.Uint64(pkt[36:44])
	frame.SentAt = int64(binary.BigEndian.Uint64(pkt[44:52]))
	frame.Index = pkt[52]
	bodyEnd := len(pkt) - ControlAuthTagSize
	ok := frame.ID != 0 && !frame.Sender.IsZero() && frame.Index < PathLoadFrames &&
		verify(frame.Sender, pkt[:bodyEnd], [ControlAuthTagSize]byte(pkt[bodyEnd:]))
	return frame, ok
}
