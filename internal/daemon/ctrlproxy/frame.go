package ctrlproxy

import "encoding/binary"

const (
	// Marker is not a valid IP version nibble (0x4x / 0x6x) and is distinct from
	// dns.exitDNSMarker (0xa1), reserved inside AEAD-encrypted PacketData.
	Marker     byte = 0xa2
	Version    byte = 0x01
	HeaderSize      = 22 // Marker(1) + Version(1) + Kind(1) + Flags(1) + StreamID(8) + Seq(4) + Ack(4) + Window(2)
	MaxPayload      = 1100
)

const (
	KindSYN    byte = 1
	KindSYNACK byte = 2
	KindDATA   byte = 3
	KindACK    byte = 4
	KindFIN    byte = 5
	KindRST    byte = 6
	KindBusy   byte = 7 // SYN refused at capacity. Payload: this peer's occupying stream IDs (big-endian uint64).
)

type Frame struct {
	Kind     byte
	Flags    byte
	StreamID uint64
	Seq      uint32
	Ack      uint32
	Window   uint16
	Payload  []byte
}

func IsFrame(raw []byte) bool {
	return len(raw) >= HeaderSize && raw[0] == Marker && raw[1] == Version
}

func (f Frame) Marshal() []byte {
	out := make([]byte, HeaderSize+len(f.Payload))
	out[0] = Marker
	out[1] = Version
	out[2] = f.Kind
	out[3] = f.Flags
	binary.BigEndian.PutUint64(out[4:12], f.StreamID)
	binary.BigEndian.PutUint32(out[12:16], f.Seq)
	binary.BigEndian.PutUint32(out[16:20], f.Ack)
	binary.BigEndian.PutUint16(out[20:22], f.Window)
	copy(out[HeaderSize:], f.Payload)
	return out
}

func Parse(raw []byte) (Frame, bool) {
	if !IsFrame(raw) || len(raw) > HeaderSize+MaxPayload {
		return Frame{}, false
	}
	kind := raw[2]
	if kind < KindSYN || kind > KindBusy {
		return Frame{}, false
	}
	var payload []byte
	if len(raw) > HeaderSize {
		payload = make([]byte, len(raw)-HeaderSize)
		copy(payload, raw[HeaderSize:])
	}
	return Frame{
		Kind:     kind,
		Flags:    raw[3],
		StreamID: binary.BigEndian.Uint64(raw[4:12]),
		Seq:      binary.BigEndian.Uint32(raw[12:16]),
		Ack:      binary.BigEndian.Uint32(raw[16:20]),
		Window:   binary.BigEndian.Uint16(raw[20:22]),
		Payload:  payload,
	}, true
}
