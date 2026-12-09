// Package exitstream multiplexes locally terminated exit-node TCP byte streams
// over authenticated AckTier peer data frames with high-BDP flow control and
// fair per-stream scheduling.
package exitstream

import (
	"encoding/binary"
	"net/netip"
)

const (
	// Marker is distinct from IPv4 (0x4x), IPv6 (0x6x), exitDNS (0xa1), and
	// ctrlproxy (0xa2) inside AEAD-encrypted PacketData frames.
	Marker     byte = 0xa3
	Version    byte = 0x01
	HeaderSize      = 24 // Marker(1)+Version(1)+Kind(1)+Flags(1)+StreamID(8)+Seq(4)+Ack(4)+Window(4)
	MaxPayload      = 1160
	MaxSACKBlocks   = 4
)

const (
	KindOpen    byte = 1
	KindOpenAck byte = 2
	KindData    byte = 3
	KindAck     byte = 4
	KindFin     byte = 5
	KindRst     byte = 6
)

type Frame struct {
	Kind     byte
	Flags    byte
	StreamID uint64
	Seq      uint32
	Ack      uint32
	Window   uint32
	Payload  []byte
}

type FlowMeta struct {
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
}

type SACKBlock struct {
	Start uint32
	End   uint32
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
	binary.BigEndian.PutUint32(out[20:24], f.Window)
	copy(out[HeaderSize:], f.Payload)
	return out
}

func Parse(raw []byte) (Frame, bool) {
	if !IsFrame(raw) || len(raw) > HeaderSize+MaxPayload {
		return Frame{}, false
	}
	kind := raw[2]
	if kind < KindOpen || kind > KindRst {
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
		Window:   binary.BigEndian.Uint32(raw[20:24]),
		Payload:  payload,
	}, true
}

func EncodeOpenPayload(meta FlowMeta, initData []byte) ([]byte, bool) {
	src := meta.SrcIP.Unmap()
	dst := meta.DstIP.Unmap()
	if !src.IsValid() || !dst.IsValid() || meta.DstPort == 0 {
		return nil, false
	}
	if src.Is4() != dst.Is4() {
		return nil, false
	}
	addrLen := 4
	if src.Is6() {
		addrLen = 16
	}
	metaLen := 1 + 2*addrLen + 4
	if metaLen+len(initData) > MaxPayload {
		return nil, false
	}
	out := make([]byte, metaLen+len(initData))
	out[0] = byte(addrLen)
	copy(out[1:1+addrLen], src.AsSlice())
	copy(out[1+addrLen:1+2*addrLen], dst.AsSlice())
	binary.BigEndian.PutUint16(out[1+2*addrLen:3+2*addrLen], meta.SrcPort)
	binary.BigEndian.PutUint16(out[3+2*addrLen:5+2*addrLen], meta.DstPort)
	copy(out[metaLen:], initData)
	return out, true
}

func DecodeOpenPayload(payload []byte) (FlowMeta, []byte, bool) {
	if len(payload) < 1 {
		return FlowMeta{}, nil, false
	}
	addrLen := int(payload[0])
	if addrLen != 4 && addrLen != 16 {
		return FlowMeta{}, nil, false
	}
	metaLen := 1 + 2*addrLen + 4
	if len(payload) < metaLen {
		return FlowMeta{}, nil, false
	}
	src, ok1 := netip.AddrFromSlice(payload[1 : 1+addrLen])
	dst, ok2 := netip.AddrFromSlice(payload[1+addrLen : 1+2*addrLen])
	if !ok1 || !ok2 {
		return FlowMeta{}, nil, false
	}
	srcPort := binary.BigEndian.Uint16(payload[1+2*addrLen : 3+2*addrLen])
	dstPort := binary.BigEndian.Uint16(payload[3+2*addrLen : 5+2*addrLen])
	if dstPort == 0 {
		return FlowMeta{}, nil, false
	}
	return FlowMeta{
		SrcIP:   src.Unmap(),
		DstIP:   dst.Unmap(),
		SrcPort: srcPort,
		DstPort: dstPort,
	}, payload[metaLen:], true
}

func EncodeSACKBlocks(blocks []SACKBlock) []byte {
	if len(blocks) == 0 {
		return nil
	}
	if len(blocks) > MaxSACKBlocks {
		blocks = blocks[:MaxSACKBlocks]
	}
	out := make([]byte, 8*len(blocks))
	for i, b := range blocks {
		binary.BigEndian.PutUint32(out[i*8:i*8+4], b.Start)
		binary.BigEndian.PutUint32(out[i*8+4:i*8+8], b.End)
	}
	return out
}

func DecodeSACKBlocks(payload []byte) []SACKBlock {
	if len(payload) == 0 || len(payload)%8 != 0 {
		return nil
	}
	n := min(len(payload)/8, MaxSACKBlocks)
	out := make([]SACKBlock, 0, n)
	for i := range n {
		s := binary.BigEndian.Uint32(payload[i*8 : i*8+4])
		e := binary.BigEndian.Uint32(payload[i*8+4 : i*8+8])
		if seqAfter(e, s) {
			out = append(out, SACKBlock{Start: s, End: e})
		}
	}
	return out
}
