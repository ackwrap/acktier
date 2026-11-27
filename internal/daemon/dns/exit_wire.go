package dns

import "encoding/binary"

const (
	exitDNSMarker  byte = 0xa1 // Not a valid IP version, reserved inside AEAD PacketData.
	DNSRequest     byte = 1
	DNSResponse    byte = 2
	DNSChunkSize        = 1024
	dnsFrameHeader      = 14
)

type ExitFrame struct {
	Kind   byte
	ID     uint64
	Offset int
	Total  int
	Data   []byte
}

func IsExitFrame(raw []byte) bool { return len(raw) > 0 && raw[0] == exitDNSMarker }

func ParseExitFrame(raw []byte) (ExitFrame, bool) {
	if !IsExitFrame(raw) || len(raw) <= dnsFrameHeader || len(raw) > dnsFrameHeader+DNSChunkSize {
		return ExitFrame{}, false
	}
	f := ExitFrame{
		Kind: raw[1], ID: binary.BigEndian.Uint64(raw[2:10]),
		Offset: int(binary.BigEndian.Uint16(raw[10:12])), Total: int(binary.BigEndian.Uint16(raw[12:14])),
		Data: raw[dnsFrameHeader:],
	}
	if f.ID == 0 || f.Offset >= f.Total || f.Offset%DNSChunkSize != 0 ||
		len(f.Data) != min(DNSChunkSize, f.Total-f.Offset) {
		return ExitFrame{}, false
	}
	switch f.Kind {
	case DNSRequest:
		return f, f.Offset == 0 && f.Total == len(f.Data)
	case DNSResponse:
		return f, true
	default:
		return ExitFrame{}, false
	}
}

func (f ExitFrame) Marshal() []byte {
	b := make([]byte, dnsFrameHeader, dnsFrameHeader+len(f.Data))
	b[0], b[1] = exitDNSMarker, f.Kind
	binary.BigEndian.PutUint64(b[2:10], f.ID)
	binary.BigEndian.PutUint16(b[10:12], uint16(f.Offset))
	binary.BigEndian.PutUint16(b[12:14], uint16(f.Total))
	return append(b, f.Data...)
}
