package pktutil

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestPacketTooBigQuotesTruncatedTransport(t *testing.T) {
	for _, pair := range [][2]string{{"100.64.0.5", "203.0.113.9"}, {"fd7a:115c:a1e0::5", "2001:db8::9"}} {
		src, dst := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		raw := BuildTCPPacket(src, dst, 43210, 443, 11, 12, TCPFlagACK, 16384, make([]byte, 1400))
		errPacket, err := Parse(BuildPacketTooBig(raw, 1280))
		if err != nil {
			t.Fatal(err)
		}
		quoted, ok := errPacket.ICMPErrorQuote()
		if !ok || quoted.SrcIP != src || quoted.DstIP != dst || quoted.SrcPort != 43210 || quoted.DstPort != 443 {
			t.Fatalf("invalid quote: %+v, valid=%t", quoted, ok)
		}
		if _, err := Parse(errPacket.Payload); err == nil {
			t.Fatal("truncated quote was accepted as a regular packet")
		}
		errPacket.DstIP = dst
		if _, ok := errPacket.ICMPErrorQuote(); ok {
			t.Fatal("accepted quoted source different from outer destination")
		}
	}
}

func TestClampTCPMSS(t *testing.T) {
	for _, pair := range [][2]string{{"100.64.0.5", "203.0.113.9"}, {"fd7a:115c:a1e0::5", "2001:db8::9"}} {
		src, dst := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		segment := make([]byte, 24)
		segment[12], segment[13] = 6<<4, TCPFlagSYN|TCPFlagACK
		copy(segment[20:], []byte{2, 4, 0x05, 0xb4}) // 1460
		raw := wrapL3(src, dst, ProtoTCP, segment)
		if !ClampTCPMSS(raw, 1280) {
			t.Fatal("MSS was not changed")
		}
		want := uint16(1240)
		if src.Is6() {
			want = 1220
		}
		if got := binary.BigEndian.Uint16(raw[len(raw)-2:]); got != want {
			t.Fatalf("MSS = %d, want %d", got, want)
		}
		if pseudoHeaderChecksum(src, dst, ProtoTCP, raw[len(raw)-24:]) != 0 {
			t.Fatal("invalid TCP checksum after clamping")
		}
		if ClampTCPMSS(raw, 1420) {
			t.Fatal("clamp raised advertised MSS")
		}
	}
}
