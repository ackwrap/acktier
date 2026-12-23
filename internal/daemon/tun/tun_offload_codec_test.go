package tun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildTestIPv4TCP(src, dst [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[8] = 64
	pkt[9] = virtioIPProtoTCP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:20], 0))

	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], ack)
	pkt[32] = 5 << 4
	pkt[33] = flags
	binary.BigEndian.PutUint16(pkt[34:36], 65535)
	copy(pkt[40:], payload)
	binary.BigEndian.PutUint16(pkt[36:38], internetChecksum(pkt[20:], ipv4PseudoSum(pkt[:20], virtioIPProtoTCP, len(pkt)-20)))
	return pkt
}

func buildTestIPv6TCP(src, dst [16]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	pkt := make([]byte, 60+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(20+len(payload)))
	pkt[6] = virtioIPProtoTCP
	pkt[7] = 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])

	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	binary.BigEndian.PutUint32(pkt[44:48], seq)
	binary.BigEndian.PutUint32(pkt[48:52], ack)
	pkt[52] = 5 << 4
	pkt[53] = flags
	binary.BigEndian.PutUint16(pkt[54:56], 65535)
	copy(pkt[60:], payload)
	binary.BigEndian.PutUint16(pkt[56:58], internetChecksum(pkt[40:], ipv6PseudoSum(pkt[:40], virtioIPProtoTCP, len(pkt)-40)))
	return pkt
}

func flattenVecs(vecs [][]byte) []byte {
	var out []byte
	for _, v := range vecs {
		out = append(out, v...)
	}
	return out
}

func TestVirtioGSOReaderIPv4AndIPv6(t *testing.T) {
	payload := make([]byte, 2500)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	dst := make([]byte, 2048)

	// IPv4 GSO split: 2500 bytes at gsoSize=1000 -> 1000, 1000, 500
	v4 := buildTestIPv4TCP([4]byte{100, 64, 0, 1}, [4]byte{100, 64, 0, 2}, 40000, 443, 1000, 1, tcpFlagPSH|tcpFlagFIN|0x10, payload)
	v4Frame := make([]byte, virtioNetHdrLen+len(v4))
	encodeVirtioNetHdr(v4Frame[:virtioNetHdrLen], virtioNetHdr{
		flags:      virtioNetHdrFlagNeedsCsum,
		gsoType:    virtioNetHdrGSOTCPv4,
		hdrLen:     40,
		gsoSize:    1000,
		csumStart:  20,
		csumOffset: 16,
	})
	copy(v4Frame[virtioNetHdrLen:], v4)

	var reader virtioGSOReader
	if err := reader.reset(v4Frame); err != nil {
		t.Fatalf("v4 reset: %v", err)
	}
	var reassembled []byte
	segs := 0
	for reader.hasMore() {
		n, err := reader.next(dst)
		if err != nil {
			t.Fatalf("v4 next %d: %v", segs, err)
		}
		seg := dst[:n]
		if internetChecksum(seg[:20], 0) != 0 {
			t.Fatalf("v4 seg %d bad IP checksum", segs)
		}
		if internetChecksum(seg[20:], ipv4PseudoSum(seg[:20], virtioIPProtoTCP, len(seg)-20)) != 0 {
			t.Fatalf("v4 seg %d bad TCP checksum", segs)
		}
		wantSeq := uint32(1000 + segs*1000)
		if gotSeq := binary.BigEndian.Uint32(seg[24:28]); gotSeq != wantSeq {
			t.Fatalf("v4 seg %d seq=%d want %d", segs, gotSeq, wantSeq)
		}
		hasEnd := seg[33]&(tcpFlagPSH|tcpFlagFIN) != 0
		if (segs < 2 && hasEnd) || (segs == 2 && seg[33]&(tcpFlagPSH|tcpFlagFIN) != tcpFlagPSH|tcpFlagFIN) {
			t.Fatalf("v4 seg %d unexpected flags 0x%02x", segs, seg[33])
		}
		reassembled = append(reassembled, seg[40:]...)
		segs++
	}
	if segs != 3 || !bytes.Equal(reassembled, payload) {
		t.Fatalf("v4 reassembled mismatch: segs=%d len=%d", segs, len(reassembled))
	}

	// IPv6 GSO split: 2500 bytes at gsoSize=1200 -> 1200, 1200, 100
	src6 := netip.MustParseAddr("fd7a:115c:a1e0::1").As16()
	dst6 := netip.MustParseAddr("fd7a:115c:a1e0::2").As16()
	v6 := buildTestIPv6TCP(src6, dst6, 50000, 80, 5000, 1, 0x10|tcpFlagPSH, payload)
	v6Frame := make([]byte, virtioNetHdrLen+len(v6))
	encodeVirtioNetHdr(v6Frame[:virtioNetHdrLen], virtioNetHdr{
		flags:      virtioNetHdrFlagNeedsCsum,
		gsoType:    virtioNetHdrGSOTCPv6,
		hdrLen:     60,
		gsoSize:    1200,
		csumStart:  40,
		csumOffset: 16,
	})
	copy(v6Frame[virtioNetHdrLen:], v6)

	if err := reader.reset(v6Frame); err != nil {
		t.Fatalf("v6 reset: %v", err)
	}
	reassembled = reassembled[:0]
	segs = 0
	for reader.hasMore() {
		n, err := reader.next(dst)
		if err != nil {
			t.Fatalf("v6 next %d: %v", segs, err)
		}
		seg := dst[:n]
		if internetChecksum(seg[40:], ipv6PseudoSum(seg[:40], virtioIPProtoTCP, len(seg)-40)) != 0 {
			t.Fatalf("v6 seg %d bad TCP checksum", segs)
		}
		reassembled = append(reassembled, seg[60:]...)
		segs++
	}
	if segs != 3 || !bytes.Equal(reassembled, payload) {
		t.Fatalf("v6 reassembled mismatch: segs=%d len=%d", segs, len(reassembled))
	}
}

func TestCoalesceVirtioGROInterleaved16Flows(t *testing.T) {
	const offset = 20
	wrap := func(pkt []byte) []byte {
		b := make([]byte, offset+len(pkt))
		copy(b[offset:], pkt)
		return b
	}
	src := [4]byte{100, 64, 0, 1}
	dst := [4]byte{100, 64, 0, 2}

	// Build 16 interleaved TCP flows x 4 segments = 64 packets.
	var batch [][]byte
	for seg := range 4 {
		for flow := range 16 {
			p := buildTestIPv4TCP(src, dst, uint16(40000+flow), 5201, uint32(1000+seg*1200), 1, 0x10, bytes.Repeat([]byte{byte(flow + seg)}, 1200))
			batch = append(batch, wrap(p))
		}
	}

	var frames [][]byte
	if err := coalesceVirtioGROVec(batch, offset, func(vecs [][]byte) error {
		frames = append(frames, flattenVecs(vecs))
		return nil
	}); err != nil {
		t.Fatalf("coalesceVirtioGROVec: %v", err)
	}
	if len(frames) != 16 {
		t.Fatalf("16 interleaved flows produced %d GRO frames, want 16", len(frames))
	}
	for i, f := range frames {
		h := decodeVirtioNetHdr(f[:virtioNetHdrLen])
		if h.gsoType != virtioNetHdrGSOTCPv4 || h.gsoSize != 1200 || h.hdrLen != 40 {
			t.Fatalf("flow %d unexpected header: %+v", i, h)
		}
		if len(f) != virtioNetHdrLen+40+4*1200 {
			t.Fatalf("flow %d coalesced len=%d want %d", i, len(f), virtioNetHdrLen+40+4*1200)
		}
	}
}

func TestCoalesceVirtioGROControlAfterData(t *testing.T) {
	for _, flags := range []byte{0x10, 0x11, 0x14} {
		var batch [][]byte
		makePacket := func(seq uint32, flags byte, payload []byte) []byte {
			p := buildTestIPv4TCP([4]byte{192, 0, 2, 1}, [4]byte{192, 0, 2, 2}, 2345, 443, seq, 9, flags, payload)
			return append(make([]byte, virtioNetHdrLen), p...)
		}
		batch = append(batch, makePacket(1, 0x10, []byte("abc")), makePacket(4, 0x10, []byte("def")), makePacket(7, flags, nil))
		var writes [][]byte
		err := coalesceVirtioGROVec(batch, virtioNetHdrLen, func(vecs [][]byte) error {
			writes = append(writes, flattenVecs(vecs))
			return nil
		})
		if err != nil || len(writes) != 2 || decodeVirtioNetHdr(writes[0]).gsoSize != 3 ||
			!bytes.Equal(writes[0][virtioNetHdrLen+40:], []byte("abcdef")) || writes[1][virtioNetHdrLen+33] != flags {
			t.Fatalf("control flags %#x: got %d writes, err=%v", flags, len(writes), err)
		}
	}
}

func BenchmarkVirtioGRO16Flows(b *testing.B) {
	const offset = 20
	src := [4]byte{100, 64, 0, 1}
	dst := [4]byte{100, 64, 0, 2}
	orig := make([][]byte, 0, 32)
	for seg := range 2 {
		for flow := range 16 {
			p := buildTestIPv4TCP(src, dst, uint16(40000+flow), 5201, uint32(1000+seg*1200), 1, 0x10, bytes.Repeat([]byte{byte(flow)}, 1200))
			buf := make([]byte, offset+len(p))
			copy(buf[offset:], p)
			orig = append(orig, buf)
		}
	}
	work := make([][]byte, len(orig))
	for i := range orig {
		work[i] = make([]byte, len(orig[i]))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for i := range orig {
			copy(work[i][offset:offset+40], orig[i][offset:offset+40])
		}
		if err := coalesceVirtioGROVec(work, offset, func(_ [][]byte) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func TestGROUnrelatedACKDoesNotSplitData(t *testing.T) {
	makePacket := func(port uint16, seq uint32, data string) []byte {
		p := buildTestIPv4TCP([4]byte{192, 0, 2, 1}, [4]byte{192, 0, 2, 2}, port, 443, seq, 9, 0x10, []byte(data))
		return append(make([]byte, virtioNetHdrLen), p...)
	}
	packets := [][]byte{makePacket(1234, 1, "abc"), makePacket(2345, 1, ""), makePacket(1234, 4, "def")}
	var writes [][]byte
	err := coalesceVirtioGROVec(packets, virtioNetHdrLen, func(v [][]byte) error { writes = append(writes, flattenVecs(v)); return nil })
	if err != nil || len(writes) != 2 || decodeVirtioNetHdr(writes[1]).gsoSize != 3 || string(writes[1][virtioNetHdrLen+40:]) != "abcdef" {
		t.Fatal("unrelated ACK flushed active TCP slot", len(writes), err)
	}
}
