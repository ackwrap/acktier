package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestSTUNBindingRequestRoundTrip(t *testing.T) {
	txID := STUNTransactionID{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	pkt := EncodeSTUNBindingRequest(txID)
	if len(pkt) != STUNHeaderSize {
		t.Fatalf("len(request) = %d, want %d", len(pkt), STUNHeaderSize)
	}
	if !IsSTUNPacket(pkt) {
		t.Fatal("IsSTUNPacket(request) = false, want true")
	}

	gotTxID, ok := DecodeSTUNBindingRequest(pkt)
	if !ok {
		t.Fatal("DecodeSTUNBindingRequest failed")
	}
	if gotTxID != txID {
		t.Fatalf("txID = %x, want %x", gotTxID, txID)
	}

	// Binding Request with an optional SOFTWARE attribute (padded to 4-byte boundary) must also decode.
	withAttr := append(append([]byte(nil), pkt...), 0x80, 0x22, 0x00, 0x05, 't', 'e', 's', 't', '1', 0x00, 0x00, 0x00)
	binary.BigEndian.PutUint16(withAttr[2:4], 12)
	gotTxID, ok = DecodeSTUNBindingRequest(withAttr)
	if !ok || gotTxID != txID {
		t.Fatalf("DecodeSTUNBindingRequest(withAttr) = (%x, %v), want (%x, true)", gotTxID, ok, txID)
	}
}

func TestSTUNBindingResponseRoundTripIPv4AndIPv6(t *testing.T) {
	txID := STUNTransactionID{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}

	tests := []struct {
		name    string
		in      netip.AddrPort
		want    netip.AddrPort
		wantLen int
	}{
		{
			name:    "IPv4",
			in:      netip.MustParseAddrPort("203.0.113.42:54321"),
			want:    netip.MustParseAddrPort("203.0.113.42:54321"),
			wantLen: 32,
		},
		{
			name:    "IPv4MappedIPv6",
			in:      netip.MustParseAddrPort("[::ffff:198.51.100.7]:41641"),
			want:    netip.MustParseAddrPort("198.51.100.7:41641"),
			wantLen: 32,
		},
		{
			name:    "IPv6",
			in:      netip.MustParseAddrPort("[2001:db8::cafe:1]:60000"),
			want:    netip.MustParseAddrPort("[2001:db8::cafe:1]:60000"),
			wantLen: 44,
		},
		{
			name:    "IPv6WithZone",
			in:      netip.MustParseAddrPort("[fe80::1%eth0]:12345"),
			want:    netip.MustParseAddrPort("[fe80::1]:12345"),
			wantLen: 44,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkt := EncodeSTUNBindingResponse(txID, tc.in)
			if len(pkt) != tc.wantLen {
				t.Fatalf("len(response) = %d, want %d", len(pkt), tc.wantLen)
			}
			if !IsSTUNPacket(pkt) {
				t.Fatal("IsSTUNPacket(response) = false, want true")
			}
			gotTxID, gotAddr, ok := DecodeSTUNBindingResponse(pkt)
			if !ok {
				t.Fatal("DecodeSTUNBindingResponse failed")
			}
			if gotTxID != txID {
				t.Fatalf("txID = %x, want %x", gotTxID, txID)
			}
			if gotAddr != tc.want {
				t.Fatalf("mapped = %v, want %v", gotAddr, tc.want)
			}
		})
	}
}

func TestSTUNRFC5389XORMappedAddressVectors(t *testing.T) {
	// RFC 5769 (Test Vectors for RFC 5389 STUN) Section 2.2 (IPv4) and Section 2.3 (IPv6).
	txID := STUNTransactionID{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}

	t.Run("IPv4Vector", func(t *testing.T) {
		wantHex := "" +
			"0101000c" + // Binding Success Response, length 12
			"2112a442" + // Magic Cookie
			"b7e7a701bc34d686fa87dfae" + // Transaction ID
			"00200008" + // XOR-MAPPED-ADDRESS (0x0020), length 8
			"0001a147" + // Reserved(0), IPv4(1), Port 32853 ^ 0x2112 = 0xa147
			"e112a643" // 192.0.2.1 (c0000201) ^ 2112a442 = e112a643
		wantBytes, err := hex.DecodeString(wantHex)
		if err != nil {
			t.Fatalf("hex decode: %v", err)
		}

		mapped := netip.MustParseAddrPort("192.0.2.1:32853")
		gotBytes := EncodeSTUNBindingResponse(txID, mapped)
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("encoded IPv4 vector mismatch:\n got: %x\nwant: %x", gotBytes, wantBytes)
		}

		gotTxID, gotMapped, ok := DecodeSTUNBindingResponse(wantBytes)
		if !ok {
			t.Fatal("DecodeSTUNBindingResponse failed on RFC 5769 IPv4 vector")
		}
		if gotTxID != txID || gotMapped != mapped {
			t.Fatalf("decoded = (%x, %v), want (%x, %v)", gotTxID, gotMapped, txID, mapped)
		}
	})

	t.Run("IPv6Vector", func(t *testing.T) {
		wantHex := "" +
			"01010018" + // Binding Success Response, length 24
			"2112a442" + // Magic Cookie
			"b7e7a701bc34d686fa87dfae" + // Transaction ID
			"00200014" + // XOR-MAPPED-ADDRESS (0x0020), length 20
			"0002a147" + // Reserved(0), IPv6(2), Port 32853 ^ 0x2112 = 0xa147
			"0113a9faa5d3f179bc25f4b5bed2b9d9" // 2001:db8:1234:5678:11:2233:4455:6677 ^ (cookie || txID)
		wantBytes, err := hex.DecodeString(wantHex)
		if err != nil {
			t.Fatalf("hex decode: %v", err)
		}

		mapped := netip.MustParseAddrPort("[2001:db8:1234:5678:11:2233:4455:6677]:32853")
		gotBytes := EncodeSTUNBindingResponse(txID, mapped)
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("encoded IPv6 vector mismatch:\n got: %x\nwant: %x", gotBytes, wantBytes)
		}

		gotTxID, gotMapped, ok := DecodeSTUNBindingResponse(wantBytes)
		if !ok {
			t.Fatal("DecodeSTUNBindingResponse failed on RFC 5769 IPv6 vector")
		}
		if gotTxID != txID || gotMapped != mapped {
			t.Fatalf("decoded = (%x, %v), want (%x, %v)", gotTxID, gotMapped, txID, mapped)
		}
	})
}

func buildSTUNResponseWithAttrs(txID STUNTransactionID, attrs ...[]byte) []byte {
	var body []byte
	for _, a := range attrs {
		body = append(body, a...)
	}
	pkt := make([]byte, STUNHeaderSize+len(body))
	binary.BigEndian.PutUint16(pkt[0:2], STUNBindingSuccessResponse)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(pkt[4:8], STUNMagicCookie)
	copy(pkt[8:20], txID[:])
	copy(pkt[STUNHeaderSize:], body)
	return pkt
}

func makeSTUNAttr(attrType uint16, val []byte) []byte {
	padded := (len(val) + 3) &^ 3
	out := make([]byte, stunAttrHeaderSize+padded)
	binary.BigEndian.PutUint16(out[0:2], attrType)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(val)))
	copy(out[4:], val)
	return out
}

func makeMappedAddrAttr(mapped netip.AddrPort) []byte {
	ip := mapped.Addr()
	if ip.Is4() {
		val := make([]byte, stunIPv4AddrLen)
		val[1] = stunFamilyIPv4
		binary.BigEndian.PutUint16(val[2:4], mapped.Port())
		addr4 := ip.As4()
		copy(val[4:8], addr4[:])
		return makeSTUNAttr(stunAttrMappedAddress, val)
	}
	val := make([]byte, stunIPv6AddrLen)
	val[1] = stunFamilyIPv6
	binary.BigEndian.PutUint16(val[2:4], mapped.Port())
	addr16 := ip.As16()
	copy(val[4:20], addr16[:])
	return makeSTUNAttr(stunAttrMappedAddress, val)
}

func TestSTUNMappedAddressFallbackAndPrecedence(t *testing.T) {
	txID := STUNTransactionID{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc}
	softwareAttr := makeSTUNAttr(0x8022, []byte("acktier-test")) // 12 bytes
	unalignedAttr := makeSTUNAttr(0x8022, []byte("abcde"))       // 5 bytes, padded to 8

	t.Run("MappedAddressFallbackIPv4", func(t *testing.T) {
		want := netip.MustParseAddrPort("198.51.100.10:40000")
		pkt := buildSTUNResponseWithAttrs(txID, unalignedAttr, makeMappedAddrAttr(want), softwareAttr)
		gotTxID, gotAddr, ok := DecodeSTUNBindingResponse(pkt)
		if !ok || gotTxID != txID || gotAddr != want {
			t.Fatalf("got (%x, %v, %v), want (%x, %v, true)", gotTxID, gotAddr, ok, txID, want)
		}
	})

	t.Run("MappedAddressFallbackIPv6AndUnmap", func(t *testing.T) {
		wantV6 := netip.MustParseAddrPort("[2001:db8::42]:40001")
		pktV6 := buildSTUNResponseWithAttrs(txID, makeMappedAddrAttr(wantV6))
		gotTxID, gotAddr, ok := DecodeSTUNBindingResponse(pktV6)
		if !ok || gotTxID != txID || gotAddr != wantV6 {
			t.Fatalf("IPv6 fallback: got (%x, %v, %v), want (%x, %v, true)", gotTxID, gotAddr, ok, txID, wantV6)
		}

		// IPv4-in-IPv6 inside an IPv6 MAPPED-ADDRESS attribute must be unmapped to IPv4.
		v4InV6 := netip.MustParseAddrPort("[::ffff:203.0.113.9]:40002")
		pktV4InV6 := buildSTUNResponseWithAttrs(txID, makeMappedAddrAttr(v4InV6))
		_, gotUnmapped, ok := DecodeSTUNBindingResponse(pktV4InV6)
		wantUnmapped := netip.MustParseAddrPort("203.0.113.9:40002")
		if !ok || gotUnmapped != wantUnmapped {
			t.Fatalf("unmapped IPv4-in-IPv6: got (%v, %v), want (%v, true)", gotUnmapped, ok, wantUnmapped)
		}
	})

	t.Run("XORMappedPrecedenceOverMappedAddress", func(t *testing.T) {
		mappedOnly := netip.MustParseAddrPort("192.0.2.10:11111")
		xorWant := netip.MustParseAddrPort("203.0.113.20:22222")
		xorAttr := EncodeSTUNBindingResponse(txID, xorWant)[STUNHeaderSize:]

		// MAPPED-ADDRESS first, XOR-MAPPED-ADDRESS second -> XOR must win.
		pkt1 := buildSTUNResponseWithAttrs(txID, makeMappedAddrAttr(mappedOnly), xorAttr)
		_, got1, ok := DecodeSTUNBindingResponse(pkt1)
		if !ok || got1 != xorWant {
			t.Fatalf("MAPPED then XOR: got (%v, %v), want (%v, true)", got1, ok, xorWant)
		}

		// XOR-MAPPED-ADDRESS first, MAPPED-ADDRESS second -> XOR must win.
		pkt2 := buildSTUNResponseWithAttrs(txID, xorAttr, makeMappedAddrAttr(mappedOnly))
		_, got2, ok := DecodeSTUNBindingResponse(pkt2)
		if !ok || got2 != xorWant {
			t.Fatalf("XOR then MAPPED: got (%v, %v), want (%v, true)", got2, ok, xorWant)
		}
	})
}

func TestSTUNRejectsInvalidPacketsAndInputs(t *testing.T) {
	txID := STUNTransactionID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	// EncodeSTUNBindingResponse must reject invalid/unspecified IPs and port 0.
	invalidAddrs := []netip.AddrPort{
		{},
		netip.AddrPortFrom(netip.Addr{}, 1234),
		netip.MustParseAddrPort("0.0.0.0:1234"),
		netip.MustParseAddrPort("[::]:1234"),
		netip.MustParseAddrPort("[::ffff:0.0.0.0]:1234"),
		netip.MustParseAddrPort("192.0.2.1:0"),
		netip.MustParseAddrPort("[2001:db8::1]:0"),
		netip.AddrPortFrom(netip.MustParseAddr("::").WithZone("eth0"), 1234),
	}
	for _, ap := range invalidAddrs {
		if pkt := EncodeSTUNBindingResponse(txID, ap); pkt != nil {
			t.Fatalf("EncodeSTUNBindingResponse(%v) = %x, want nil", ap, pkt)
		}
	}

	validReq := EncodeSTUNBindingRequest(txID)
	validResp := EncodeSTUNBindingResponse(txID, netip.MustParseAddrPort("192.0.2.5:12345"))

	// Wrong message type between request and response decoders.
	if _, ok := DecodeSTUNBindingRequest(validResp); ok {
		t.Fatal("DecodeSTUNBindingRequest accepted a Binding Response")
	}
	if _, _, ok := DecodeSTUNBindingResponse(validReq); ok {
		t.Fatal("DecodeSTUNBindingResponse accepted a Binding Request")
	}

	// Structurally invalid packets must be rejected by IsSTUNPacket and both decoders.
	badPackets := []struct {
		name string
		pkt  []byte
	}{
		{name: "empty", pkt: nil},
		{name: "truncatedHeader", pkt: validReq[:STUNHeaderSize-1]},
		{name: "truncatedBody", pkt: validResp[:len(validResp)-1]},
		{name: "trailingBytes", pkt: append(append([]byte(nil), validReq...), 0, 0, 0, 0)},
		{name: "nonMultipleOf4Length", pkt: func() []byte {
			p := append(append([]byte(nil), validReq...), 0, 0)
			binary.BigEndian.PutUint16(p[2:4], 2)
			return p
		}()},
		{name: "topTwoBitsNonZero0x40", pkt: func() []byte {
			p := append([]byte(nil), validReq...)
			p[0] |= 0x40
			return p
		}()},
		{name: "topTwoBitsNonZero0x80", pkt: func() []byte {
			p := append([]byte(nil), validReq...)
			p[0] |= 0x80
			return p
		}()},
		{name: "wrongMagicCookie", pkt: func() []byte {
			p := append([]byte(nil), validResp...)
			binary.BigEndian.PutUint32(p[4:8], 0x2112A443)
			return p
		}()},
	}

	for _, tc := range badPackets {
		t.Run(tc.name, func(t *testing.T) {
			if IsSTUNPacket(tc.pkt) {
				t.Fatalf("IsSTUNPacket(%s) = true, want false", tc.name)
			}
			if _, ok := DecodeSTUNBindingRequest(tc.pkt); ok {
				t.Fatalf("DecodeSTUNBindingRequest(%s) = ok, want false", tc.name)
			}
			if _, _, ok := DecodeSTUNBindingResponse(tc.pkt); ok {
				t.Fatalf("DecodeSTUNBindingResponse(%s) = ok, want false", tc.name)
			}
		})
	}

	// Valid STUN headers that must still fail DecodeSTUNBindingResponse.
	badResponses := []struct {
		name string
		pkt  []byte
	}{
		{
			name: "bindingErrorResponse",
			pkt: func() []byte {
				p := append([]byte(nil), validResp...)
				binary.BigEndian.PutUint16(p[0:2], 0x0111)
				return p
			}(),
		},
		{
			name: "noAddressAttributes",
			pkt:  buildSTUNResponseWithAttrs(txID),
		},
		{
			name: "attrLengthOverflowsPacket",
			pkt: func() []byte {
				p := append([]byte(nil), validResp...)
				binary.BigEndian.PutUint16(p[22:24], 16) // header says 12 bytes remain, attr claims 16
				return p
			}(),
		},
		{
			name: "attrPaddingOverflowsPacket",
			pkt: func() []byte {
				// 4-byte attr header + 5-byte value requires 8 bytes padded = 12 bytes,
				// but message length is only 8 bytes.
				p := make([]byte, STUNHeaderSize+8)
				binary.BigEndian.PutUint16(p[0:2], STUNBindingSuccessResponse)
				binary.BigEndian.PutUint16(p[2:4], 8)
				binary.BigEndian.PutUint32(p[4:8], STUNMagicCookie)
				copy(p[8:20], txID[:])
				binary.BigEndian.PutUint16(p[20:22], 0x8022)
				binary.BigEndian.PutUint16(p[22:24], 5)
				return p
			}(),
		},
		{
			name: "unknownAddressFamily",
			pkt: func() []byte {
				p := append([]byte(nil), validResp...)
				p[25] = 0x03
				return p
			}(),
		},
		{
			name: "wrongIPv4AttrLen",
			pkt: func() []byte {
				val := make([]byte, 12)
				val[1] = stunFamilyIPv4
				binary.BigEndian.PutUint16(val[2:4], 1234^uint16(STUNMagicCookie>>16))
				return buildSTUNResponseWithAttrs(txID, makeSTUNAttr(stunAttrXORMappedAddress, val))
			}(),
		},
		{
			name: "xorZeroPort",
			pkt: func() []byte {
				p := append([]byte(nil), validResp...)
				// Encoded port = 0 ^ (STUNMagicCookie >> 16)
				binary.BigEndian.PutUint16(p[26:28], uint16(STUNMagicCookie>>16))
				return p
			}(),
		},
		{
			name: "xorUnspecifiedIPv4",
			pkt: func() []byte {
				p := append([]byte(nil), validResp...)
				// Encoded IP = 0.0.0.0 ^ STUNMagicCookie = STUNMagicCookie
				copy(p[28:32], p[4:8])
				return p
			}(),
		},
		{
			name: "xorUnspecifiedIPv6",
			pkt: func() []byte {
				p := EncodeSTUNBindingResponse(txID, netip.MustParseAddrPort("[2001:db8::1]:1234"))
				// Encoded IP = :: ^ (cookie || txID) = cookie || txID
				copy(p[28:44], p[4:20])
				return p
			}(),
		},
		{
			name: "mappedZeroPort",
			pkt:  buildSTUNResponseWithAttrs(txID, makeMappedAddrAttr(netip.MustParseAddrPort("192.0.2.1:0"))),
		},
		{
			name: "mappedUnspecifiedIPv4",
			pkt:  buildSTUNResponseWithAttrs(txID, makeMappedAddrAttr(netip.MustParseAddrPort("0.0.0.0:1234"))),
		},
		{
			name: "mappedUnspecifiedIPv4InIPv6",
			pkt:  buildSTUNResponseWithAttrs(txID, makeMappedAddrAttr(netip.MustParseAddrPort("[::ffff:0.0.0.0]:1234"))),
		},
	}

	for _, tc := range badResponses {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, ok := DecodeSTUNBindingResponse(tc.pkt); ok {
				t.Fatalf("DecodeSTUNBindingResponse(%s) = ok, want false", tc.name)
			}
		})
	}
}

func TestIsSTUNPacketRejectsAckTierNativePackets(t *testing.T) {
	var token, cookie [16]byte
	// Even if the native payload embeds the STUN magic cookie at offset 4..8,
	// AckTier packets start with MagicByte (0xAC, top two bits = 10b != 00b).
	binary.BigEndian.PutUint32(token[0:4], STUNMagicCookie)

	natReq := EncodeNATProbeRequest(NATProbeRequest{
		Token:  token,
		Cookie: cookie,
		Change: NATProbeDirect,
	})
	if IsSTUNPacket(natReq) {
		t.Fatal("IsSTUNPacket returned true for EncodeNATProbeRequest")
	}

	natReplyV4 := EncodeNATProbeReply(NATProbeReply{
		Token:  token,
		Cookie: cookie,
		Mapped: netip.MustParseAddrPort("203.0.113.1:51820"),
	})
	if IsSTUNPacket(natReplyV4) {
		t.Fatal("IsSTUNPacket returned true for IPv4 EncodeNATProbeReply")
	}

	natReplyV6 := EncodeNATProbeReply(NATProbeReply{
		Token:  token,
		Cookie: cookie,
		Mapped: netip.MustParseAddrPort("[2001:db8::1]:51820"),
	})
	if IsSTUNPacket(natReplyV6) {
		t.Fatal("IsSTUNPacket returned true for IPv6 EncodeNATProbeReply")
	}

	var pub types.PublicKey
	binary.BigEndian.PutUint32(pub[0:4], STUNMagicCookie)
	dataPkt := EncodeDataPacket(pub, 42, []byte("hello"))
	if IsSTUNPacket(dataPkt) {
		t.Fatal("IsSTUNPacket returned true for EncodeDataPacket")
	}

	// Adversarial 0xAC-prefixed 20-byte packet carrying a valid STUN length (0) and STUNMagicCookie.
	craftedAC := make([]byte, STUNHeaderSize)
	craftedAC[0] = MagicByte
	craftedAC[1] = ProtoVersion
	binary.BigEndian.PutUint16(craftedAC[2:4], 0)
	binary.BigEndian.PutUint32(craftedAC[4:8], STUNMagicCookie)
	if IsSTUNPacket(craftedAC) {
		t.Fatal("IsSTUNPacket returned true for crafted 0xAC packet with STUN magic cookie")
	}
}
