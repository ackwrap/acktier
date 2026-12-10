package protocol

import "testing"

func TestIPDataCarrierHint(t *testing.T) {
	ip := make([]byte, 20)
	ip[0], ip[3] = 0x45, 20
	flag := IPDataFlags(ip)
	if flag == 0 || IPDataFlags(ip[:19]) != 0 || IPDataFlags([]byte{0xa3, 1, 1}) != 0 {
		t.Fatal("invalid L3 classification")
	}
	for _, kind := range []PacketType{PacketData, PacketPing, PacketHandshakeInit} {
		for _, f := range []byte{0, flag} {
			frame := make([]byte, DataWireOverhead+20)
			WriteHeader(frame, kind, f)
			circuit := make([]byte, MeshCircuitHeaderSize+len(frame)+ControlAuthTagSize)
			WriteHeader(circuit, PacketMeshCircuitData, MeshCircuitAuthGMAC)
			copy(circuit[MeshCircuitHeaderSize:], frame)
			for _, p := range [][]byte{frame, circuit} {
				if CarriesIPData(p) != (kind == PacketData && f == flag) {
					t.Fatalf("kind=%x flag=%d len=%d", kind, f, len(p))
				}
			}
		}
	}
}

func TestClassifyWireFrameSymmetricTCPAndPriority(t *testing.T) {
	// Build forward and reverse IPv4+TCP packets for the same connection.
	buildTCP := func(srcIP, dstIP [4]byte, srcPort, dstPort uint16) []byte {
		pkt := make([]byte, 40)
		pkt[0] = 0x45
		pkt[2], pkt[3] = 0, 40
		pkt[9] = 6 // TCP
		copy(pkt[12:16], srcIP[:])
		copy(pkt[16:20], dstIP[:])
		pkt[20], pkt[21] = byte(srcPort>>8), byte(srcPort)
		pkt[22], pkt[23] = byte(dstPort>>8), byte(dstPort)
		pkt[32] = 0x50
		return pkt
	}
	clientIP := [4]byte{10, 77, 77, 8}
	cdnIP := [4]byte{203, 0, 113, 80}
	fwdFlags := IPDataFlags(buildTCP(clientIP, cdnIP, 51420, 443))
	revFlags := IPDataFlags(buildTCP(cdnIP, clientIP, 443, 51420))
	if fwdFlags != revFlags {
		t.Fatalf("symmetric TCP tuple produced different flags: fwd=%#x rev=%#x", fwdFlags, revFlags)
	}
	isIP, prio, slot := DecodeDataFlags(fwdFlags)
	if !isIP || prio || slot < 1 || slot > DataFlowSlotMax {
		t.Fatalf("unexpected TCP flags decode: isIP=%v prio=%v slot=%d", isIP, prio, slot)
	}

	// ICMPv4 Echo must be classified as priority fast-lane + IP datagram eligible.
	icmp := make([]byte, 28)
	icmp[0], icmp[3], icmp[9] = 0x45, 28, 1
	icmpFrame := make([]byte, DataWireOverhead+28)
	WriteHeader(icmpFrame, PacketData, IPDataFlags(icmp))
	if !CarriesIPData(icmpFrame) {
		t.Fatal("ICMP PacketData lost CarriesIPData hint")
	}
	if gotPrio, gotSlot := ClassifyWireFrame(icmpFrame); !gotPrio || gotSlot != 0 {
		t.Fatalf("ICMP ClassifyWireFrame=(%v, %d), want (true, 0)", gotPrio, gotSlot)
	}

	// Mesh-wrapped TCP PacketData preserves flowSlot without decrypting.
	tcpFrame := make([]byte, DataWireOverhead+40)
	WriteHeader(tcpFrame, PacketData, fwdFlags)
	bound := make([]byte, MeshBoundHeaderSize+len(tcpFrame))
	WriteHeader(bound, PacketMeshBound, DefaultHopTTL)
	copy(bound[MeshBoundHeaderSize:], tcpFrame)
	if !CarriesIPData(bound) {
		t.Fatal("MeshBound TCP PacketData lost CarriesIPData hint")
	}
	if gotPrio, gotSlot := ClassifyWireFrame(bound); gotPrio || gotSlot != slot {
		t.Fatalf("MeshBound ClassifyWireFrame=(%v, %d), want (false, %d)", gotPrio, gotSlot, slot)
	}
}
