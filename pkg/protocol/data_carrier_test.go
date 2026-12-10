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
