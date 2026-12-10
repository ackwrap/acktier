package protocol

import (
	"encoding/binary"
	"sync"
	"testing"
)

func TestConcurrentFlowHintsPreserveUniqueAndReverseSlots(t *testing.T) {
	var source, destination FlowHints
	ready := make(chan struct{})
	slots := make(chan uint8, DataFlowSlotMax)
	var wg sync.WaitGroup
	for i := range DataFlowSlotMax {
		wg.Go(func() {
			var p [24]byte
			p[0], p[1], p[2] = innerMarkerExitStrm, 1, 3
			binary.BigEndian.PutUint64(p[4:12], uint64(i+1))
			<-ready
			first := source.Flags(p[:])
			for range 100 {
				destination.Observe(p[:], first)
				if destination.Flags(p[:]) != first || source.Flags(p[:]) != first {
					t.Errorf("stream %d changed slot under concurrent classification", i)
					return
				}
			}
			_, _, slot := DecodeDataFlags(first)
			slots <- slot
		})
	}
	close(ready)
	wg.Wait()
	close(slots)
	var seen [DataFlowSlotMax + 1]bool
	for slot := range slots {
		if slot == 0 || seen[slot] {
			t.Fatalf("duplicate or unassigned slot: %d", slot)
		}
		seen[slot] = true
	}
}

func TestShortFlowChurnKeepsLearningSlots(t *testing.T) {
	var h FlowHints
	var p [24]byte
	p[0], p[1] = innerMarkerExitStrm, 1
	for i := range 12000 {
		binary.BigEndian.PutUint64(p[4:12], uint64(i+1))
		p[2] = 1
		sec := int64(100 + i/128)
		h.ObserveAt(p[:], EncodeDataFlags(false, false, 37), sec)
		if _, _, got := DecodeDataFlags(h.FlagsAt(p[:], sec)); got != 37 {
			t.Fatalf("stream %d lost learned slot: %d", i, got)
		}
		p[2] = 6
		h.FlagsAt(p[:], sec)
	}
	total := 0
	for i := range h.shards {
		total += h.shards[i].size
	}
	if total >= 8192 {
		t.Fatalf("closed flows retained the whole table: %d", total)
	}
	// Reuse an explicitly closed identity before the short close grace elapses.
	p[2] = 1
	h.ObserveAt(p[:], EncodeDataFlags(false, false, 21), 194)
	if _, _, got := DecodeDataFlags(h.FlagsAt(p[:], 194)); got != 21 {
		t.Fatalf("reopened flow kept closed slot: %d", got)
	}
}

func TestFullFlowHintTableAdmitsNewStreams(t *testing.T) {
	var h FlowHints
	const sec = 100
	for i := 1; i <= hintShards*hintsPerShard; i++ {
		// One closing stream in each shard; none of the entries has expired.
		h.slot(uint64(i), 12, sec, false, i <= hintShards)
	}
	for i := range hintShards {
		if got := h.shards[i].size; got != hintsPerShard {
			t.Fatalf("shard %d has %d entries, expected a full table", i, got)
		}
		key := uint64(hintShards*hintsPerShard + 1 + i)
		if got := h.slot(key, 42, sec, true, false); got != 42 {
			t.Fatalf("capacity pressure discarded learned slot: %d", got)
		}
		if got := h.slot(key, 0, sec, false, false); got != 42 {
			t.Fatalf("new stream was not retained: %d", got)
		}
		if _, ok := h.shards[key%hintShards].pins.Load(uint64(i + 1)); ok {
			t.Fatal("evicted a live stream before an eligible closing stream")
		}
	}
}

func TestFullSlotSetSharesLeastLoadedBidirectionalSlot(t *testing.T) {
	var h FlowHints
	var p [1400]byte
	p[0], p[1], p[2] = innerMarkerExitStrm, 1, 3
	const light = 37
	for slot := uint8(1); slot <= DataFlowSlotMax; slot++ {
		binary.BigEndian.PutUint64(p[4:12], uint64(slot))
		flags := EncodeDataFlags(false, false, slot)
		h.ObserveAt(p[:24], flags, 50)
		if slot == light {
			continue
		}
		if slot%2 == 0 {
			h.ObserveAt(p[:], flags, 50)
		} else {
			h.FlagsAt(p[:], 50)
		}
	}
	binary.BigEndian.PutUint64(p[4:12], DataFlowSlotMax+1)
	_, _, got := DecodeDataFlags(h.FlagsAt(p[:], 51))
	if got != light {
		t.Fatalf("65th stream shared slot %d, expected lightly loaded slot %d", got, light)
	}
}

func TestFlowHintsSeparateConnectionsAndLearnReturnSlot(t *testing.T) {
	var source, exit FlowHints
	var forward, reverse [40]byte
	for _, p := range [][]byte{forward[:], reverse[:]} {
		p[0], p[3], p[9], p[32] = 0x45, 40, 6, 0x50
	}
	forward[15], forward[19] = 1, 2
	reverse[15], reverse[19] = 2, 1
	binary.BigEndian.PutUint16(forward[22:24], 443)
	binary.BigEndian.PutUint16(reverse[20:22], 443)
	var used [DataFlowSlotMax + 1]bool
	for i := range DataFlowSlotMax + 1 {
		port := uint16(50000 + i)
		binary.BigEndian.PutUint16(forward[20:22], port)
		binary.BigEndian.PutUint16(reverse[22:24], port)
		flags := source.Flags(forward[:])
		_, priority, slot := DecodeDataFlags(flags)
		if priority || slot == 0 || i < DataFlowSlotMax && used[slot] {
			t.Fatalf("connection %d: priority=%v slot=%d", i, priority, slot)
		}
		used[slot] = true
		exit.Observe(forward[:], flags)
		for range 3 {
			if exit.Flags(reverse[:]) != flags || source.Flags(forward[:]) != flags {
				t.Fatalf("connection %d lost its slot %d", i, slot)
			}
		}
	}
}

func TestLegacyDatagramEligibilityWithFlowHints(t *testing.T) {
	frame := make([]byte, DataWireOverhead+40)
	for _, flags := range []byte{dataFlagIP, EncodeDataFlags(true, false, 12), EncodeDataFlags(true, false, 64), EncodeDataFlags(true, true, 0)} {
		WriteHeader(frame, PacketData, flags)
		mesh := make([]byte, MeshCircuitHeaderSize+len(frame)+ControlAuthTagSize)
		WriteHeader(mesh, PacketMeshCircuitData, MeshCircuitAuthGMAC)
		copy(mesh[MeshCircuitHeaderSize:], frame)
		for _, pkt := range [][]byte{frame, mesh} {
			if !CarriesIPData(pkt) || LegacyDatagramEligible(pkt) != (flags == dataFlagIP) {
				t.Fatalf("flags %#x: modern=%v legacy=%v", flags, CarriesIPData(pkt), LegacyDatagramEligible(pkt))
			}
		}
	}
}
