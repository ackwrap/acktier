package protocol

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPolicyDigestRoundTrip(t *testing.T) {
	var sender [32]byte
	_, _ = rand.Read(sender[:])
	digest := sha256.Sum256([]byte("signed-policy-v7"))

	pkt := EncodePolicyDigest(sender, 7, digest)
	if len(pkt) != PolicyDigestPacketSize {
		t.Fatalf("digest packet len = %d, want %d", len(pkt), PolicyDigestPacketSize)
	}

	got, err := DecodePolicyDigest(pkt)
	if err != nil {
		t.Fatalf("DecodePolicyDigest: %v", err)
	}
	if got.SenderKey != sender || got.Version != 7 || got.Digest != digest {
		t.Fatalf("decoded digest mismatch: got %+v", got)
	}

	// Truncated and wrong-type frames must be rejected.
	if _, err := DecodePolicyDigest(pkt[:len(pkt)-1]); err == nil {
		t.Fatal("expected truncated digest packet to fail")
	}
	badType := bytes.Clone(pkt)
	badType[2] = byte(PacketPing)
	if _, err := DecodePolicyDigest(badType); err == nil {
		t.Fatal("expected wrong packet type to fail")
	}
}

func TestPolicySnapshotChunkingAndReassembly(t *testing.T) {
	var sender [32]byte
	_, _ = rand.Read(sender[:])

	payload := make([]byte, 3250)
	_, _ = rand.Read(payload)

	frames, err := EncodePolicySnapshotChunks(sender, 12, payload, MaxPolicyChunkPayload)
	if err != nil {
		t.Fatalf("EncodePolicySnapshotChunks: %v", err)
	}
	if len(frames) != 4 {
		t.Fatalf("chunk count = %d, want 4", len(frames))
	}
	for i, f := range frames {
		if len(f) > PolicySnapshotHeaderSize+MaxPolicyChunkPayload {
			t.Fatalf("chunk %d exceeds UDP chunk bound: %d", i, len(f))
		}
	}

	// Deliver out of order with duplicates.
	reasm := NewSnapshotReassembler(8, 10*time.Second)
	now := time.Now()
	order := []int{2, 0, 2, 3, 1}
	var assembled []byte
	var complete bool
	for step, idx := range order {
		ch, err := DecodePolicySnapshotChunk(frames[idx])
		if err != nil {
			t.Fatalf("DecodePolicySnapshotChunk(%d): %v", idx, err)
		}
		assembled, complete, err = reasm.Add(ch, now)
		if err != nil {
			t.Fatalf("Add(step=%d, idx=%d): %v", step, idx, err)
		}
		if step < len(order)-1 && complete {
			t.Fatalf("completed early at step %d", step)
		}
	}
	if !complete {
		t.Fatal("expected snapshot reassembly to complete")
	}
	if !bytes.Equal(assembled, payload) {
		t.Fatal("reassembled payload does not match original")
	}
}

func TestPolicySnapshotSingleChunkStream(t *testing.T) {
	var sender [32]byte
	_, _ = rand.Read(sender[:])

	payload := make([]byte, 4096)
	_, _ = rand.Read(payload)

	frames, err := EncodePolicySnapshotChunks(sender, 3, payload, MaxFrameSize-PolicySnapshotHeaderSize)
	if err != nil {
		t.Fatalf("EncodePolicySnapshotChunks(stream): %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("expected 1 single-chunk stream frame, got %d", len(frames))
	}
	ch, err := DecodePolicySnapshotChunk(frames[0])
	if err != nil {
		t.Fatalf("DecodePolicySnapshotChunk: %v", err)
	}
	reasm := NewSnapshotReassembler(4, time.Second)
	got, complete, err := reasm.Add(ch, time.Now())
	if err != nil || !complete || !bytes.Equal(got, payload) {
		t.Fatalf("single-chunk reassembly failed: complete=%v err=%v", complete, err)
	}
}

func TestPolicySnapshotLimitsAndConcurrency(t *testing.T) {
	var sender [32]byte
	_, _ = rand.Read(sender[:])

	// Empty payload rejected.
	if _, err := EncodePolicySnapshotChunks(sender, 1, nil, 0); !errors.Is(err, ErrPolicyEmptyPayload) {
		t.Fatalf("expected ErrPolicyEmptyPayload, got %v", err)
	}
	// Oversized payload > 256 KiB rejected.
	tooBig := make([]byte, MaxPolicySnapshotBytes+1)
	if _, err := EncodePolicySnapshotChunks(sender, 1, tooBig, 0); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	// Reassembler enforces bounded entry count and TTL eviction.
	reasm := NewSnapshotReassembler(2, 5*time.Second)
	t0 := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	for v := uint64(1); v <= 5; v++ {
		_, complete, err := reasm.Add(PolicySnapshotChunk{
			SenderKey:  sender,
			Version:    v,
			ChunkIndex: 0,
			ChunkTotal: 2,
			Payload:    []byte("part0"),
		}, t0.Add(time.Duration(v)*time.Millisecond))
		if err != nil || complete {
			t.Fatalf("unexpected Add result for v=%d: complete=%v err=%v", v, complete, err)
		}
	}
	reasm.mu.Lock()
	if len(reasm.entries) > 2 {
		t.Fatalf("reassembler exceeded maxEntries: %d", len(reasm.entries))
	}
	reasm.mu.Unlock()

	// Concurrent additions for distinct versions remain race-free.
	var wg sync.WaitGroup
	for v := uint64(10); v < 20; v++ {
		wg.Add(1)
		go func(ver uint64) {
			defer wg.Done()
			data := bytes.Repeat([]byte{byte(ver)}, 1850)
			frames, err := EncodePolicySnapshotChunks(sender, ver, data, MaxPolicyChunkPayload)
			if err != nil {
				t.Errorf("encode v=%d: %v", ver, err)
				return
			}
			for _, f := range frames {
				ch, err := DecodePolicySnapshotChunk(f)
				if err != nil {
					t.Errorf("decode v=%d: %v", ver, err)
					return
				}
				_, _, _ = reasm.Add(ch, t0.Add(time.Minute))
			}
		}(v)
	}
	wg.Wait()
}
