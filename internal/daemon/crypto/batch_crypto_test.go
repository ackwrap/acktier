package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestParallelBatchSealAndOpenWithReplayDetection(t *testing.T) {
	a, b := newControlTestManager(t), newControlTestManager(t)
	aKey, bKey := a.LocalPublicKey(), b.LocalPublicKey()
	a.SetAuthorizedPeers([]types.PublicKey{bKey})
	b.SetAuthorizedPeers([]types.PublicKey{aKey})

	initPkt, err := a.InitiateHandshake(bKey)
	if err != nil {
		t.Fatal(err)
	}
	_, ackPkt, _, err := b.HandleHandshakeInit(initPkt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.HandleHandshakeAck(ackPkt); err != nil {
		t.Fatal(err)
	}

	const count = 48
	plains := make([][]byte, count)
	sealDsts := make([][]byte, count)
	sealed := make([][]byte, count)
	for i := range count {
		plains[i] = bytes.Repeat([]byte{byte(i + 1)}, 1280)
		sealDsts[i] = make([]byte, 2048)
	}

	n, err := a.SealPacketBatchInto(bKey, plains, sealDsts, sealed)
	if err != nil || n != count {
		t.Fatalf("SealPacketBatchInto: n=%d err=%v", n, err)
	}

	// Inject a duplicate frame (same counter as frame 5) and a tampered frame (frame 10) into the batch.
	wireIn := make([][]byte, count+1)
	copy(wireIn, sealed)
	wireIn[count] = bytes.Clone(sealed[5])
	wireIn[10] = bytes.Clone(sealed[10])
	wireIn[10][len(wireIn[10])-1] ^= 0xFF

	openDsts := make([][]byte, len(wireIn))
	for i := range openDsts {
		buf := make([]byte, 2048)
		openDsts[i] = buf[protocol.DataHeaderSize:protocol.DataHeaderSize]
	}
	outPeers := make([]types.PublicKey, len(wireIn))
	outPlains := make([][]byte, len(wireIn))
	outErrs := make([]error, len(wireIn))

	b.OpenPacketBatchInto(wireIn, openDsts, outPeers, outPlains, outErrs)

	for i := range count {
		if i == 10 {
			if outErrs[i] == nil {
				t.Fatal("tampered frame 10 was accepted")
			}
			continue
		}
		if outErrs[i] != nil || outPeers[i] != aKey || !bytes.Equal(outPlains[i], plains[i]) {
			t.Fatalf("frame %d failed: peer=%v err=%v", i, outPeers[i], outErrs[i])
		}
	}
	if !errors.Is(outErrs[count], ErrReplayPacket) {
		t.Fatalf("duplicate frame in same batch: err=%v, want ErrReplayPacket", outErrs[count])
	}
}
