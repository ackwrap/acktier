package protocol_test

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"io"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

type countedFrameWriter struct {
	bytes.Buffer
	writes  int
	failAt  int
	partial int
}

func (w *countedFrameWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failAt {
		n, _ := w.Buffer.Write(p[:max(1, w.partial)])
		return n, io.ErrClosedPipe
	}
	return w.Buffer.Write(p)
}

func TestWriteFrames(t *testing.T) {
	frames := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
	out := &countedFrameWriter{}
	n, err := protocol.WriteFrames(bufio.NewWriterSize(out, 64), frames)
	if err != nil || n != len(frames) || out.writes != 1 {
		t.Fatalf("batch: wrote %d frames in %d calls, err=%v", n, out.writes, err)
	}
	for _, want := range frames {
		got, err := protocol.ReadFrame(out)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("frame=%q err=%v, want %q", got, err, want)
		}
	}
	out = &countedFrameWriter{failAt: 2}
	n, err = protocol.WriteFrames(bufio.NewWriterSize(out, 15), frames)
	if err != io.ErrClosedPipe || n != 2 || out.writes != 2 {
		t.Fatalf("partial batch: wrote %d frames in %d calls, err=%v", n, out.writes, err)
	}
	for _, bufSize := range []int{15, 64} {
		out = &countedFrameWriter{failAt: 1, partial: 9} // first frame plus second frame's length prefix
		n, err = protocol.WriteFrames(bufio.NewWriterSize(out, bufSize), frames)
		if err != io.ErrClosedPipe || n != 1 {
			t.Fatalf("partial flush with buffer %d: sent=%d err=%v, want one complete frame", bufSize, n, err)
		}
	}
}

func TestWireRoundTrip(t *testing.T) {
	privA, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("gen key A: %v", err)
	}
	privB, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("gen key B: %v", err)
	}
	pubA := privA.Public()
	pubB := privB.Public()

	// Verify ECDH symmetry
	secA, err := privA.SharedSecret(pubB)
	if err != nil {
		t.Fatalf("ecdh A: %v", err)
	}
	secB, err := privB.SharedSecret(pubA)
	if err != nil {
		t.Fatalf("ecdh B: %v", err)
	}
	if secA != secB {
		t.Fatalf("shared secrets mismatch")
	}

	// Test DataPacket + RelayForward + Stream Frame
	inner := protocol.EncodeDataPacket(pubA, 42, []byte("ciphertext-payload"))
	relayed := protocol.EncodeRelayForward(protocol.DefaultHopTTL, pubA, pubB, inner)

	var stream bytes.Buffer
	if err := protocol.WriteFrame(&stream, relayed); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	gotFrame, err := protocol.ReadFrame(&stream)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}

	ttl, src, dst, gotInner, err := protocol.DecodeRelayForward(gotFrame)
	if err != nil {
		t.Fatalf("decode relay forward: %v", err)
	}
	if ttl != protocol.DefaultHopTTL || src != pubA || dst != pubB {
		t.Fatalf("unexpected relay metadata: ttl=%d src=%s dst=%s", ttl, src, dst)
	}

	prefix, counter, ct, err := protocol.DecodeDataPacket(gotInner)
	if err != nil {
		t.Fatalf("decode data packet: %v", err)
	}
	if counter != 42 || string(ct) != "ciphertext-payload" {
		t.Fatalf("unexpected data payload: counter=%d ct=%q", counter, ct)
	}
	var wantPrefix [8]byte
	copy(wantPrefix[:], pubA[:8])
	if prefix != wantPrefix {
		t.Fatalf("prefix mismatch")
	}

	// Test ProbePacket
	now := time.Now().UnixNano()
	probe := protocol.EncodeProbePacket(protocol.PacketPong, pubB, 99, now, "203.0.113.10:51820")
	pType, sender, probeID, txNano, obs, err := protocol.DecodeProbePacket(probe)
	if err != nil {
		t.Fatalf("decode probe: %v", err)
	}
	if pType != protocol.PacketPong || sender != pubB || probeID != 99 || txNano != now || obs != "203.0.113.10:51820" {
		t.Fatalf("unexpected probe decoded values")
	}
}

func TestMeshFrameAuthenticatesThePreviousHopAndRecipient(t *testing.T) {
	previous := types.PublicKey{1}
	recipient := types.PublicKey{2}
	target := types.PublicKey{3}
	sign := func(data []byte) ([protocol.ControlAuthTagSize]byte, error) {
		mac := hmac.New(sha256.New, []byte("test only"))
		_, _ = mac.Write(data)
		return [protocol.ControlAuthTagSize]byte(mac.Sum(nil)), nil
	}
	verify := func(hop types.PublicKey, frame []byte, tag [protocol.ControlAuthTagSize]byte) bool {
		expected, _ := sign(frame)
		return hop == previous && hmac.Equal(expected[:], tag[:])
	}
	want := protocol.MeshForward{
		TTL: protocol.DefaultHopTTL, Previous: previous, Source: previous, Target: target,
		SentAt: time.Now().Unix(), Sequence: 1, Inner: []byte("opaque"),
	}
	pkt, err := protocol.EncodeMeshForward(want, recipient, sign)
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.DecodeAndVerifyMeshForward(pkt, recipient, verify)
	if err != nil || got.Previous != previous || got.Source != want.Source || got.Target != target || !bytes.Equal(got.Inner, want.Inner) {
		t.Fatalf("mesh frame did not round trip: %v", err)
	}
	if _, err := protocol.DecodeAndVerifyMeshForward(pkt, target, verify); err == nil {
		t.Fatal("frame was accepted by a different recipient")
	}
	pkt[3]--
	if _, err := protocol.DecodeAndVerifyMeshForward(pkt, recipient, verify); err == nil {
		t.Fatal("TTL modification was not detected")
	}
}

func TestMeshBoundAndFastWireRoundTrip(t *testing.T) {
	hopA := types.PublicKey{1}
	hopB := types.PublicKey{2}
	target := types.PublicKey{3}
	inner := bytes.Repeat([]byte{0xAB}, 64)

	// PacketMeshBound: initial hop requires boundPeer == Source.
	boundPkt, err := protocol.EncodeMeshBoundInto(nil, protocol.MeshForward{
		TTL: protocol.DefaultHopTTL, Source: hopA, Target: target, Inner: inner,
	})
	if err != nil {
		t.Fatalf("encode mesh bound: %v", err)
	}
	frame, err := protocol.DecodeMeshBound(boundPkt, hopA)
	if err != nil {
		t.Fatalf("decode mesh bound: %v", err)
	}
	if frame.TTL != protocol.DefaultHopTTL || frame.Previous != hopA || frame.Source != hopA || frame.Target != target || !bytes.Equal(frame.Inner, inner) {
		t.Fatalf("unexpected bound frame: %+v", frame)
	}
	if _, err := protocol.DecodeMeshBound(boundPkt, hopB); err == nil {
		t.Fatal("initial-hop bound frame accepted from mismatched bound peer")
	}
	// Transit hop (TTL < DefaultHopTTL) allows boundPeer != Source.
	transitPkt, err := protocol.EncodeMeshBoundInto(nil, protocol.MeshForward{
		TTL: protocol.DefaultHopTTL - 1, Source: hopA, Target: target, Inner: inner,
	})
	if err != nil {
		t.Fatalf("encode transit mesh bound: %v", err)
	}
	transitFrame, err := protocol.DecodeMeshBound(transitPkt, hopB)
	if err != nil || transitFrame.Previous != hopB || transitFrame.Source != hopA {
		t.Fatalf("decode transit mesh bound: %v", err)
	}

	// PacketMeshFast: header + prefix authenticated, in-place re-encode preserves inner.
	signFast := func(recipient types.PublicKey, sentAt int64, seq uint64, headerAndPrefix []byte) ([protocol.ControlAuthTagSize]byte, error) {
		mac := hmac.New(sha256.New, append([]byte("fast-key-"), recipient[:]...))
		_, _ = mac.Write(headerAndPrefix)
		var tag [protocol.ControlAuthTagSize]byte
		copy(tag[:], mac.Sum(nil))
		return tag, nil
	}
	verifyFast := func(expectedPrev, localRecipient types.PublicKey) func(types.PublicKey, int64, uint64, []byte, [protocol.ControlAuthTagSize]byte) bool {
		return func(peer types.PublicKey, sentAt int64, seq uint64, headerAndPrefix []byte, tag [protocol.ControlAuthTagSize]byte) bool {
			if peer != expectedPrev {
				return false
			}
			want, _ := signFast(localRecipient, sentAt, seq, headerAndPrefix)
			return hmac.Equal(want[:], tag[:])
		}
	}

	fastIn := protocol.MeshForward{
		TTL: protocol.DefaultHopTTL, Previous: hopA, Source: hopA, Target: target,
		SentAt: 1700000001, Sequence: 7, Inner: append([]byte(nil), inner...),
	}
	fastPkt, err := protocol.EncodeMeshFastInto(nil, fastIn, hopB, signFast)
	if err != nil {
		t.Fatalf("encode mesh fast: %v", err)
	}
	gotFast, err := protocol.DecodeMeshFastWithVerifier(fastPkt, verifyFast(hopA, hopB))
	if err != nil {
		t.Fatalf("decode mesh fast: %v", err)
	}
	if gotFast.TTL != fastIn.TTL || gotFast.Previous != hopA || gotFast.Source != hopA || gotFast.Target != target || !bytes.Equal(gotFast.Inner, inner) {
		t.Fatalf("unexpected fast frame: %+v", gotFast)
	}
	// Tampering header TTL must fail.
	badHdr := append([]byte(nil), fastPkt...)
	badHdr[3]--
	if _, err := protocol.DecodeMeshFastWithVerifier(badHdr, verifyFast(hopA, hopB)); err == nil {
		t.Fatal("fast frame header tamper was not detected")
	}
	// Tampering authenticated prefix of Inner must fail.
	badPrefix := append([]byte(nil), fastPkt...)
	badPrefix[116] ^= 0xFF
	if _, err := protocol.DecodeMeshFastWithVerifier(badPrefix, verifyFast(hopA, hopB)); err == nil {
		t.Fatal("fast frame inner prefix tamper was not detected")
	}
	// Tampering tail byte of Inner must ALSO fail (full-frame integrity).
	badTail := append([]byte(nil), fastPkt...)
	badTail[len(badTail)-protocol.ControlAuthTagSize-1] ^= 0x55
	if _, err := protocol.DecodeMeshFastWithVerifier(badTail, verifyFast(hopA, hopB)); err == nil {
		t.Fatal("fast frame inner tail tamper was not detected")
	}
	// In-place re-encode for next hop B -> target.
	reFrameIn := protocol.MeshForward{
		TTL: protocol.DefaultHopTTL - 1, Previous: hopB, Source: hopA, Target: target,
		SentAt: 1700000002, Sequence: 8,
	}
	rePkt, err := protocol.ReencodeMeshFastInPlace(fastPkt, reFrameIn, target, signFast)
	if err != nil {
		t.Fatalf("reencode mesh fast in-place: %v", err)
	}
	reFrame, err := protocol.DecodeMeshFastWithVerifier(rePkt, verifyFast(hopB, target))
	if err != nil {
		t.Fatalf("decode reencoded mesh fast: %v", err)
	}
	if reFrame.TTL != protocol.DefaultHopTTL-1 || reFrame.Previous != hopB || reFrame.Source != hopA || reFrame.Target != target || !bytes.Equal(reFrame.Inner, inner) {
		t.Fatalf("unexpected reencoded fast frame: %+v", reFrame)
	}

	// PacketMeshBind round-trip and tamper check.
	var salt [protocol.MeshBindSaltSize]byte
	copy(salt[:], "0123456789abcdef")
	ekm := [32]byte{9, 8, 7, 6}
	signBind := func(next types.PublicKey, body []byte) ([protocol.ControlAuthTagSize]byte, error) {
		mac := hmac.New(sha256.New, append([]byte("bind-"), next[:]...))
		_, _ = mac.Write(body)
		return [protocol.ControlAuthTagSize]byte(mac.Sum(nil)), nil
	}
	verifyBind := func(sender types.PublicKey, body []byte, tag [protocol.ControlAuthTagSize]byte) bool {
		want, _ := signBind(hopB, body)
		return sender == hopA && hmac.Equal(want[:], tag[:])
	}
	bindIn := protocol.MeshBind{
		IsAck: true, HasEKM: true, Sender: hopA, SentAt: 1700000005, Sequence: 11,
		TxSalt: salt, EKMProof: protocol.HashMeshBindEKM(ekm),
	}
	bindPkt, err := protocol.EncodeMeshBind(bindIn, hopB, signBind)
	if err != nil {
		t.Fatalf("encode mesh bind: %v", err)
	}
	gotBind, err := protocol.DecodeMeshBindWithVerifier(bindPkt, verifyBind)
	if err != nil || !gotBind.IsAck || !gotBind.HasEKM || gotBind.TxSalt != salt || gotBind.EKMProof != bindIn.EKMProof {
		t.Fatalf("decode mesh bind mismatch: %+v err=%v", gotBind, err)
	}
	bindPkt[70] ^= 1
	if _, err := protocol.DecodeMeshBindWithVerifier(bindPkt, verifyBind); err == nil {
		t.Fatal("mesh bind EKM tamper was not detected")
	}
}

func TestReadFrameIntoAndMTUProbeWire(t *testing.T) {
	// ReadFrameInto reuses caller buffer with 0 alloc when large enough.
	var buf bytes.Buffer
	want := []byte("hello-zero-alloc-frame")
	if err := protocol.WriteFrame(&buf, want); err != nil {
		t.Fatal(err)
	}
	slab := make([]byte, 64)
	got, err := protocol.ReadFrameInto(&buf, slab)
	if err != nil || !bytes.Equal(got, want) || &got[0] != &slab[0] {
		t.Fatalf("ReadFrameInto did not reuse slab: got=%q err=%v", got, err)
	}

	// EncodeRelayForwardInto reuses caller buffer.
	src, dst := types.PublicKey{1}, types.PublicKey{2}
	relayBuf := make([]byte, 256)
	relayed := protocol.EncodeRelayForwardInto(relayBuf, protocol.DefaultHopTTL, src, dst, want)
	if &relayed[0] != &relayBuf[0] {
		t.Fatal("EncodeRelayForwardInto did not reuse dstBuf")
	}
	ttl, gSrc, gDst, gInner, err := protocol.DecodeRelayForward(relayed)
	if err != nil || ttl != protocol.DefaultHopTTL || gSrc != src || gDst != dst || !bytes.Equal(gInner, want) {
		t.Fatalf("DecodeRelayForward mismatch: %v", err)
	}

	// PacketMTUProbe exact padded size + Ack round-trip.
	sign := func(next types.PublicKey, body []byte) ([protocol.ControlAuthTagSize]byte, error) {
		mac := hmac.New(sha256.New, append([]byte("mtu-"), next[:]...))
		_, _ = mac.Write(body)
		return [protocol.ControlAuthTagSize]byte(mac.Sum(nil)), nil
	}
	verify := func(expectedSender, local types.PublicKey) func(types.PublicKey, []byte, [protocol.ControlAuthTagSize]byte) bool {
		return func(sender types.PublicKey, body []byte, tag [protocol.ControlAuthTagSize]byte) bool {
			wantTag, _ := sign(local, body)
			return sender == expectedSender && hmac.Equal(wantTag[:], tag[:])
		}
	}
	probe := protocol.MTUProbe{Sender: src, ProbeID: 42, TargetMTU: 1400, SentAt: 1700000000}
	probePkt, err := protocol.EncodeMTUProbe(probe, dst, sign)
	if err != nil {
		t.Fatalf("EncodeMTUProbe: %v", err)
	}
	if len(probePkt) != 1400+protocol.DataWireOverhead {
		t.Fatalf("MTU probe wire len=%d, want %d", len(probePkt), 1400+protocol.DataWireOverhead)
	}
	gotProbe, err := protocol.DecodeMTUProbeWithVerifier(probePkt, verify(src, dst))
	if err != nil || gotProbe != probe {
		t.Fatalf("DecodeMTUProbe mismatch: %+v err=%v", gotProbe, err)
	}
	ack := protocol.MTUProbe{Sender: dst, ProbeID: 42, TargetMTU: 1400, SentAt: 1700000000}
	ackPkt, err := protocol.EncodeMTUProbeAck(ack, src, sign)
	if err != nil {
		t.Fatalf("EncodeMTUProbeAck: %v", err)
	}
	gotAck, err := protocol.DecodeMTUProbeAckWithVerifier(ackPkt, verify(dst, src))
	if err != nil || gotAck != ack {
		t.Fatalf("DecodeMTUProbeAck mismatch: %+v err=%v", gotAck, err)
	}
	// Tampering probe padding must fail auth.
	probePkt[500] ^= 1
	if _, err := protocol.DecodeMTUProbeWithVerifier(probePkt, verify(src, dst)); err == nil {
		t.Fatal("tampered MTU probe padding was accepted")
	}
}

func TestMeshSourceRouteFramingAndCircuitSetup(t *testing.T) {
	hopA, hopB, hopD, target := types.PublicKey{1}, types.PublicKey{2}, types.PublicKey{4}, types.PublicKey{9}
	inner := protocol.EncodeDataPacket(hopA, 1, []byte("0123456789abcdef-payload"))
	route := []protocol.MeshRouteHop{
		{Peer: hopD, Proto: types.ProtoTCP},
		{Peer: types.PublicKey{}, Proto: types.ProtoHY2},
	}

	signHop := func(next types.PublicKey, body []byte) ([protocol.ControlAuthTagSize]byte, error) {
		mac := hmac.New(sha256.New, append([]byte("sr-"), next[:]...))
		_, _ = mac.Write(body)
		return [protocol.ControlAuthTagSize]byte(mac.Sum(nil)), nil
	}
	verifyHop := func(expectedPrev, local types.PublicKey) func(types.PublicKey, []byte, [protocol.ControlAuthTagSize]byte) bool {
		return func(prev types.PublicKey, body []byte, tag [protocol.ControlAuthTagSize]byte) bool {
			want, _ := signHop(local, body)
			return prev == expectedPrev && hmac.Equal(want[:], tag[:])
		}
	}

	frame := protocol.MeshForward{
		TTL: protocol.DefaultHopTTL, Previous: hopA, Source: hopA, Target: target,
		SentAt: 1700000100, Sequence: 5, Route: route, Inner: inner,
	}

	// 1. PacketMeshForward with source route + tamper rejection.
	fwdWire, err := protocol.EncodeMeshForwardWithSigner(frame, hopB, signHop)
	if err != nil {
		t.Fatalf("EncodeMeshForwardWithSigner: %v", err)
	}
	gotFwd, err := protocol.DecodeMeshForwardWithVerifier(fwdWire, verifyHop(hopA, hopB))
	if err != nil || len(gotFwd.Route) != 2 || gotFwd.Route[0].Peer != hopD || gotFwd.Route[0].Proto != types.ProtoTCP ||
		gotFwd.Route[1].Proto != types.ProtoHY2 || !bytes.Equal(gotFwd.Inner, inner) {
		t.Fatalf("DecodeMeshForwardWithVerifier source route mismatch: %+v err=%v", gotFwd, err)
	}
	fwdWire[117] ^= 0x01 // tamper encoded source-route hop byte
	if _, err := protocol.DecodeMeshForwardWithVerifier(fwdWire, verifyHop(hopA, hopB)); err == nil {
		t.Fatal("tampered source route in PacketMeshForward was accepted")
	}

	// 2. PacketMeshFast & PacketMeshBound round-trip (including compact 2-byte final hop).
	signFast := func(next types.PublicKey, _ int64, _ uint64, body []byte) ([protocol.ControlAuthTagSize]byte, error) {
		return signHop(next, body)
	}
	verifyFast := func(prev types.PublicKey, _ int64, _ uint64, body []byte, tag [protocol.ControlAuthTagSize]byte) bool {
		return verifyHop(hopA, hopB)(prev, body, tag)
	}
	twoHopFrame := frame
	twoHopFrame.Route = []protocol.MeshRouteHop{{Proto: types.ProtoHY2}}
	fastWire, err := protocol.EncodeMeshFastInto(nil, twoHopFrame, hopB, signFast)
	if err != nil {
		t.Fatalf("EncodeMeshFastInto: %v", err)
	}
	// Compact 2-hop source route adds exactly 2 bytes over baseline PacketMeshFast.
	baseFrame := twoHopFrame
	baseFrame.Route = nil
	baseWire, _ := protocol.EncodeMeshFastInto(nil, baseFrame, hopB, signFast)
	if len(fastWire)-len(baseWire) != 2 {
		t.Fatalf("expected 2-byte compact source route overhead, got %d", len(fastWire)-len(baseWire))
	}
	gotFast, err := protocol.DecodeMeshFastWithVerifier(fastWire, verifyFast)
	if err != nil || len(gotFast.Route) != 1 || gotFast.Route[0].Proto != types.ProtoHY2 || !bytes.Equal(gotFast.Inner, inner) {
		t.Fatalf("DecodeMeshFastWithVerifier mismatch: %+v err=%v", gotFast, err)
	}

	boundWire, err := protocol.EncodeMeshBoundInto(nil, frame)
	if err != nil {
		t.Fatalf("EncodeMeshBoundInto: %v", err)
	}
	gotBound, err := protocol.DecodeMeshBound(boundWire, hopA)
	if err != nil || len(gotBound.Route) != 2 || gotBound.Route[0].Peer != hopD || gotBound.Route[1].Proto != types.ProtoHY2 {
		t.Fatalf("DecodeMeshBound mismatch: %+v err=%v", gotBound, err)
	}

	// 3. PacketMeshCircuitSetup source route round-trip + tamper rejection.
	setup := protocol.MeshCircuitSetup{
		MeshCircuitRoute: protocol.NewMeshCircuitRoute(hopA, target, protocol.DefaultHopTTL, route),
		Phase:            protocol.MeshCircuitOpen,
		Sender:           hopA,
		SentAt:           1700000200,
		Nonce:            [16]byte{1, 2, 3, 4},
	}
	setupWire, err := protocol.EncodeMeshCircuitSetup(setup, hopB, signHop)
	if err != nil {
		t.Fatalf("EncodeMeshCircuitSetup: %v", err)
	}
	gotSetup, err := protocol.DecodeMeshCircuitSetup(setupWire, verifyHop(hopA, hopB))
	if err != nil || gotSetup.MeshCircuitRoute != setup.MeshCircuitRoute {
		t.Fatalf("DecodeMeshCircuitSetup mismatch: %+v want %+v err=%v", gotSetup, setup, err)
	}
	setupWire[141] ^= 0x01
	if _, err := protocol.DecodeMeshCircuitSetup(setupWire, verifyHop(hopA, hopB)); err == nil {
		t.Fatal("tampered circuit setup source route was accepted")
	}

	// 4. Return trail round-trip across MeshForward, MeshFast, MeshBound, and MeshCircuitSetup.
	retTrail := []protocol.MeshRouteHop{
		{Peer: hopB, Proto: types.ProtoTCP},
		{Proto: types.ProtoUDP},
	}
	retFrame := protocol.MeshForward{
		TTL: protocol.DefaultHopTTL - 1, Previous: hopD, Source: hopA, Target: target,
		SentAt: 1700000300, Sequence: 9, Route: []protocol.MeshRouteHop{{Proto: types.ProtoAnyTLS}},
		Return: retTrail, Inner: inner,
	}
	if w, err := protocol.EncodeMeshForwardWithSigner(retFrame, target, signHop); err != nil {
		t.Fatalf("EncodeMeshForwardWithSigner return trail: %v", err)
	} else if got, err := protocol.DecodeMeshForwardWithVerifier(w, verifyHop(hopD, target)); err != nil ||
		len(got.Return) != 2 || got.Return[0].Peer != hopB || got.Return[0].Proto != types.ProtoTCP || got.Return[1].Proto != types.ProtoUDP {
		t.Fatalf("DecodeMeshForwardWithVerifier return trail mismatch: %+v err=%v", got, err)
	}
	verifyFastD := func(prev types.PublicKey, _ int64, _ uint64, body []byte, tag [protocol.ControlAuthTagSize]byte) bool {
		return verifyHop(hopD, target)(prev, body, tag)
	}
	if w, err := protocol.EncodeMeshFastInto(nil, retFrame, target, signFast); err != nil {
		t.Fatalf("EncodeMeshFastInto return trail: %v", err)
	} else if got, err := protocol.DecodeMeshFastWithVerifier(w, verifyFastD); err != nil ||
		len(got.Return) != 2 || got.Return[0].Peer != hopB || got.Return[1].Proto != types.ProtoUDP {
		t.Fatalf("DecodeMeshFastWithVerifier return trail mismatch: %+v err=%v", got, err)
	}
	if w, err := protocol.EncodeMeshBoundInto(nil, retFrame); err != nil {
		t.Fatalf("EncodeMeshBoundInto return trail: %v", err)
	} else if got, err := protocol.DecodeMeshBound(w, hopD); err != nil ||
		len(got.Return) != 2 || got.Return[0].Peer != hopB || got.Return[1].Proto != types.ProtoUDP {
		t.Fatalf("DecodeMeshBound return trail mismatch: %+v err=%v", got, err)
	}
	retSetup := protocol.MeshCircuitSetup{
		MeshCircuitRoute: protocol.NewMeshCircuitRoute(hopA, target, protocol.DefaultHopTTL-1, retFrame.Route, retTrail...),
		Phase:            protocol.MeshCircuitOpen,
		Sender:           hopD,
		SentAt:           1700000300,
		Nonce:            [16]byte{5, 6, 7, 8},
	}
	if w, err := protocol.EncodeMeshCircuitSetup(retSetup, target, signHop); err != nil {
		t.Fatalf("EncodeMeshCircuitSetup return trail: %v", err)
	} else if got, err := protocol.DecodeMeshCircuitSetup(w, verifyHop(hopD, target)); err != nil || got.MeshCircuitRoute != retSetup.MeshCircuitRoute {
		t.Fatalf("DecodeMeshCircuitSetup return trail mismatch: %+v want %+v err=%v", got, retSetup, err)
	}

	// 5. StrictReturn flag round-trip across MeshForward, MeshFast, MeshBound, and MeshCircuitSetup.
	retFrame.StrictReturn = true
	if w, err := protocol.EncodeMeshForwardWithSigner(retFrame, target, signHop); err != nil {
		t.Fatalf("EncodeMeshForwardWithSigner strict: %v", err)
	} else if got, err := protocol.DecodeMeshForwardWithVerifier(w, verifyHop(hopD, target)); err != nil || !got.StrictReturn {
		t.Fatalf("DecodeMeshForwardWithVerifier strict=%v err=%v", got.StrictReturn, err)
	}
	if w, err := protocol.EncodeMeshFastInto(nil, retFrame, target, signFast); err != nil {
		t.Fatalf("EncodeMeshFastInto strict: %v", err)
	} else if got, err := protocol.DecodeMeshFastWithVerifier(w, verifyFastD); err != nil || !got.StrictReturn {
		t.Fatalf("DecodeMeshFastWithVerifier strict=%v err=%v", got.StrictReturn, err)
	}
	if w, err := protocol.EncodeMeshBoundInto(nil, retFrame); err != nil {
		t.Fatalf("EncodeMeshBoundInto strict: %v", err)
	} else if got, err := protocol.DecodeMeshBound(w, hopD); err != nil || !got.StrictReturn {
		t.Fatalf("DecodeMeshBound strict=%v err=%v", got.StrictReturn, err)
	}
	retSetup.StrictReturn = true
	if w, err := protocol.EncodeMeshCircuitSetup(retSetup, target, signHop); err != nil {
		t.Fatalf("EncodeMeshCircuitSetup strict: %v", err)
	} else if got, err := protocol.DecodeMeshCircuitSetup(w, verifyHop(hopD, target)); err != nil || !got.StrictReturn || got.MeshCircuitRoute != retSetup.MeshCircuitRoute {
		t.Fatalf("DecodeMeshCircuitSetup strict mismatch: %+v want %+v err=%v", got, retSetup, err)
	}
}
