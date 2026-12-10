package transport

import (
	"context"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func makeClassifiedDataFrame(priority bool, slot uint8, payloadSize int) []byte {
	pkt := make([]byte, protocol.DataHeaderSize+max(16, payloadSize))
	protocol.WriteHeader(pkt, protocol.PacketData, protocol.EncodeDataFlags(true, priority, slot))
	return pkt
}

func TestPeerBatchRetriesOnlyUnwrittenLaneSuffix(t *testing.T) {
	// Two authenticated sockets to the same endpoint. Slot 2's socket fails
	// after slot 1 was flushed. Retry must preserve order on slot 1's socket.
	d := NewTCPDriver(nil, nil, nil)
	defer d.Close()
	peer := types.PublicKey{3}
	const addr = "198.51.100.5:41923"
	g := &peerLaneGroup{peer: peer, retryAfter: map[string]time.Time{addr: time.Now().Add(time.Hour)}}
	d.lanes.byPeer = map[types.PublicKey]*peerLaneGroup{peer: g}
	writer, reader := net.Pipe()
	defer reader.Close()
	broken, closed := net.Pipe()
	_ = closed.Close()
	for i, conn := range []net.Conn{writer, broken} {
		tc := d.newPeerConn(addr, conn, false)
		tc.group, tc.laneIndex, tc.dialTarget = g, i, addr
		d.byID[tc.id] = tc
		if i == 0 {
			d.conns[addr] = tc
		} else {
			tc.extraLane = true
			d.extraConns++
		}
		g.conns = append(g.conns, tc)
		g.slots[i+1] = pinnedFlowSlot{conn: tc, lastSeen: time.Now()}
	}
	_ = reader.SetReadDeadline(time.Now().Add(3 * time.Second))
	result := make(chan []byte, 1)
	go func() {
		var got []byte
		for {
			frame, err := protocol.ReadFrame(reader)
			if err != nil {
				result <- got
				return
			}
			got = append(got, frame[len(frame)-1])
		}
	}()
	var pkts [][]byte
	for i, slot := range []uint8{1, 2, 1} {
		p := makeClassifiedDataFrame(false, slot, 1200)
		p[len(p)-1] = byte(i + 1)
		pkts = append(pkts, p)
	}
	if n, err := d.SendPeerBatch(t.Context(), peer, addr, pkts); n != len(pkts) || err != nil {
		t.Fatalf("mixed batch wrote %d frames: %v", n, err)
	}
	_ = writer.Close()
	if got := <-result; string(got) != "\x01\x02\x03" {
		t.Fatalf("expected each frame once and in order, got %v", got)
	}
}

func TestStreamLaneScalingFastLaneIsolationAndCap64(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	ln := &singleListener{
		addr:   pipeAddr("198.51.100.10:41923"),
		accept: make(chan net.Conn, 128),
		closed: make(chan struct{}),
	}
	var dialSeq atomic.Int32
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		seq := int(dialSeq.Add(1))
		cRaw, sRaw := net.Pipe()
		srcAddr := pipeAddr("198.51.100.1:" + strconv.Itoa(40000+seq))
		cConn := &boundPipeConn{Conn: cRaw, local: srcAddr, remote: pipeAddr(addr)}
		sConn := &boundPipeConn{Conn: sRaw, local: pipeAddr(addr), remote: srcAddr}
		select {
		case <-ln.closed:
			_ = cRaw.Close()
			_ = sRaw.Close()
			return nil, net.ErrClosed
		case ln.accept <- sConn:
			return cConn, nil
		case <-ctx.Done():
			_ = cRaw.Close()
			_ = sRaw.Close()
			return nil, ctx.Err()
		}
	}

	var rxMu sync.Mutex
	rxConnPriority := make(map[uint64]int)
	rxConnBulk := make(map[uint64]int)

	srv := newStreamDriver(types.ProtoAnyTLS, ln, dial, nil)
	srv.SetBatchHandler(func(pkts [][]byte, src types.Endpoint, connID uint64) {
		srv.MarkAuthenticated(src.Addr, connID)
		rxMu.Lock()
		for _, p := range pkts {
			prio, _ := protocol.ClassifyWireFrame(p)
			if prio {
				rxConnPriority[connID]++
			} else {
				rxConnBulk[connID]++
			}
		}
		rxMu.Unlock()
	})
	defer srv.Close()

	cli := newStreamDriver(types.ProtoAnyTLS, nil, dial, nil)
	defer cli.Close()

	peer := types.PublicKey{9, 9, 9}
	target := "198.51.100.10:41923"
	confirm := func(p types.PublicKey, ep types.Endpoint, id uint64) {
		nonce := cli.BeginLaneProbe(ep.Addr, id, p)
		if nonce == 0 || cli.ConfirmLaneProbe(ep.Addr, id, p, nonce^1) || !cli.ConfirmLaneProbe(ep.Addr, id, p, nonce) {
			t.Errorf("connection %d did not require its own challenge response", id)
		}
	}
	cli.SetLaneReadyHandler(confirm)
	awaitCount := func(want int) {
		t.Helper()
		for {
			cli.mu.RLock()
			g := cli.lanes.byPeer[peer]
			got := 0
			if g != nil {
				got = len(g.conns)
			}
			cli.mu.RUnlock()
			if got == want {
				return
			}
			if ctx.Err() != nil || got > want {
				t.Fatalf("authenticated lanes=%d want=%d", got, want)
			}
			time.Sleep(time.Millisecond)
		}
	}

	// 1. Light Ping/Priority traffic stays on 1 single connection.
	pingFrame := makeClassifiedDataFrame(true, 0, 48)
	for range 3 {
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{pingFrame}); err != nil {
			t.Fatalf("initial ping send: %v", err)
		}
	}
	primary, _, _ := cli.SelectPeerConn(peer, target, true, 0)
	confirm(peer, types.Endpoint{Proto: types.ProtoAnyTLS, Addr: target}, primary)
	if got := dialSeq.Load(); got != 1 {
		t.Fatalf("light priority traffic dialed %d connections, want 1", got)
	}

	// One application flow warms the entire baseline, without moving that flow.
	if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{makeClassifiedDataFrame(false, 1, 1280)}); err != nil {
		t.Fatal(err)
	}
	first, _, _ := cli.SelectPeerConn(peer, target, false, 1)
	for dialSeq.Load() < DefaultPeerStreamLanes && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if dialSeq.Load() != 6 || DefaultPeerStreamLanes != 6 {
		t.Fatalf("single download warmed %d connections; want 6", dialSeq.Load())
	}
	awaitCount(6)
	for slot := uint8(2); slot <= 8; slot++ {
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{makeClassifiedDataFrame(false, slot, 1280)}); err != nil {
			t.Fatal(err)
		}
		want := max(6, int32(slot)+1) // one reserved for control
		awaitCount(int(want))
		if got := dialSeq.Load(); got != want {
			t.Fatalf("flow %d: dialed %d connections, want %d", slot, got, want)
		}
	}

	// Drive 10 simultaneous flow slots, checking the ordinary 6..8 band as well
	// as growth past 8. A running download must stay on the original socket.
	for round := range 20 {
		for slot := uint8(1); slot <= 10; slot++ {
			bulkBatch := make([][]byte, 8)
			for i := range bulkBatch {
				bulkBatch[i] = makeClassifiedDataFrame(false, slot, 1280)
			}
			if _, err := cli.SendPeerBatch(ctx, peer, target, bulkBatch); err != nil {
				t.Fatalf("bulk send round=%d slot=%d: %v", round, slot, err)
			}
		}
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{pingFrame}); err != nil {
			t.Fatalf("concurrent ping send: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	dials := dialSeq.Load()
	if dials <= 8 || dials > MaxPeerStreamLanes {
		t.Fatalf("expected more than 8 (<= %d) under 10 saturated flows, got %d", MaxPeerStreamLanes, dials)
	}

	// Clear server stats and verify steady-state separation: priority frames hit a
	// connection that receives zero bulk frames, and pinned flows stay on stable lanes.
	rxMu.Lock()
	clear(rxConnPriority)
	clear(rxConnBulk)
	rxMu.Unlock()

	idA1, _, _ := cli.SelectPeerConn(peer, target, false, 1)
	idB1, _, _ := cli.SelectPeerConn(peer, target, false, 2)
	if idA1 == 0 || idB1 == 0 || idA1 == idB1 {
		t.Fatalf("distinct busy slots did not split across distinct lanes: slot1=%d slot2=%d", idA1, idB1)
	}
	idA2, _, _ := cli.SelectPeerConn(peer, target, false, 1)
	if idA2 != idA1 || idA2 != first {
		t.Fatalf("pinned flow slot hopped lanes in steady state: %d -> %d", idA1, idA2)
	}

	for range 5 {
		packets := [][]byte{pingFrame}
		for slot := uint8(1); slot <= 10; slot++ {
			packets = append(packets, makeClassifiedDataFrame(false, slot, 1200))
		}
		if _, err := cli.SendPeerBatch(ctx, peer, target, packets); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rxMu.Lock()
		pConns := len(rxConnPriority)
		bConns := len(rxConnBulk)
		rxMu.Unlock()
		if pConns >= 1 && bConns >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	rxMu.Lock()
	if len(rxConnPriority) == 0 {
		rxMu.Unlock()
		t.Fatal("no priority frames received")
	}
	for fastID := range rxConnPriority {
		if bulkOnFast := rxConnBulk[fastID]; bulkOnFast != 0 {
			rxMu.Unlock()
			t.Fatalf("fast lane %d was polluted by %d bulk frames", fastID, bulkOnFast)
		}
	}

	rxMu.Unlock()

	// Grow to the actual cap, including every pending dial.
	for slot := uint8(1); slot <= protocol.DataFlowSlotMax; slot++ {
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{makeClassifiedDataFrame(false, slot, 1200)}); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{pingFrame}); err != nil {
			t.Fatal(err)
		}
	}
	for dialSeq.Load() < MaxPeerStreamLanes && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	awaitCount(64)
	cli.mu.Lock()
	full := len(cli.lanes.byPeer[peer].conns)
	cli.mu.Unlock()
	if dialSeq.Load() != 64 || full != 64 {
		t.Fatalf("peak connections: dials=%d installed=%d, want 64", dialSeq.Load(), full)
	}
	in, other := net.Pipe()
	defer other.Close()
	inbound := "198.51.100.10:53121"
	if !cli.acceptConn(inbound, in) {
		t.Fatal("could not set up incoming connection for cap test")
	}
	id, _, _ := cli.SelectPeerConn(peer, inbound, true, 0)
	nonce := cli.BeginLaneProbe(inbound, id, peer)
	if nonce == 0 || cli.ConfirmLaneProbe(inbound, id, peer, nonce) {
		t.Fatal("incoming connection bypassed the combined 64-lane cap")
	}

	cli.reapIdleExtraLanes(time.Now().Add(extraLaneIdleTimeout + time.Second).UnixNano())
	cli.mu.Lock()
	remaining := len(cli.lanes.byPeer[peer].conns)
	cli.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("idle pool retained %d connections, want 1", remaining)
	}
}
