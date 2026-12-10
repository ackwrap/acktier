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

	// 1. Light Ping/Priority traffic stays on 1 single connection.
	pingFrame := makeClassifiedDataFrame(true, 0, 48)
	for range 3 {
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{pingFrame}); err != nil {
			t.Fatalf("initial ping send: %v", err)
		}
	}
	if got := dialSeq.Load(); got != 1 {
		t.Fatalf("light priority traffic dialed %d connections, want 1", got)
	}

	// 2. Drive 10 concurrent heavy flows: pool must scale past 8 (up to >8..64) while
	// keeping 1 dedicated Fast Lane completely free of bulk traffic once established.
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
	if dials <= SoftPeerStreamLanes || dials > MaxPeerStreamLanes {
		t.Fatalf("expected pool to scale past %d (<= %d) under 10 saturated flows, got %d connections",
			SoftPeerStreamLanes, MaxPeerStreamLanes, dials)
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
	if idA2 != idA1 {
		t.Fatalf("pinned flow slot hopped lanes in steady state: %d -> %d", idA1, idA2)
	}

	for range 5 {
		if _, err := cli.SendPeerBatch(ctx, peer, target, [][]byte{
			pingFrame,
			makeClassifiedDataFrame(false, 1, 1200),
			makeClassifiedDataFrame(false, 2, 1200),
		}); err != nil {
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
	defer rxMu.Unlock()
	if len(rxConnPriority) != 1 {
		t.Fatalf("expected priority traffic on 1 dedicated fast lane, got %v", rxConnPriority)
	}
	for fastID := range rxConnPriority {
		if bulkOnFast := rxConnBulk[fastID]; bulkOnFast != 0 {
			t.Fatalf("fast lane %d was polluted by %d bulk frames", fastID, bulkOnFast)
		}
	}

	// 3. Verify idle extra lanes reap back down to 1 primary connection.
	cli.reapIdleExtraLanes(time.Now().Add(extraLaneIdleTimeout + time.Second).UnixNano())
	cli.lanes.mu.Lock()
	remaining := len(cli.lanes.byPeer[peer].conns)
	cli.lanes.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected idle reaper to shrink pool back to 1 connection, got %d", remaining)
	}
}
