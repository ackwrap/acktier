package transport

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func installTestLane(t *testing.T, d *TCPDriver, peer types.PublicKey, addr string, inbound bool) *tcpPeerConn {
	t.Helper()
	c, r := net.Pipe()
	t.Cleanup(func() { r.Close() })
	d.mu.Lock()
	tc := d.newPeerConn(addr, c, inbound)
	if !inbound {
		tc.dialTarget = addr
	}
	d.conns[addr], d.byID[tc.id] = tc, tc
	d.mu.Unlock()
	if !d.ConfirmLaneProbe(addr, tc.id, peer, d.BeginLaneProbe(addr, tc.id, peer)) {
		t.Fatal("lane challenge failed")
	}
	return tc
}

func TestLaneBurstReturnsBeforeHandshakesAndRebalances(t *testing.T) {
	const addr = "198.51.100.8:41923"
	peer := types.PublicKey{7}
	started := make(chan struct{}, 64)
	gate := make(chan struct{})
	d := NewTCPDriver(nil, func(ctx context.Context, _, _ string) (net.Conn, error) {
		started <- struct{}{}
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		return a, nil
	}, nil)
	defer d.Close()
	d.SetLaneReadyHandler(func(p types.PublicKey, ep types.Endpoint, id uint64) {
		d.ConfirmLaneProbe(ep.Addr, id, p, d.BeginLaneProbe(ep.Addr, id, p))
	})
	primary := installTestLane(t, d, peer, addr, false)
	burst := make(chan struct{})
	go func() {
		for slot := uint8(1); slot <= 12; slot++ {
			d.SelectPeerConn(peer, addr, false, slot)
		}
		close(burst)
	}()
	select {
	case <-burst:
	case <-time.After(time.Second):
		t.Fatal("flow assignment blocked on a handshake")
	}
	for range peerLaneDialLimit {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("dial reservations serialized")
		}
	}
	close(gate)
	for deadline := time.Now().Add(2 * time.Second); ; {
		d.mu.RLock()
		n := len(primary.group.conns)
		d.mu.RUnlock()
		if n == 13 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("settled at %d lanes, want 12 bulk + fast", n)
		}
		time.Sleep(time.Millisecond)
	}
	fast, _, _ := d.SelectPeerConn(peer, addr, true, 0)
	seen := map[uint64]bool{fast: true}
	for slot := uint8(1); slot <= 12; slot++ {
		id, _, _ := d.SelectPeerConn(peer, addr, false, slot)
		if seen[id] {
			t.Fatalf("flow %d shares lane %d after warmup", slot, id)
		}
		seen[id] = true
	}
	// Reusing an old slot must consult current load rather than its stale pin.
	d.mu.Lock()
	for i := range primary.group.slots {
		primary.group.slots[i].lastSeen = time.Now().Add(-2 * flowActiveTTL)
	}
	primary.group.slots[1].conn = primary
	primary.laneStats.record(time.Now(), 1<<20)
	d.mu.Unlock()
	if id, _, _ := d.SelectPeerConn(peer, addr, false, 1); id == primary.id || id == fast {
		t.Fatalf("expired slot did not select an idle data lane: %d", id)
	}
}

func TestInboundLanePromotionAndTwoStageIdleReap(t *testing.T) {
	d := NewTCPDriver(nil, nil, nil)
	defer d.Close()
	peer := types.PublicKey{9}
	var conns []*tcpPeerConn
	for i := range 8 {
		addr := "198.51.100.9:" + strconv.Itoa(41000+i)
		conns = append(conns, installTestLane(t, d, peer, addr, true))
	}
	now := time.Now()
	first := conns[0]
	d.reapIdleExtraLanes(now.UnixNano())
	if n := len(first.group.conns); n != 8 {
		t.Fatalf("reaped newly authenticated inbound lanes: %d", n)
	}
	now = now.Add(extraLaneIdleTimeout + time.Second)
	first.laneStats.record(now, 1024)
	d.reapIdleExtraLanes(now.UnixNano())
	if n := len(first.group.conns); n != 6 {
		t.Fatalf("active inbound pool retained %d lanes", n)
	}
	d.removeConn(first.addr, first)
	id, addr, _ := d.SelectPeerConn(peer, first.addr, false, 4)
	if id == 0 || addr == first.addr || !d.HasPeerLane(first.addr, peer, first.id) {
		t.Fatalf("did not replace lost NAT source port: id=%d addr=%s", id, addr)
	}
	if other, _, _ := d.SelectPeerConn(types.PublicKey{1}, first.addr, false, 4); other != 0 {
		t.Fatal("NAT alias crossed peer identity")
	}
	d.reapIdleExtraLanes(now.Add(2 * extraLaneIdleTimeout).UnixNano())
	if n := len(d.lanes.byPeer[peer].conns); n != 1 {
		t.Fatalf("quiescent inbound pool retained %d lanes", n)
	}
}

func TestColdInboundBurstUsesNewReturnLanes(t *testing.T) {
	d := NewTCPDriver(nil, nil, nil)
	defer d.Close()
	peer := types.PublicKey{15}
	primary := installTestLane(t, d, peer, "198.51.100.7:41001", true)
	for slot := uint8(1); slot <= 4; slot++ {
		d.observeInboundFrames(primary, [][]byte{makeClassifiedDataFrame(false, slot, 128)})
	}
	for i := range 3 {
		installTestLane(t, d, peer, "198.51.100.7:"+strconv.Itoa(41002+i), true)
	}
	used := map[uint64]bool{}
	for slot := uint8(1); slot <= 4; slot++ {
		id, _, _ := d.SelectPeerConn(peer, primary.addr, false, slot)
		if id == 0 || used[id] {
			t.Fatalf("cold return slots still share lane %d", id)
		}
		used[id] = true
	}
}
