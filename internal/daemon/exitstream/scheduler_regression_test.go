package exitstream

import (
	"testing"
	"time"
)

func TestSchedulerDoesNotDrainOnProducer(t *testing.T) {
	ps := newPeerScheduler()
	blocked, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	go func() {
		ps.enqueue(&streamOutQueue{id: 1}, BatchSender{Send: func([][]byte) { close(blocked); <-release }}, true, []byte{1})
		close(returned)
	}()
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("sender not scheduled")
	}
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("producer blocked in send")
	}
}

func TestSchedulerAgesPathMinimum(t *testing.T) {
	ps := newPeerScheduler()
	now := time.Now()
	ps.releaseInFlight(1, 100, time.Millisecond, now)
	ps.releaseInFlight(1, 100, 150*time.Millisecond, now.Add(time.Second))
	if ps.minRTT != time.Millisecond {
		t.Fatal("short spike changed baseline")
	}
	ps.releaseInFlight(1, 100, 150*time.Millisecond, now.Add(11*time.Second))
	if ps.minRTT != 150*time.Millisecond {
		t.Fatal("stale path RTT")
	}
}

func TestOverlappingSACKAfterCumulativeAck(t *testing.T) {
	s := &Stream{txUna: 1, txNext: 9}
	for i := uint32(1); i < 9; i++ {
		s.txSegs = append(s.txSegs, txSegment{seq: i, data: []byte{0}})
	}
	now := time.Now()
	for _, b := range []SACKBlock{{Start: 3, End: 6}, {Start: 4, End: 8}, {Start: 3, End: 7}} {
		s.advanceTxAckLocked(1, []SACKBlock{b}, now)
	}
	if s.txSacked != 5 || s.txSackEnd != 8 {
		t.Fatal(s.txSacked, s.txSackEnd)
	}
	s.advanceTxAckLocked(5, []SACKBlock{{Start: 5, End: 9}}, now)
	if s.txSacked != 4 || s.txSegs[s.txHead].sackRun != 4 {
		t.Fatal(s.txSacked, s.txHead)
	}
	s.advanceTxAckLocked(9, nil, now)
	if s.txSacked != 0 {
		t.Fatal("leaked SACK accounting")
	}
}

func TestOOORunMergesAndDrains(t *testing.T) {
	s := new(Stream)
	for _, seq := range []uint32{10, 12, 6, 2, 4, 16, 20, 18, 8, 10} {
		s.storeOOOLocked(seq, []byte{1, 2})
	}
	blocks := s.sackBlocksLocked()
	if len(blocks) != 2 || blocks[0] != (SACKBlock{Start: 2, End: 14}) || blocks[1] != (SACKBlock{Start: 16, End: 22}) {
		t.Fatal(blocks)
	}
	s.rxNext = 5
	s.drainOOOLocked()
	blocks = s.sackBlocksLocked()
	if s.rxNext != 14 || len(blocks) != 1 || blocks[0].Start != 16 || s.rxOOOBytes != 6 {
		t.Fatal(s.rxNext, blocks, s.rxOOOBytes)
	}
}

func TestSchedulerOnlyWakesEligibleWriters(t *testing.T) {
	ps := newPeerScheduler()
	half := int(ps.budget / 2)
	for _, id := range []uint64{1, 2} {
		ps.inFlight += int64(half)
		ps.activeWriters[id] = int64(half)
	}
	_, a := ps.reserveInFlight(1, 1024)
	_, b := ps.reserveInFlight(2, 1024)
	ps.releaseInFlight(1, 1024, 0, time.Now())
	select {
	case <-a:
	default:
		t.Fatal("writer with available budget still asleep")
	}
	select {
	case <-b:
		t.Fatal("woke writer still at cap")
	default:
	}
	ps.cancelWait(b)
	if len(ps.waiters) != 0 {
		t.Fatal("stale budget waiter")
	}
}
