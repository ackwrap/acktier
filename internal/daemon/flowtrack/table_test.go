package flowtrack

import (
	"testing"
	"time"
)

func TestCapacityEvictsLeastRecentlyActive(t *testing.T) {
	var table Table[int, struct{}]
	now := time.Now()
	for i := range Capacity {
		table.Record(i, struct{}{}, now, DatagramIdle)
	}
	if !table.Match(0, now, true) {
		t.Fatal("first flow missing before the table is full")
	}
	table.Record(Capacity, struct{}{}, now, DatagramIdle)
	if !table.Match(0, now, false) || table.Match(1, now, false) || !table.Match(Capacity, now, false) {
		t.Fatal("adding a flow removed a more recently active flow")
	}
	if table.Match(0, now.Add(DatagramIdle), false) {
		t.Fatal("expired entry matched")
	}
}
