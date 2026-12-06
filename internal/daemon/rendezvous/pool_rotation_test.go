package rendezvous

import (
	"encoding/binary"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoolReranksBeforeRetiringHealthyBroker(t *testing.T) {
	var urls []string
	for range 4 {
		b := newMockMQTTBroker(t, false)
		t.Cleanup(b.Close)
		urls = append(urls, b.URL())
	}
	key := testKey(t)
	var day atomic.Int64
	day.Store(21000)
	cfg := PoolConfig{RendezvousKey: key, Brokers: urls, Now: func() time.Time { return time.Unix(day.Load()*86400, 0) }}
	start := func() *MQTTPoolProvider {
		p, err := NewMQTTPoolProvider(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	resident := start()
	initial := resident.ActiveBrokers()
	for d := day.Load() + 1; ; d++ {
		ranked := rankBrokers(urls, key, d)
		if !slices.Contains(initial, ranked[0]) && !slices.Contains(initial, ranked[1]) {
			day.Store(d)
			break
		}
	}
	fresh := start()
	if err := resident.reconcileBrokers(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fresh.ActiveBrokers(), resident.ActiveBrokers()) {
		t.Fatal("resident and fresh peers chose disjoint brokers")
	}
}

func TestMQTTRejectedSubscriptionIsNotReady(t *testing.T) {
	c := mqttWSClient{waitAcks: make(map[uint16]mqttAck)}
	id, ch := c.allocPacketID(mqttTypeSubAck, 2)
	c.resolveAck(mqttTypeSubAck, 0, append(binary.BigEndian.AppendUint16(nil, id), 0, 0x80))
	if <-ch == nil {
		t.Fatal("reported failed subscription as ready")
	}
}
