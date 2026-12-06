package rendezvous

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
)

// mockMQTTClient represents a single WebSocket client connected to mockMQTTBroker.
type mockMQTTClient struct {
	conn    net.Conn
	writeMu sync.Mutex
	subs    map[string]struct{}
}

func (c *mockMQTTClient) send(pkt []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write(pkt)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

// mockMQTTBroker is a lightweight in-memory MQTT 3.1.1 over WSS broker for offline testing.
type mockMQTTBroker struct {
	t      *testing.T
	server *httptest.Server
	useTLS bool

	reject atomic.Bool
	pubs   atomic.Int64

	mu      sync.Mutex
	clients map[*mockMQTTClient]struct{}
	wg      sync.WaitGroup
}

func newMockMQTTBroker(t *testing.T, useTLS bool) *mockMQTTBroker {
	t.Helper()
	b := &mockMQTTBroker{
		t:       t,
		useTLS:  useTLS,
		clients: make(map[*mockMQTTClient]struct{}),
	}
	handler := http.HandlerFunc(b.serveHTTP)
	if useTLS {
		b.server = httptest.NewTLSServer(handler)
	} else {
		b.server = httptest.NewServer(handler)
	}
	return b
}

func (b *mockMQTTBroker) URL() string {
	addr := b.server.Listener.Addr().String()
	if b.useTLS {
		return "wss://" + addr + "/mqtt"
	}
	return "ws://" + addr + "/mqtt"
}

func (b *mockMQTTBroker) SetReject(reject bool) {
	b.reject.Store(reject)
}

func (b *mockMQTTBroker) PublishCount() int64 {
	return b.pubs.Load()
}

func (b *mockMQTTBroker) DropAllClients() {
	b.mu.Lock()
	list := make([]*mockMQTTClient, 0, len(b.clients))
	for c := range b.clients {
		list = append(list, c)
	}
	b.mu.Unlock()
	for _, c := range list {
		_ = c.conn.Close()
	}
}

func (b *mockMQTTBroker) InjectRawToAll(raw []byte) {
	b.mu.Lock()
	list := make([]*mockMQTTClient, 0, len(b.clients))
	for c := range b.clients {
		list = append(list, c)
	}
	b.mu.Unlock()
	for _, c := range list {
		_ = c.send(raw)
	}
}

func (b *mockMQTTBroker) Close() {
	b.reject.Store(true)
	b.DropAllClients()
	b.server.Close()
	b.wg.Wait()
}

func (b *mockMQTTBroker) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if b.reject.Load() {
		http.Error(w, "broker unavailable", http.StatusServiceUnavailable)
		return
	}
	wsKey := r.Header.Get("Sec-WebSocket-Key")
	if wsKey == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	rawConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}

	accept := protocol.ComputeWebSocketAccept(wsKey)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n",
		accept,
	)
	if _, err := brw.WriteString(resp); err != nil {
		_ = rawConn.Close()
		return
	}
	if err := brw.Flush(); err != nil {
		_ = rawConn.Close()
		return
	}

	var br *bufio.Reader
	if brw.Reader != nil && brw.Reader.Buffered() > 0 {
		br = brw.Reader
	}
	wsConn := protocol.NewWebSocketConn(rawConn, br, false)
	client := &mockMQTTClient{
		conn: wsConn,
		subs: make(map[string]struct{}),
	}

	b.wg.Add(1)
	go b.handleClient(client)
}

func (b *mockMQTTBroker) handleClient(c *mockMQTTClient) {
	defer b.wg.Done()
	defer func() {
		b.mu.Lock()
		delete(b.clients, c)
		b.mu.Unlock()
		_ = c.conn.Close()
	}()

	// Expect CONNECT first.
	pktType, _, _, err := readMQTTPacket(c.conn, 64*1024)
	if err != nil || pktType != mqttTypeConnect {
		return
	}
	if err := c.send([]byte{mqttTypeConnAck << 4, 0x02, 0x00, 0x00}); err != nil {
		return
	}

	b.mu.Lock()
	b.clients[c] = struct{}{}
	b.mu.Unlock()

	for {
		pktType, flags, body, err := readMQTTPacket(c.conn, 64*1024)
		if err != nil {
			return
		}
		switch pktType {
		case mqttTypeSubscribe:
			if len(body) < 2 {
				return
			}
			pktID := binary.BigEndian.Uint16(body[:2])
			pos := 2
			var returnCodes []byte
			for pos+2 <= len(body) {
				tLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
				pos += 2
				if pos+tLen+1 > len(body) {
					return
				}
				topic := string(body[pos : pos+tLen])
				pos += tLen + 1 // skip QoS
				b.mu.Lock()
				c.subs[topic] = struct{}{}
				b.mu.Unlock()
				returnCodes = append(returnCodes, 0x00)
			}
			ackBody := make([]byte, 0, 2+len(returnCodes))
			ackBody = binary.BigEndian.AppendUint16(ackBody, pktID)
			ackBody = append(ackBody, returnCodes...)
			ackPkt, _ := buildMQTTPacket(mqttTypeSubAck<<4, ackBody)
			if err := c.send(ackPkt); err != nil {
				return
			}

		case mqttTypeUnsubscribe:
			if len(body) < 2 {
				return
			}
			pktID := binary.BigEndian.Uint16(body[:2])
			pos := 2
			for pos+2 <= len(body) {
				tLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
				pos += 2
				if pos+tLen > len(body) {
					return
				}
				topic := string(body[pos : pos+tLen])
				pos += tLen
				b.mu.Lock()
				delete(c.subs, topic)
				b.mu.Unlock()
			}
			ackPkt := []byte{mqttTypeUnsubAck << 4, 0x02, byte(pktID >> 8), byte(pktID)}
			if err := c.send(ackPkt); err != nil {
				return
			}

		case mqttTypePublish:
			topic, payload, err := parseMQTTPublish(flags, body)
			if err != nil {
				return
			}
			b.pubs.Add(1)
			outPkt, err := encodeMQTTPublish(topic, payload)
			if err != nil {
				continue
			}
			b.mu.Lock()
			var targets []*mockMQTTClient
			for cli := range b.clients {
				if _, subscribed := cli.subs[topic]; subscribed {
					targets = append(targets, cli)
				}
			}
			b.mu.Unlock()
			for _, cli := range targets {
				_ = cli.send(outPkt)
			}

		case mqttTypePingReq:
			if err := c.send([]byte{mqttTypePingResp << 4, 0x00}); err != nil {
				return
			}

		case mqttTypeDisconnect:
			return
		}
	}
}

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, RendezvousKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return key
}

func insecureTestTLS() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
}

func TestCryptoSealOpenAndValidation(t *testing.T) {
	key := testKey(t)
	wrongKey := testKey(t)
	now := time.Date(2026, 6, 15, 14, 30, 0, 0, time.UTC)

	tag1 := ChannelTag(key, HourSlot(now))
	if len(tag1) != 32 {
		t.Fatalf("expected 32-char hex tag, got %d (%q)", len(tag1), tag1)
	}
	tag2 := ChannelTag(key, HourSlot(now)+1)
	if tag1 == tag2 {
		t.Fatalf("expected hourly tag rotation, got identical tags %q", tag1)
	}
	expectedTopic := "acktier/v1/" + tag1
	if got := TopicForHour(key, HourSlot(now)); got != expectedTopic {
		t.Fatalf("TopicForHour = %q, want %q", got, expectedTopic)
	}

	orig := Beacon{
		Kind:          BeaconAnnounce,
		NetworkID:     "net-alpha",
		Source:        "node-a",
		Target:        "node-b",
		PolicyVersion: 42,
		NATKind:       "symmetric",
		PortStep:      2,
		CanRelay:      true,
		Endpoints: []EndpointHint{
			{Proto: "udp", Addr: "203.0.113.10:51820"},
			{Proto: "udp", Addr: "[2001:db8::1]:51820", IPv6: true},
			{Proto: "tcp", Addr: "192.168.1.5:443", LAN: true},
		},
		JoinCode: "JOIN-1234",
		Hostname: "alpha-host",
	}

	topic, sealed, err := SealBeacon(key, orig, now)
	if err != nil {
		t.Fatalf("SealBeacon: %v", err)
	}
	if topic != expectedTopic {
		t.Fatalf("SealBeacon topic = %q, want %q", topic, expectedTopic)
	}

	seen := NewNonceCache(DefaultNonceCacheSize)
	opened, err := OpenBeacon(key, topic, sealed, now.Add(5*time.Second), seen)
	if err != nil {
		t.Fatalf("OpenBeacon round-trip failed: %v", err)
	}
	if opened.Version != 1 || opened.Kind != orig.Kind || opened.NetworkID != orig.NetworkID ||
		opened.Source != orig.Source || opened.Target != orig.Target || opened.PolicyVersion != orig.PolicyVersion ||
		opened.NATKind != orig.NATKind || opened.PortStep != orig.PortStep || opened.CanRelay != orig.CanRelay ||
		opened.JoinCode != orig.JoinCode || opened.Hostname != orig.Hostname || len(opened.Endpoints) != 3 {
		t.Fatalf("opened beacon mismatch: %+v", opened)
	}
	if opened.Nonce == "" || opened.Timestamp != now.Unix() {
		t.Fatalf("expected populated nonce and timestamp, got nonce=%q ts=%d", opened.Nonce, opened.Timestamp)
	}

	// Replay rejection.
	if _, err := OpenBeacon(key, topic, sealed, now.Add(10*time.Second), seen); !errors.Is(err, ErrReplayBeacon) {
		t.Fatalf("expected ErrReplayBeacon on duplicate nonce, got %v", err)
	}

	// Wrong key rejection.
	if _, err := OpenBeacon(wrongKey, topic, sealed, now, nil); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext for wrong key, got %v", err)
	}

	// Invalid key length rejection.
	if _, _, err := SealBeacon([]byte("short"), orig, now); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on short key, got %v", err)
	}
	if _, err := OpenBeacon([]byte("short"), topic, sealed, now, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on open short key, got %v", err)
	}

	// Tampered ciphertext rejection.
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := OpenBeacon(key, topic, tampered, now, nil); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on tampered ciphertext, got %v", err)
	}

	// Tampered AAD (topic) rejection.
	if _, err := OpenBeacon(key, topic+"x", sealed, now, nil); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on wrong AAD topic, got %v", err)
	}

	// Expired timestamp (> 120s old or > 120s future) rejection.
	if _, err := OpenBeacon(key, topic, sealed, now.Add(121*time.Second), nil); !errors.Is(err, ErrExpiredBeacon) {
		t.Fatalf("expected ErrExpiredBeacon for >120s old beacon, got %v", err)
	}
	if _, err := OpenBeacon(key, topic, sealed, now.Add(-121*time.Second), nil); !errors.Is(err, ErrExpiredBeacon) {
		t.Fatalf("expected ErrExpiredBeacon for >120s future beacon, got %v", err)
	}
	// Exact boundary (120s) is allowed.
	if _, err := OpenBeacon(key, topic, sealed, now.Add(120*time.Second), nil); err != nil {
		t.Fatalf("expected boundary 120s to succeed, got %v", err)
	}

	// Oversized payload rejection (> 1400 bytes).
	oversized := orig
	oversized.Hostname = strings.Repeat("A", MaxBeaconPlaintextBytes)
	if _, _, err := SealBeacon(key, oversized, now); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	// Bounded NonceCache eviction.
	smallCache := NewNonceCache(4)
	for i := 0; i < 10; i++ {
		if !smallCache.CheckAndRecord(fmt.Sprintf("n-%d", i), now, time.Minute) {
			t.Fatalf("expected fresh nonce %d to be accepted", i)
		}
	}
	if smallCache.Len() != 4 {
		t.Fatalf("expected NonceCache bounded at 4, got %d", smallCache.Len())
	}
}

func TestPoolEndToEndExchangeAndDeduplication(t *testing.T) {
	broker1 := newMockMQTTBroker(t, true)
	defer broker1.Close()
	broker2 := newMockMQTTBroker(t, true)
	defer broker2.Close()

	key := testKey(t)
	brokers := []string{broker1.URL(), broker2.URL()}

	peerA, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey:    key,
		Brokers:          brokers,
		Seed:             []byte("peer-a-seed"),
		TLSConfig:        insecureTestTLS(),
		MinPunchInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider peerA: %v", err)
	}
	defer peerA.Close()

	peerB, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey:    key,
		Brokers:          brokers,
		Seed:             []byte("peer-b-seed"),
		TLSConfig:        insecureTestTLS(),
		MinPunchInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider peerB: %v", err)
	}
	defer peerB.Close()

	var selfEchoes atomic.Int64
	peerA.Subscribe(func(b Beacon) {
		selfEchoes.Add(1)
	})

	receivedCh := make(chan Beacon, 16)
	peerB.Subscribe(func(b Beacon) {
		receivedCh <- b
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("peerA.Start: %v", err)
	}
	if err := peerB.Start(ctx); err != nil {
		t.Fatalf("peerB.Start: %v", err)
	}

	if got := len(peerA.ActiveBrokers()); got != 2 {
		t.Fatalf("expected peerA to connect to 2 active brokers, got %d", got)
	}
	if got := len(peerB.ActiveBrokers()); got != 2 {
		t.Fatalf("expected peerB to connect to 2 active brokers, got %d", got)
	}

	announce := Beacon{
		Kind:      BeaconAnnounce,
		NetworkID: "net-1",
		Source:    "node-a",
		Endpoints: []EndpointHint{{Proto: "udp", Addr: "198.51.100.1:41000"}},
	}
	if err := peerA.Publish(ctx, announce); err != nil {
		t.Fatalf("peerA.Publish announce: %v", err)
	}

	punch := Beacon{
		Kind:      BeaconPunch,
		NetworkID: "net-1",
		Source:    "node-a",
		Target:    "node-b",
		NATKind:   "cone",
	}
	if err := peerA.Publish(ctx, punch); err != nil {
		t.Fatalf("peerA.Publish punch: %v", err)
	}

	gotKinds := make(map[BeaconKind]int)
	for i := 0; i < 2; i++ {
		select {
		case b := <-receivedCh:
			gotKinds[b.Kind]++
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for beacon %d", i+1)
		}
	}

	// Wait briefly to confirm duplicate copies from the second broker are NOT delivered.
	select {
	case dup := <-receivedCh:
		t.Fatalf("received unexpected duplicate beacon: %+v", dup)
	case <-time.After(150 * time.Millisecond):
	}

	if gotKinds[BeaconAnnounce] != 1 || gotKinds[BeaconPunch] != 1 {
		t.Fatalf("expected 1 announce and 1 punch, got %v", gotKinds)
	}
	if broker1.PublishCount() != 2 || broker2.PublishCount() != 2 {
		t.Fatalf("expected both brokers to carry 2 publishes each (b1=%d, b2=%d)", broker1.PublishCount(), broker2.PublishCount())
	}
	if selfEchoes.Load() != 0 {
		t.Fatalf("expected 0 self-echo deliveries on sender, got %d", selfEchoes.Load())
	}
}

func TestPoolPunchRateLimiting(t *testing.T) {
	broker := newMockMQTTBroker(t, true)
	defer broker.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	p, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey:    testKey(t),
		Brokers:          []string{broker.URL()},
		TLSConfig:        insecureTestTLS(),
		Now:              getNow,
		MinPunchInterval: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider: %v", err)
	}
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	punchPeer1 := Beacon{Kind: BeaconPunch, NetworkID: "net-1", Source: "me", Target: "peer-1"}
	punchPeer2 := Beacon{Kind: BeaconPunch, NetworkID: "net-1", Source: "me", Target: "peer-2"}
	announce := Beacon{Kind: BeaconAnnounce, NetworkID: "net-1", Source: "me"}

	if err := p.Publish(ctx, punchPeer1); err != nil {
		t.Fatalf("first punch to peer-1 failed: %v", err)
	}
	if err := p.Publish(ctx, punchPeer1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on rapid punch to peer-1, got %v", err)
	}
	// Different target should not be rate-limited.
	if err := p.Publish(ctx, punchPeer2); err != nil {
		t.Fatalf("first punch to peer-2 failed: %v", err)
	}
	// Non-punch beacons should not be rate-limited.
	if err := p.Publish(ctx, announce); err != nil {
		t.Fatalf("announce failed: %v", err)
	}

	advance(14 * time.Second)
	if err := p.Publish(ctx, punchPeer1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited at 14s, got %v", err)
	}

	advance(1 * time.Second)
	if err := p.Publish(ctx, punchPeer1); err != nil {
		t.Fatalf("expected punch to peer-1 allowed at 15s, got %v", err)
	}
}

func TestPoolCircuitBreakerAndFailover(t *testing.T) {
	// Unit check circuit breaker cooldown schedule: 2m -> 10m -> 30m -> 2h.
	t0 := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	var br brokerBreaker
	if tripped, _ := br.recordFailure(t0); tripped {
		t.Fatalf("1st failure should not trip breaker")
	}
	if !br.canAttempt(t0) {
		t.Fatalf("broker should remain attemptable after 1 failure")
	}
	wantCooldowns := []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, 2 * time.Hour, 2 * time.Hour}
	cur := t0
	for i, want := range wantCooldowns {
		tripped, cd := br.recordFailure(cur)
		if !tripped || cd != want {
			t.Fatalf("trip %d: got tripped=%v cooldown=%v, want true %v", i, tripped, cd, want)
		}
		if br.canAttempt(cur.Add(want - time.Second)) {
			t.Fatalf("trip %d: should still be in cooldown before %v", i, want)
		}
		cur = cur.Add(want)
		if !br.canAttempt(cur) {
			t.Fatalf("trip %d: should be half-open attemptable after %v", i, want)
		}
	}
	br.recordSuccess()
	if !br.canAttempt(cur) || br.failures != 0 || br.trips != 0 {
		t.Fatalf("expected breaker reset on success")
	}

	// End-to-end failover with 3 mock WSS brokers.
	b1 := newMockMQTTBroker(t, true)
	defer b1.Close()
	b2 := newMockMQTTBroker(t, true)
	defer b2.Close()
	b3 := newMockMQTTBroker(t, true)
	defer b3.Close()

	allBrokers := map[string]*mockMQTTBroker{
		b1.URL(): b1,
		b2.URL(): b2,
		b3.URL(): b3,
	}
	urls := []string{b1.URL(), b2.URL(), b3.URL()}
	seed := []byte("deterministic-failover-seed")
	nowFn := func() time.Time { return t0 }
	ranked := rankBrokers(urls, seed, t0.UTC().Unix()/86400)
	primaryURL, backupURL, standbyURL := ranked[0], ranked[1], ranked[2]

	key := testKey(t)
	peerA, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey: key,
		Brokers:       urls,
		Seed:          seed,
		TLSConfig:     insecureTestTLS(),
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider peerA: %v", err)
	}
	defer peerA.Close()

	peerB, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey: key,
		Brokers:       urls,
		Seed:          seed,
		TLSConfig:     insecureTestTLS(),
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider peerB: %v", err)
	}
	defer peerB.Close()

	recvCh := make(chan Beacon, 8)
	peerB.Subscribe(func(b Beacon) {
		recvCh <- b
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("peerA.Start: %v", err)
	}
	if err := peerB.Start(ctx); err != nil {
		t.Fatalf("peerB.Start: %v", err)
	}

	// Verify deterministic primary + backup selection.
	activeA := peerA.ActiveBrokers()
	if len(activeA) != 2 {
		t.Fatalf("expected 2 active brokers, got %v", activeA)
	}
	hasPrimary := activeA[0] == primaryURL || activeA[1] == primaryURL
	hasBackup := activeA[0] == backupURL || activeA[1] == backupURL
	if !hasPrimary || !hasBackup {
		t.Fatalf("expected active brokers {%s, %s}, got %v", primaryURL, backupURL, activeA)
	}

	// Simulate outage on the primary broker.
	allBrokers[primaryURL].SetReject(true)
	allBrokers[primaryURL].DropAllClients()

	// Wait for automatic circuit-breaker trip on primary and failover to standby.
	deadline := time.Now().Add(5 * time.Second)
	for {
		cdA := peerA.BrokerCooldownUntil(primaryURL)
		cdB := peerB.BrokerCooldownUntil(primaryURL)
		actA := peerA.ActiveBrokers()
		actB := peerB.ActiveBrokers()
		aHasStandby := len(actA) == 2 && (actA[0] == standbyURL || actA[1] == standbyURL)
		bHasStandby := len(actB) == 2 && (actB[0] == standbyURL || actB[1] == standbyURL)
		if !cdA.IsZero() && !cdB.IsZero() && aHasStandby && bHasStandby {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("failover did not complete: cdA=%v cdB=%v actA=%v actB=%v standby=%s", cdA, cdB, actA, actB, standbyURL)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Delivery must still succeed seamlessly after primary failure.
	want := Beacon{
		Kind:      BeaconAnnounce,
		NetworkID: "net-failover",
		Source:    "node-a",
		Hostname:  "after-failover",
	}
	if err := peerA.Publish(ctx, want); err != nil {
		t.Fatalf("Publish after failover failed: %v", err)
	}

	select {
	case got := <-recvCh:
		if got.Hostname != want.Hostname {
			t.Fatalf("unexpected beacon after failover: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for beacon after failover")
	}
}

func TestMQTTPacketSizeLimit(t *testing.T) {
	broker := newMockMQTTBroker(t, false)
	defer broker.Close()

	discCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := dialMQTTWS(ctx, mqttWSConfig{
		URL: broker.URL(),
		OnDisconnect: func(err error) {
			discCh <- err
		},
	})
	if err != nil {
		t.Fatalf("dialMQTTWS: %v", err)
	}
	defer client.Close()

	// Build a raw MQTT PUBLISH packet with remaining length > 8 KiB (9000 bytes).
	oversizedBody := bytes.Repeat([]byte("X"), maxMQTTPacketSize+512)
	rawPkt, err := buildMQTTPacket(mqttTypePublish<<4, oversizedBody)
	if err != nil {
		t.Fatalf("buildMQTTPacket: %v", err)
	}
	broker.InjectRawToAll(rawPkt)

	select {
	case err := <-discCh:
		if !errors.Is(err, ErrMQTTPacketTooLarge) {
			t.Fatalf("expected ErrMQTTPacketTooLarge disconnect, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for oversized packet disconnect")
	}
}

func TestPoolHourRolloverSubscriptionRefresh(t *testing.T) {
	broker := newMockMQTTBroker(t, true)
	defer broker.Close()

	var clockMu sync.Mutex
	curTime := time.Date(2026, 6, 15, 14, 59, 50, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	key := testKey(t)
	peerA, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey: key,
		Brokers:       []string{broker.URL()},
		TLSConfig:     insecureTestTLS(),
		Now:           getNow,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider peerA: %v", err)
	}
	defer peerA.Close()

	peerB, err := NewMQTTPoolProvider(PoolConfig{
		RendezvousKey: key,
		Brokers:       []string{broker.URL()},
		TLSConfig:     insecureTestTLS(),
		Now:           getNow,
	})
	if err != nil {
		t.Fatalf("NewMQTTPoolProvider peerB: %v", err)
	}
	defer peerB.Close()
	peerA.maintainInterval = 25 * time.Millisecond
	peerB.maintainInterval = 25 * time.Millisecond

	recvCh := make(chan Beacon, 4)
	peerB.Subscribe(func(b Beacon) {
		recvCh <- b
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("peerA.Start: %v", err)
	}
	if err := peerB.Start(ctx); err != nil {
		t.Fatalf("peerB.Start: %v", err)
	}

	// Roll clock into the next UTC hour.
	clockMu.Lock()
	curTime = curTime.Add(2 * time.Minute)
	clockMu.Unlock()

	// Wait briefly for maintainLoop to refresh subscriptions for the new hour slot.
	time.Sleep(100 * time.Millisecond)

	if err := peerA.Publish(ctx, Beacon{
		Kind:      BeaconAnnounce,
		NetworkID: "net-rollover",
		Source:    "node-a",
		Hostname:  "next-hour",
	}); err != nil {
		t.Fatalf("Publish in next hour: %v", err)
	}

	select {
	case got := <-recvCh:
		if got.Hostname != "next-hour" {
			t.Fatalf("unexpected beacon: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for beacon after hour rollover")
	}
}

func TestPoolCleanShutdownNoGoroutineLeaks(t *testing.T) {
	// Warm up and settle baseline goroutines.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	broker1 := newMockMQTTBroker(t, true)
	broker2 := newMockMQTTBroker(t, true)
	key := testKey(t)

	for i := 0; i < 3; i++ {
		p, err := NewMQTTPoolProvider(PoolConfig{
			RendezvousKey: key,
			Brokers:       []string{broker1.URL(), broker2.URL()},
			TLSConfig:     insecureTestTLS(),
		})
		if err != nil {
			t.Fatalf("iter %d NewMQTTPoolProvider: %v", i, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := p.Start(ctx); err != nil {
			cancel()
			t.Fatalf("iter %d Start: %v", i, err)
		}
		_ = p.Publish(ctx, Beacon{Kind: BeaconAnnounce, NetworkID: "net-leak", Source: "node-x"})
		cancel()

		// Close twice to verify idempotency.
		if err := p.Close(); err != nil {
			t.Fatalf("iter %d Close #1: %v", i, err)
		}
		if err := p.Close(); err != nil {
			t.Fatalf("iter %d Close #2: %v", i, err)
		}
	}

	broker1.Close()
	broker2.Close()

	// Poll briefly for httptest/TLS teardown goroutines to exit.
	deadline := time.Now().Add(3 * time.Second)
	for {
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur <= baseline+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak detected: baseline=%d current=%d", baseline, cur)
		}
		time.Sleep(30 * time.Millisecond)
	}
}
