package engine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

type batchRecordingTUN struct {
	*tun.MemoryDevice
	batches [][][]byte
}

func (d *batchRecordingTUN) AcceptsBorrowedPackets(dev tun.Device) bool {
	return dev == d
}

func (d *batchRecordingTUN) WritePacketBatch(packets [][]byte, offset int) error {
	batch := make([][]byte, len(packets))
	for i, pkt := range packets {
		batch[i] = bytes.Clone(pkt[offset:])
	}
	d.batches = append(d.batches, batch)
	return nil
}

func TestInboundPacketBatchVerifiesEveryFrame(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	dev := &batchRecordingTUN{MemoryDevice: tun.NewMemoryDevice("batch-rx", 0)}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	priv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx := crypto.NewManager(priv)
	sender, receiver := tx.LocalPublicKey(), e.cryptoMgr.LocalPublicKey()
	from := netip.MustParseAddr("100.64.0.31")
	to := netip.MustParseAddr("100.64.0.32")
	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: receiver, IPv4: to}
	e.peersByKey[sender] = &peerRuntime{nodeKey: sender, meta: types.PeerNode{NodeKey: sender, IPv4: from}}
	e.mu.Unlock()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{sender})
	tx.SetAuthorizedPeers([]types.PublicKey{receiver})
	init, err := tx.InitiateHandshake(receiver)
	if err != nil {
		t.Fatal(err)
	}
	_, ack, _, err := e.cryptoMgr.HandleHandshakeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tx.HandleHandshakeAck(ack); err != nil {
		t.Fatal(err)
	}
	allowedSources := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")}
	allowedDestination := []netip.Prefix{netip.PrefixFrom(to, 32)}
	e.pktFilter.SetRules([]types.FilterRule{
		{Action: types.FilterDrop, SrcPrefixes: allowedSources, DstPrefixes: allowedDestination, DstPortStart: 48081, DstPortEnd: 48081},
		{Action: types.FilterAccept, SrcPrefixes: allowedSources, DstPrefixes: allowedDestination},
	})

	packet := func(ip netip.Addr, port uint16, data string) ([]byte, []byte) {
		t.Helper()
		raw := pktutil.BuildUDPPacket(ip, to, 44000, port, []byte(data))
		wire, err := tx.SealPacket(receiver, raw)
		if err != nil {
			t.Fatal(err)
		}
		return raw, wire
	}
	first, wire := packet(from, 48080, "first")
	replay := bytes.Clone(wire)
	_, tampered := packet(from, 48080, "tampered")
	tampered[len(tampered)-1] ^= 1
	spoofedIP, spoofed := packet(netip.MustParseAddr("100.64.0.99"), 48080, "spoofed")
	deniedIP, denied := packet(from, 48081, "denied")
	last, finalWire := packet(from, 48080, "last")
	endpoint := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.31:51820"}
	e.selector.RecordRx(sender, endpoint, time.Millisecond)
	e.OnTransportPacketBatch([][]byte{wire, replay, tampered, spoofed, denied, finalWire}, endpoint, 0)
	if len(dev.batches) != 1 || len(dev.batches[0]) != 2 {
		t.Fatalf("unexpected local delivery batches: %x", dev.batches)
	}
	if !bytes.Equal(dev.batches[0][0], first) || !bytes.Equal(dev.batches[0][1], last) {
		t.Fatal("local delivery contents or order changed")
	}
	if got, want := e.selector.PathDeliveryReport(sender, endpoint).Bytes, uint64(len(first)+len(last)+len(spoofedIP)+len(deniedIP)); got != want {
		t.Fatalf("transport delivery must count authenticated frames once: got %d, want %d", got, want)
	}

	pr := e.getPeerRuntime(sender)
	for port, want := range map[uint16]types.Endpoint{48080: endpoint, 48081: {}} {
		reply, err := pktutil.Parse(pktutil.BuildUDPPacket(to, from, port, 44000, nil))
		if err != nil {
			t.Fatal(err)
		}
		if got := e.returnPaths.outbound(pr, reply); got.direct != want {
			t.Fatalf("reply from port %d: got %v, want %v", port, got, want)
		}
	}
}

type asyncOrderedSystemTUN struct {
	*tun.MemoryDevice
	mu         sync.Mutex
	seqs       []uint32
	batchDelay time.Duration
	doneCh     chan struct{}
	wantCount  int
}

func (d *asyncOrderedSystemTUN) AcceptsBorrowedPackets(dev tun.Device) bool          { return dev == d }
func (d *asyncOrderedSystemTUN) ConfigureAddresses(netip.Prefix, netip.Prefix) error { return nil }
func (d *asyncOrderedSystemTUN) SyncRoutes([]netip.Prefix) error                     { return nil }
func (d *asyncOrderedSystemTUN) SyncNetwork(tun.RoutePlan) error                     { return nil }

func (d *asyncOrderedSystemTUN) recordLocked(ipPkt []byte) {
	// UDP payload starts at byte 28 for minimal IPv4/UDP.
	if len(ipPkt) >= 32 {
		d.seqs = append(d.seqs, binary.BigEndian.Uint32(ipPkt[28:32]))
		if len(d.seqs) == d.wantCount {
			close(d.doneCh)
		}
	}
}

func (d *asyncOrderedSystemTUN) WritePacket(pkt []byte) error {
	d.mu.Lock()
	d.recordLocked(pkt)
	d.mu.Unlock()
	return nil
}

func (d *asyncOrderedSystemTUN) WritePacketBatch(packets [][]byte, offset int) error {
	if d.batchDelay > 0 && len(packets) > 1 {
		time.Sleep(d.batchDelay)
	}
	d.mu.Lock()
	for _, pkt := range packets {
		d.recordLocked(pkt[offset:])
	}
	d.mu.Unlock()
	return nil
}

func TestAsyncTUNWritePreservesStrictOrderAcrossBatchAndSinglePackets(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	const totalPkts = 24
	dev := &asyncOrderedSystemTUN{
		MemoryDevice: tun.NewMemoryDevice("async-order", 0),
		batchDelay:   5 * time.Millisecond,
		doneCh:       make(chan struct{}),
		wantCount:    totalPkts,
	}
	e, err := New(Options{State: st, TUN: dev})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if e.tunWriteCh == nil {
		t.Fatal("expected async tunWriteCh to be active for SystemDevice + PacketBatchWriter")
	}

	priv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	tx := crypto.NewManager(priv)
	sender, receiver := tx.LocalPublicKey(), e.cryptoMgr.LocalPublicKey()
	from := netip.MustParseAddr("100.64.0.41")
	to := netip.MustParseAddr("100.64.0.42")
	e.mu.Lock()
	e.netMap.Self = types.PeerNode{NodeKey: receiver, IPv4: to}
	e.peersByKey[sender] = &peerRuntime{nodeKey: sender, meta: types.PeerNode{NodeKey: sender, IPv4: from}}
	e.mu.Unlock()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{sender})
	tx.SetAuthorizedPeers([]types.PublicKey{receiver})
	initPkt, err := tx.InitiateHandshake(receiver)
	if err != nil {
		t.Fatal(err)
	}
	_, ackPkt, _, err := e.cryptoMgr.HandleHandshakeInit(initPkt)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tx.HandleHandshakeAck(ackPkt); err != nil {
		t.Fatal(err)
	}
	e.pktFilter.SetRules([]types.FilterRule{{
		Action:      types.FilterAccept,
		SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")},
		DstPrefixes: []netip.Prefix{netip.PrefixFrom(to, 32)},
	}})

	wires := make([][]byte, totalPkts)
	for i := range totalPkts {
		var payload [4]byte
		binary.BigEndian.PutUint32(payload[:], uint32(i+1))
		raw := pktutil.BuildUDPPacket(from, to, 44000, 48080, payload[:])
		w, err := tx.SealPacket(receiver, raw)
		if err != nil {
			t.Fatal(err)
		}
		wires[i] = w
	}

	ep := types.Endpoint{Proto: types.ProtoUDP, Addr: "127.0.0.1:41000"}
	// Deliver a 20-packet batch (hits async tunWriteCh), immediately followed by
	// single-packet batch deliveries and direct OnTransportPacket calls.
	e.OnTransportPacketBatch(wires[:20], ep, 0)
	e.OnTransportPacketBatch(wires[20:21], ep, 0)
	e.OnTransportPacket(wires[21], ep)
	e.OnTransportPacketBatch(wires[22:24], ep, 0)

	select {
	case <-dev.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for async TUN writes; got %d/%d", len(dev.seqs), totalPkts)
	}

	dev.mu.Lock()
	defer dev.mu.Unlock()
	for i, got := range dev.seqs {
		want := uint32(i + 1)
		if got != want {
			t.Fatalf("packet reordering detected at index %d: got seq %d, want %d (full order: %v)", i, got, want, dev.seqs)
		}
	}
}
