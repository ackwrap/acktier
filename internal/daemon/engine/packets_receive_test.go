package engine

import (
	"bytes"
	"net/netip"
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
	_, spoofed := packet(netip.MustParseAddr("100.64.0.99"), 48080, "spoofed")
	_, denied := packet(from, 48081, "denied")
	last, finalWire := packet(from, 48080, "last")
	e.OnTransportPacketBatch([][]byte{wire, replay, tampered, spoofed, denied, finalWire}, types.Endpoint{Proto: types.ProtoUDP}, 0)
	if len(dev.batches) != 1 || len(dev.batches[0]) != 2 {
		t.Fatalf("unexpected local delivery batches: %x", dev.batches)
	}
	if !bytes.Equal(dev.batches[0][0], first) || !bytes.Equal(dev.batches[0][1], last) {
		t.Fatal("local delivery contents or order changed")
	}
}
