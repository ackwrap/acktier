package engine

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/crypto"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestLocalIPCacheInvalidationDuringRefresh(t *testing.T) {
	var cache localIPCache
	oldIP := netip.MustParseAddr("192.0.2.1")
	newIP := netip.MustParseAddr("192.0.2.2")
	scanning, resume, refreshed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(refreshed)
		cache.load(func() ([]netip.Addr, error) {
			close(scanning)
			<-resume
			return []netip.Addr{oldIP}, nil
		})
	}()
	<-scanning
	invalidated := make(chan struct{})
	go func() { cache.invalidate(); close(invalidated) }()
	close(resume)
	<-invalidated
	<-refreshed
	updated := cache.load(func() ([]netip.Addr, error) { return []netip.Addr{newIP}, nil })
	if !updated.complete || !slices.Equal(updated.addrs, []netip.Addr{newIP}) {
		t.Fatalf("snapshot after network change: %+v", updated)
	}

	cache.invalidate()
	failed := cache.load(func() ([]netip.Addr, error) { return nil, errors.New("enumeration failed") })
	if failed.complete || !slices.Equal(failed.addrs, updated.addrs) {
		t.Fatalf("failed refresh lost last complete snapshot: %+v", failed)
	}
	cache.invalidate()
	recovered := cache.load(func() ([]netip.Addr, error) { return nil, nil })
	if !recovered.complete || len(recovered.addrs) != 0 {
		t.Fatalf("failed to recover with a valid empty list: %+v", recovered)
	}
}

func TestAutoRelayUsesLocalIPCache(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	setMode := func(mode types.RelayMode) {
		t.Helper()
		if err := e.stateMgr.Update(func(st *state.ConfigState) { st.RelayMode = mode }); err != nil {
			t.Fatal(err)
		}
	}
	setMode(types.RelayModeAuto)
	e.localHostIPs.load(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	})
	if !e.effectiveCanRelay() {
		t.Fatal("auto relay ignored a cached public address")
	}
	setMode(types.RelayModeOff)
	if e.effectiveCanRelay() {
		t.Fatal("a cached public address overrode relay mode off")
	}
	setMode(types.RelayModeAuto)

	e.NotifyNetworkChange()
	e.localHostIPs.load(func() ([]netip.Addr, error) { return nil, errors.New("interface scan failed") })
	if e.effectiveCanRelay() {
		t.Fatal("auto relay trusted an address retained after a failed refresh")
	}
	e.NotifyNetworkChange()
	e.localHostIPs.load(func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.10")}, nil
	})
	if e.effectiveCanRelay() {
		t.Fatal("auto relay remained enabled on a private network")
	}
	setMode(types.RelayModeOn)
	if !e.effectiveCanRelay() {
		t.Fatal("a private address overrode relay mode on")
	}
}

func TestGatewayReplyBatchPreservesMixedPacketSizes(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("reply-order", 9000)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	priv, err := types.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rx := crypto.NewManager(priv)
	receiver, sender := rx.LocalPublicKey(), e.cryptoMgr.LocalPublicKey()
	rx.SetAuthorizedPeers([]types.PublicKey{sender})
	e.cryptoMgr.SetAuthorizedPeers([]types.PublicKey{receiver})
	init, err := rx.InitiateHandshake(sender)
	if err != nil {
		t.Fatal(err)
	}
	_, ack, _, err := e.cryptoMgr.HandleHandshakeInit(init)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rx.HandleHandshakeAck(ack); err != nil {
		t.Fatal(err)
	}
	src, dst := netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("100.64.0.5")
	pr := &peerRuntime{nodeKey: receiver, meta: types.PeerNode{NodeKey: receiver, IPv4: dst, Online: true}}
	e.mu.Lock()
	e.peersByIP[dst], e.peersByKey[receiver] = pr, pr
	e.mu.Unlock()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)
	ep := types.Endpoint{Proto: types.ProtoTCP, Addr: "192.0.2.5:5000"}
	recorder := &replyRecorder{proto: ep.Proto}
	e.hub.Register(recorder)
	e.selector.RecordRx(receiver, ep, time.Millisecond)
	req, err := pktutil.Parse(pktutil.BuildUDPPacket(dst, src, 51000, 443, nil))
	if err != nil {
		t.Fatal(err)
	}
	e.returnPaths.observe(pr, req, directReturnRoute(ep))
	e.pktFilter.SetRules([]types.FilterRule{{
		Action: types.FilterAccept, SrcPrefixes: []netip.Prefix{netip.PrefixFrom(src, 32)},
		DstPrefixes: []netip.Prefix{netip.PrefixFrom(dst, 32)},
	}})

	for _, sizes := range [][]int{{1, outboundWireBufSize, 1}, {1, outboundWireBufSize, 2, 3}} {
		var packets [][]byte
		for i, size := range sizes {
			packets = append(packets, pktutil.BuildUDPPacket(src, dst, 443, 51000, bytes.Repeat([]byte{byte(i)}, size)))
		}
		recorder.packets = nil
		e.sendPlainPacketBatchToOverlay(packets)
		e.relayQueues.wg.Wait()
		if len(recorder.packets) != len(packets) {
			t.Fatalf("delivered %d of %d packets", len(recorder.packets), len(packets))
		}
		for i, wire := range recorder.packets {
			_, got, err := rx.OpenPacket(wire)
			if err != nil || !bytes.Equal(got, packets[i]) {
				t.Fatalf("batch %v index %d: got %d bytes, want %d: %v", sizes, i, len(got), len(packets[i]), err)
			}
		}
	}
}
