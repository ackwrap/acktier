package engine

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/kernelforward"
	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestProtectedAddressSessionChanges(t *testing.T) {
	e := &Engine{localAPIIP: localAPIHostIP("[::ffff:192.0.2.1]:41920")}
	e.localHostIPs.current.Store(&localIPSnapshot{complete: true, until: time.Now().Add(time.Hour)})
	local := netip.MustParseAddr("192.0.2.1")
	first := netip.MustParseAddr("192.0.2.2")
	second := netip.MustParseAddr("2001:db8::1")
	e.setActiveControlHostLocked("::ffff:192.0.2.2")
	if !e.isHostManagementOrLocalIP(local) || !e.isHostManagementOrLocalIP(first) {
		t.Fatal("mapped local or control IP lost protection")
	}
	e.setActiveControlHostLocked(second.String())
	if e.isHostManagementOrLocalIP(first) || !e.isHostManagementOrLocalIP(second) {
		t.Fatal("reconnect did not replace the protected control IP")
	}
	for _, host := range []string{"control.example", ""} {
		e.setActiveControlHostLocked(host)
		if e.isHostManagementOrLocalIP(second) || !e.isHostManagementOrLocalIP(local) || e.activeControlHost != host {
			t.Fatalf("incorrect protection after switching to %q", host)
		}
	}
}

type kernelBatchRecorder struct {
	kernelforward.Forwarder
	writes [][][]byte
}

func (*kernelBatchRecorder) Active() bool { return true }

func (r *kernelBatchRecorder) HandlePacketBatch(packets [][]byte, offset int) {
	var batch [][]byte
	for _, p := range packets {
		batch = append(batch, bytes.Clone(p[offset:]))
	}
	r.writes = append(r.writes, batch)
}

func TestKernelIngressBatchAdmissionAndRevocation(t *testing.T) {
	e := newRelayTestEngine(t, &scriptedRelayDriver{})
	r := &kernelBatchRecorder{}
	e.kernelGateway = r
	t.Cleanup(func() { e.kernelGateway = nil })
	peer := mustGenKey(t)
	src := netip.MustParseAddr("100.64.0.2")
	dst := netip.MustParseAddr("192.0.2.8")
	protect := netip.MustParseAddr("192.0.2.9")
	pr := &peerRuntime{nodeKey: peer, meta: types.PeerNode{NodeKey: peer, IPv4: src}}
	e.peersByKey[peer] = pr
	e.peersByIP[src] = pr
	e.localAPIIP = protect
	e.localHostIPs.current.Store(&localIPSnapshot{complete: true, until: time.Now().Add(time.Hour)})
	e.kernelPolicy.Store(&kernelIngressPolicy{routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, peers: e.peersByIP})
	e.pktFilter.SetRules([]types.FilterRule{{Action: types.FilterAccept, SrcPrefixes: []netip.Prefix{netip.PrefixFrom(src, 32)}, DstPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, DstPortStart: 443, DstPortEnd: 443}})
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)
	var cache inboundBatchCache
	cache.beginKernel(e, &until)
	accept := func(src, dst netip.Addr, port uint16, data []byte) []byte {
		raw := pktutil.BuildUDPPacket(src, dst, 2345, port, data)
		e.acceptDecryptedInboundDataWithReturn(peer, raw, nil, types.Endpoint{}, sourceCenterRelay, peer, returnRoute{}, &cache)
		return raw
	}
	first := accept(src, dst, 443, []byte("first"))
	want := bytes.Clone(first)
	clear(first) // Transport/decrypt storage is reused before flush.
	accept(src, protect, 443, nil)
	accept(src, dst, 80, nil)
	accept(netip.MustParseAddr("100.64.0.3"), dst, 443, nil)
	accept(src, netip.MustParseAddr("198.51.100.1"), 443, nil)
	last := accept(src, dst, 443, bytes.Repeat([]byte{1}, 4096))
	cache.flushKernel(e)
	if len(r.writes) != 1 || len(r.writes[0]) != 2 || !bytes.Equal(r.writes[0][0], want) || !bytes.Equal(r.writes[0][1], last) {
		t.Fatal("kernel batch changed packet ownership, admission or order")
	}
	accept(src, dst, 443, nil)
	e.kernelPolicy.Store(&kernelIngressPolicy{})
	cache.flushKernel(e)
	if len(r.writes) != 1 {
		t.Fatal("wrote a batch after its routing policy was replaced")
	}
	e.kernelPolicy.Store(cache.kernelPolicy)
	accept(src, dst, 443, nil)
	e.controlUntil.Store(nil)
	cache.flushKernel(e)
	if len(r.writes) != 1 {
		t.Fatal("wrote a batch after its lease was revoked")
	}
}
