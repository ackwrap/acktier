package engine

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/pktutil"
	"github.com/ackwrap/acktier/internal/daemon/state"
	"github.com/ackwrap/acktier/internal/daemon/tun"
	"github.com/ackwrap/acktier/pkg/types"
)

type replyRecorder struct {
	proto    types.TransportProto
	failAddr string
	calls    []string
}

func (d *replyRecorder) Proto() types.TransportProto { return d.proto }
func (*replyRecorder) LocalAddr() string             { return "" }
func (*replyRecorder) Close() error                  { return nil }
func (d *replyRecorder) Send(_ context.Context, addr string, _ []byte) error {
	d.calls = append(d.calls, addr)
	if addr == d.failAddr {
		return net.ErrClosed
	}
	return nil
}

func TestDirectEchoReplyKeepsReceivedTransport(t *testing.T) {
	st, err := state.LoadOrCreate("")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{State: st, TUN: tun.NewMemoryDevice("reply-transport", 1280)})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	until := time.Now().Add(time.Minute)
	e.controlUntil.Store(&until)

	local, remote := netip.MustParseAddr("10.77.77.1"), netip.MustParseAddr("10.77.77.2")
	pr := &peerRuntime{nodeKey: types.PublicKey{2}}
	udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:15662"}
	backup := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:15663"}
	tcp := types.Endpoint{Proto: types.ProtoTCP, Addr: udp.Addr}
	ud := &replyRecorder{proto: udp.Proto, failAddr: udp.Addr}
	td := &replyRecorder{proto: tcp.Proto}
	e.hub.Register(ud)
	e.hub.Register(td)
	e.selector.RecordRx(pr.nodeKey, tcp, time.Millisecond)
	e.selector.RecordRx(pr.nodeKey, udp, 40*time.Millisecond)
	e.selector.RecordRx(pr.nodeKey, backup, 50*time.Millisecond)

	receive := func(seq uint16, arrival types.Endpoint) pktutil.ParsedPacket {
		t.Helper()
		raw := pktutil.BuildUDPPacket(remote, local, 0, 0, nil)
		raw[9] = pktutil.ProtoICMPv4
		clear(raw[20:])
		raw[20] = 8
		binary.BigEndian.PutUint16(raw[24:], 41)
		binary.BigEndian.PutUint16(raw[26:], seq)
		req, err := pktutil.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		e.returnPaths.observe(pr, req, arrival)
		reply, ok := pktutil.BuildICMPEchoReply(req)
		if !ok {
			t.Fatal("could not build Echo reply")
		}
		pkt, err := pktutil.Parse(reply)
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	outbound := func(pkt pktutil.ParsedPacket) outboundFrame {
		return outboundFrame{peer: pr, wire: []byte{byte(pkt.ICMPSeq)}, reply: e.returnPaths.outbound(pr, pkt)}
	}
	first := receive(1, udp)
	second := receive(2, tcp)
	e.dispatchOutboundFrames([]outboundFrame{outbound(first), outbound(second)}, nil)
	if !slices.Equal(ud.calls, []string{udp.Addr, backup.Addr}) || !slices.Equal(td.calls, []string{tcp.Addr}) {
		t.Fatalf("unexpected protocol dispatch: UDP=%v TCP=%v", ud.calls, td.calls)
	}
	ud.failAddr = backup.Addr
	e.dispatchOutboundFrames([]outboundFrame{outbound(receive(3, backup))}, nil)
	if len(td.calls) != 1 {
		t.Fatalf("failed UDP reply fell back to TCP: %v", td.calls)
	}
}

func TestFlowInitiatorCanStillChangePaths(t *testing.T) {
	var paths returnPathTable
	pr := new(peerRuntime)
	local, remote := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	request, err := pktutil.Parse(pktutil.BuildUDPPacket(local, remote, 45100, 443, nil))
	if err != nil {
		t.Fatal(err)
	}
	response, err := pktutil.Parse(pktutil.BuildUDPPacket(remote, local, 443, 45100, nil))
	if err != nil {
		t.Fatal(err)
	}
	udp := types.Endpoint{Proto: types.ProtoUDP, Addr: "192.0.2.2:15662"}
	hy2 := types.Endpoint{Proto: types.ProtoHY2, Addr: "192.0.2.2:15663"}
	if paths.outbound(pr, request).Proto != "" {
		t.Fatal("locally initiated flow did not go through normal selection")
	}
	paths.observe(pr, response, hy2)
	if paths.outbound(pr, request).Proto != "" {
		t.Fatal("a reply pinned the locally initiated flow")
	}
	paths.reset()
	paths.observe(pr, response, hy2)
	if got := paths.outbound(pr, request); got != hy2 {
		t.Fatalf("responding flow used %v, want %v", got, hy2)
	}
	paths.observe(pr, response, udp)
	if got := paths.outbound(pr, request); got != udp {
		t.Fatalf("responding flow did not follow the protocol change: %v", got)
	}
}
