package transport

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestHY2IPDatagramBypassesBlockedStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewHY2Driver(socket, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := NewHY2Driver(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	type delivery struct {
		packet []byte
		id     uint64
	}
	rx := make(chan delivery, 8)
	server.SetBatchHandler(func(pkts [][]byte, ep types.Endpoint, id uint64) {
		server.MarkAuthenticated(ep.Addr, id)
		for _, p := range pkts {
			rx <- delivery{bytes.Clone(p), id}
		}
	})
	check := func(want []byte) uint64 {
		t.Helper()
		select {
		case got := <-rx:
			if !bytes.Equal(got.packet, want) {
				t.Fatal("unexpected payload")
			}
			return got.id
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return 0
		}
	}
	addr := server.LocalAddr()
	control := []byte("reliable control")
	if err := client.Send(ctx, addr, control); err != nil {
		t.Fatal(err)
	}
	id := check(control)
	tc, err := client.dialPeer(ctx, addr)
	if err != nil || tc.hy2Data == nil {
		t.Fatalf("no datagram negotiation: %v", err)
	}
	ip := make([]byte, 20)
	ip[0], ip[3] = 0x45, 20
	data := make([]byte, protocol.DataWireOverhead+20)
	protocol.WriteHeader(data, protocol.PacketData, protocol.IPDataFlags(ip))
	large := append(bytes.Clone(data), make([]byte, 8192)...)
	if err := client.Send(ctx, addr, large); err != nil {
		t.Fatal(err)
	}
	if check(large) != id {
		t.Fatal("oversized data changed connection")
	}

	// Leave the stream reader waiting for byte 2 of a length prefix.
	if _, err := tc.hy2Data.Stream.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	// A blocked reliable writer must not hold the datagram path either.
	tc.hy2WriteGate <- struct{}{}
	sendCtx, stop := context.WithTimeout(ctx, time.Second)
	err = client.Send(sendCtx, addr, data)
	stop()
	<-tc.hy2WriteGate
	if err != nil {
		t.Fatal(err)
	}
	if check(data) != id {
		t.Fatal("datagram lost the exact connection identity")
	}
	if _, err := tc.hy2Data.Stream.Write([]byte{1, 'x'}); err != nil {
		t.Fatal(err)
	}
	check([]byte{'x'})
}
