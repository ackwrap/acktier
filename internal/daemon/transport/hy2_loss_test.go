package transport

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// Run on a loopback netem link for a transport-only comparison. A fixed
// observation window includes the cost of losses rather than waiting forever
// for the last unreliable packet. No Internet destinations are involved.
func TestHY2LossLatencyAB(t *testing.T) {
	if os.Getenv("ACKTIER_HY2_LOSS_BENCH") != "1" {
		t.Skip("requires a shaped loopback interface")
	}
	for _, mode := range []string{"stream", "datagram"} {
		t.Run(mode, func(t *testing.T) {
			const count = 1024
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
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
			ready := make(chan struct{})
			delays := make(chan time.Duration, count)
			start := time.Now()
			server.SetBatchHandler(func(packets [][]byte, ep types.Endpoint, id uint64) {
				for _, p := range packets {
					if len(p) == 1 {
						server.MarkAuthenticated(ep.Addr, id)
						close(ready)
					} else {
						delays <- time.Since(start) - time.Duration(binary.BigEndian.Uint64(p[20:28]))
					}
				}
			})
			if err := client.Send(ctx, server.LocalAddr(), []byte{0}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ready:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			p := make([]byte, 1060)
			var flags byte
			if mode == "datagram" {
				flags = protocol.IPDataFlags([]byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
				if client.DatagramPayloadLimit(server.LocalAddr()) < len(p) {
					t.Fatal("test frame would use reliable stream")
				}
			}
			protocol.WriteHeader(p, protocol.PacketData, flags)
			tick := time.NewTicker(2 * time.Millisecond)
			defer tick.Stop()
			for range count {
				<-tick.C
				binary.BigEndian.PutUint64(p[20:28], uint64(time.Since(start)))
				if err := client.Send(ctx, server.LocalAddr(), p); err != nil {
					t.Fatal(err)
				}
			}
			cutoff := time.NewTimer(time.Second)
			defer cutoff.Stop()
			var values []time.Duration
		collect:
			for len(values) < count {
				select {
				case delay := <-delays:
					values = append(values, delay)
				case <-cutoff.C:
					break collect
				}
			}
			if len(values) == 0 {
				t.Fatal("no frames received")
			}
			slices.Sort(values)
			t.Logf("received=%d/%d p50=%v p95=%v p99=%v", len(values), count, values[len(values)/2], values[(len(values)-1)*95/100], values[(len(values)-1)*99/100])
		})
	}
}
