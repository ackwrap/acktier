package transport

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// benchStreamPair connects a dialing driver to a listening driver and counts
// payload bytes delivered through the receiver's batch handler.
type benchStreamPair struct {
	client   *TCPDriver
	addr     string
	received atomic.Int64
	close    func()
}

func newHY2BenchPair(b *testing.B) *benchStreamPair {
	b.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	p := &benchStreamPair{}
	server, err := NewHY2Driver(socket, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	server.SetBatchHandler(func(pkts [][]byte, _ types.Endpoint, _ uint64) {
		n := 0
		for _, pkt := range pkts {
			n += len(pkt)
		}
		p.received.Add(int64(n))
	})
	client, err := NewHY2Driver(nil, nil, nil)
	if err != nil {
		server.Close()
		b.Fatal(err)
	}
	p.client = client.TCPDriver
	p.addr = server.LocalAddr()
	p.close = func() {
		_ = client.Close()
		_ = server.Close()
	}
	// Inbound streams start unauthenticated with a 4 KiB reader; mark every
	// accepted stream authenticated so the benchmark measures the data plane.
	go func() {
		for range 200 {
			server.TCPDriver.mu.RLock()
			for _, tc := range server.TCPDriver.conns {
				tc.authenticated.Store(true)
			}
			server.TCPDriver.mu.RUnlock()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return p
}

func benchmarkStreamDriver(b *testing.B, pair *benchStreamPair, frameSize, batch int) {
	defer pair.close()
	pkts := make([][]byte, batch)
	for i := range pkts {
		pkts[i] = make([]byte, frameSize)
		pkts[i][0] = 0xAC
	}
	ctx := context.Background()
	// Establish the session and warm past slow start.
	for range 64 {
		if _, err := pair.client.SendBatch(ctx, pair.addr, pkts); err != nil {
			b.Fatal(err)
		}
	}
	waitReceived(b, pair, int64(64*batch*frameSize))
	pair.received.Store(0)

	b.SetBytes(int64(frameSize * batch))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := pair.client.SendBatch(ctx, pair.addr, pkts); err != nil {
			b.Fatal(err)
		}
	}
	waitReceived(b, pair, int64(b.N*batch*frameSize))
	b.StopTimer()
}

func waitReceived(b *testing.B, pair *benchStreamPair, want int64) {
	deadline := time.Now().Add(30 * time.Second)
	for pair.received.Load() < want {
		if time.Now().After(deadline) {
			b.Fatalf("received %d of %d bytes", pair.received.Load(), want)
		}
		time.Sleep(50 * time.Microsecond)
	}
}

func BenchmarkHY2DriverThroughput(b *testing.B) {
	for _, batch := range []int{1, 16, 64} {
		b.Run("1400Bx"+strconv.Itoa(batch), func(b *testing.B) {
			benchmarkStreamDriver(b, newHY2BenchPair(b), 1400, batch)
		})
	}
}
