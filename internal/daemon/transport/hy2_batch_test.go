package transport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestHY2BorrowedBatchAcrossReads(t *testing.T) {
	wire := []byte{0, 1, 'a', 0, 2, 'b', 'c'}
	jumbo := bytes.Repeat([]byte{0x5a}, protocol.MaxFrameSize)
	tail := binary.BigEndian.AppendUint16(nil, uint16(len(jumbo)))
	tail = append(tail, jumbo...)
	r := bufio.NewReaderSize(io.MultiReader(
		bytes.NewReader(append(wire, tail[:3]...)),
		bytes.NewReader(tail[3:]),
		bytes.NewReader([]byte{0, 0}),
	), peerStreamBufferSize)

	var frames [maxStreamRecvBatch][]byte
	count, consumed, err := peekStreamFrames(r, frames[:])
	if err != nil || count != 2 || consumed != len(wire) {
		t.Fatalf("first batch: count=%d, consumed=%d, err=%v", count, consumed, err)
	}
	if string(frames[0]) != "a" || string(frames[1]) != "bc" || cap(frames[1]) != len(frames[1]) {
		t.Fatalf("bad frame slices: %q", frames[:count])
	}
	buffered, err := r.Peek(consumed)
	if err != nil || &frames[1][0] != &buffered[5] {
		t.Fatal("frame payload was copied")
	}
	frames[1][0] = 'd' // Engine consumers can decrypt a borrowed frame in place.
	if _, err := r.Discard(consumed); err != nil {
		t.Fatal(err)
	}
	count, consumed, err = peekStreamFrames(r, frames[:])
	if err != nil || count != 1 || consumed != len(tail) || !bytes.Equal(frames[0], jumbo) {
		t.Fatalf("fragmented jumbo: count=%d, consumed=%d, err=%v", count, consumed, err)
	}
	if _, err := r.Discard(consumed); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peekStreamFrames(r, frames[:]); !errors.Is(err, protocol.ErrShortPacket) {
		t.Fatalf("empty frame: got %v, want ErrShortPacket", err)
	}
}

type hy2WriteProbe struct {
	net.Conn
	writing chan struct{}
}

func (c hy2WriteProbe) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func TestHY2WriteWaitHonorsContext(t *testing.T) {
	source, peer := net.Pipe()
	defer source.Close()
	defer peer.Close()
	probe := hy2WriteProbe{Conn: source, writing: make(chan struct{}, 1)}
	d := newStreamDriver(types.ProtoHY2, nil, nil, nil)
	defer d.Close()
	tc := d.newPeerConn("peer", probe, false)

	type sendResult struct {
		n   int
		err error
	}
	send := func(ctx context.Context, payload string) <-chan sendResult {
		result := make(chan sendResult, 1)
		go func() {
			n, err := tc.sendBatch(ctx, [][]byte{[]byte(payload)})
			result <- sendResult{n, err}
		}()
		return result
	}
	first := send(t.Context(), "first")
	select {
	case <-probe.writing:
	case <-time.After(time.Second):
		t.Fatal("first send did not reach the stream")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	select {
	case got := <-send(ctx, "must not be sent"):
		if got.n != 0 || !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("waiting send returned %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting send did not honor its deadline")
	}
	select {
	case got := <-first:
		t.Fatalf("active send must remain blocked until the peer reads: %+v", got)
	default:
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	reader := bufio.NewReader(peer)
	assertFrame := func(want string, result <-chan sendResult) {
		t.Helper()
		got, err := protocol.ReadFrame(reader)
		if err != nil || string(got) != want {
			t.Fatalf("read %q (%v), want %q", got, err, want)
		}
		sent := <-result
		if sent.n != 1 || sent.err != nil {
			t.Fatalf("send %q: %+v", want, sent)
		}
	}
	assertFrame("first", first)
	assertFrame("after cancellation", send(t.Context(), "after cancellation"))
}
