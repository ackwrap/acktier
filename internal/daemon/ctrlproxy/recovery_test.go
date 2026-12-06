package ctrlproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

func TestLostWindowUpdateRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sender, receiver *Stream
		var dropUpdate atomic.Bool
		sender = newStream(1, "sender", "receiver", func(f Frame) { receiver.handleFrame(f) }, nil)
		receiver = newStream(1, "receiver", "sender", func(f Frame) {
			if f.Kind == KindACK && dropUpdate.Swap(false) {
				return
			}
			sender.handleFrame(f)
		}, nil)
		defer sender.abort(net.ErrClosed)
		defer receiver.abort(net.ErrClosed)

		if _, err := sender.Write(make([]byte, maxWindow)); err != nil {
			t.Fatal(err)
		}
		dropUpdate.Store(true)
		if _, err := io.ReadFull(receiver, make([]byte, maxWindow)); err != nil {
			t.Fatal(err)
		}
		_ = sender.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := sender.Write([]byte("x")); err != nil {
			t.Fatalf("writing after the receive window reopened: %v", err)
		}
	})
}

func TestCloseDeliversBufferedResponseAfterOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sender, receiver *Stream
		resumeAt := time.Now().Add(2 * time.Second)
		sender = newStream(1, "relay", "client", func(f Frame) {
			if !time.Now().Before(resumeAt) {
				receiver.handleFrame(f)
			}
		}, nil)
		receiver = newStream(1, "client", "relay", func(f Frame) { sender.handleFrame(f) }, nil)
		defer sender.abort(net.ErrClosed)
		defer receiver.abort(net.ErrClosed)

		const response = "final control response"
		if _, err := io.WriteString(sender, response); err != nil {
			t.Fatal(err)
		}
		_ = sender.Close()
		_ = receiver.SetReadDeadline(time.Now().Add(8 * time.Second))
		got, err := io.ReadAll(receiver)
		if err != nil || string(got) != response {
			t.Fatalf("response after close = %q, %v", got, err)
		}
	})
}

func TestCancelDuringUpstreamDialReleasesSlot(t *testing.T) {
	clientKey, relayKey := types.PublicKey{1}, types.PublicKey{2}
	started, canceled := make(chan struct{}), make(chan struct{})
	var client, relay *Manager
	client = NewManager(Options{SendFrame: func(_ types.PublicKey, raw []byte) {
		relay.HandleFrame(clientKey, raw)
	}})
	defer client.Close()
	relay = NewManager(Options{
		SendFrame:       func(_ types.PublicKey, raw []byte) { client.HandleFrame(relayKey, raw) },
		AllowServerPeer: func(types.PublicKey) bool { return true },
		DialUpstream: func(ctx context.Context) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		},
	})
	defer relay.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.Dial(ctx, relayKey)
		done <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("relay did not begin dialing")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial returned %v", err)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("upstream dial survived client cancellation")
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if relay.serverTotal != 0 || len(relay.streams) != 0 {
		t.Fatal("canceled connection still occupies a relay slot")
	}
}
