package transport_test

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/ackwrap/acktier/internal/daemon/transport"
	"github.com/ackwrap/acktier/pkg/types"
)

func TestUDPDriverPacketHandlerOwnsDatagrams(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	packets := make(chan []byte, 2)
	driver := transport.NewUDPDriver(receiver, func(pkt []byte, _ types.Endpoint) {
		select {
		case packets <- pkt:
		case <-ctx.Done():
		}
	})
	defer driver.Close()

	sender, err := net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	var received [][]byte
	want := [][]byte{[]byte("first"), []byte("other")}
	for _, pkt := range want {
		if _, err := sender.Write(pkt); err != nil {
			t.Fatal(err)
		}
		// Wait for the first dispatch before sending the second datagram,
		// so the receiver reuses its previous socket buffer.
		select {
		case got := <-packets:
			received = append(received, got)
		case <-ctx.Done():
			t.Fatal("timed out waiting for UDP callback")
		}
	}
	for i, got := range received {
		if !bytes.Equal(got, want[i]) {
			t.Fatalf("retained datagram %d: got %q, want %q", i, got, want[i])
		}
	}
}
