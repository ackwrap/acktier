package transport

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestBufferedConnPairDeadlines(t *testing.T) {
	writer, reader := newBufferedConnPair(4)
	defer writer.Close()
	defer reader.Close()

	if _, err := writer.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := writer.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	writeResult := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte("!"))
		writeResult <- err
	}()
	select {
	case err := <-writeResult:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked write returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked write did not wake on its deadline")
	}

	if err := reader.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [4]byte
	if n, err := reader.Read(buf[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired read with queued bytes returned %d, %v", n, err)
	}
	if err := reader.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(reader, buf[:]); err != nil || string(buf[:]) != "data" {
		t.Fatalf("deadline consumed queued bytes: %q, %v", buf, err)
	}
}
