package protocol

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestWebSocketConnBulkReaderKeepsBufferedBytes(t *testing.T) {
	payload := bytes.Repeat([]byte("bulk"), 32<<10)
	first := encodeRawWSFrame(true, wsOpBinary, true, [4]byte{1, 2, 3, 4}, payload)
	tail := encodeRawWSFrame(true, wsOpBinary, true, [4]byte{8}, []byte("tail"))
	br := bufio.NewReaderSize(bytes.NewReader(append(first, tail...)), 4096)
	c := NewWebSocketConn(nil, br, false).(*wsConn)
	got := make([]byte, len(payload)+4)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, append(payload, "tail"...)) {
		t.Fatal("bulk reader lost pipelined bytes", err)
	}
	if c.r.(*bufio.Reader).Size() < 32<<10 {
		t.Fatal("reader stayed at HTTP buffer size")
	}
}

func TestPongDoesNotBlockReaderOrInheritStaleDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := NewWebSocketConn(a, nil, true)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = c.SetWriteDeadline(time.Now().Add(-time.Minute))
	_ = b.SetDeadline(time.Now().Add(2 * time.Second))
	ping := encodeRawWSFrame(true, wsOpPing, false, [4]byte{}, []byte("abc"))
	data := encodeRawWSFrame(true, wsOpBinary, false, [4]byte{}, []byte("ok"))
	go func() { _, _ = b.Write(append(ping, data...)) }()
	var buf [2]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "ok" {
		t.Fatal(buf, err)
	}
	_, op, _, p := readRawWSFrame(t, b)
	if op != wsOpPong || string(p) != "abc" {
		t.Fatal(op, p)
	}
	if _, err := c.Write([]byte("stale")); err == nil {
		t.Fatal("write deadline lost")
	}
}
