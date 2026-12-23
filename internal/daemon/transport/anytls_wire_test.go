package transport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

type anyTLSWireTestConn struct {
	net.Conn
	input         *bytes.Reader
	output        bytes.Buffer
	writeCalls    int
	writeSizes    []int
	writeDeadline time.Time
}

func (c *anyTLSWireTestConn) Read(data []byte) (int, error) {
	return c.input.Read(data)
}

func (c *anyTLSWireTestConn) Write(data []byte) (int, error) {
	if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	c.writeCalls++
	c.writeSizes = append(c.writeSizes, len(data))
	return c.output.Write(data)
}

func (c *anyTLSWireTestConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline = t
	return nil
}

func (c *anyTLSWireTestConn) SetDeadline(t time.Time) error {
	c.writeDeadline = t
	return nil
}

func (c *anyTLSWireTestConn) Close() error { return nil }

// Build test frames from the published wire fields independently of the writer.
func anyTLSWireTestFrame(command byte, stream uint32, payload []byte) []byte {
	header := []byte{command, byte(stream >> 24), byte(stream >> 16), byte(stream >> 8), byte(stream), byte(len(payload) >> 8), byte(len(payload))}
	return append(header, payload...)
}

func anyTLSWireTestAuth() []byte {
	hash := sha256.Sum256([]byte(peerCarrierAuth))
	return append(hash[:], 0, 2, 0, 0)
}

const anyTLSWireTestTarget = "\x03\x14peer.acktier.invalid\x00\x01"

func TestAnyTLSWireNegotiationAndDataRemainder(t *testing.T) {
	const streamID = 0x01020304
	for _, version := range []int{1, 2} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			settings := "v=" + strconv.Itoa(version) + "\npadding-md5=" + defaultAnyTLSPadding.digest
			data := append(anyTLSWireTestAuth(), anyTLSWireTestFrame(0, 0, []byte{0, 0})...)
			data = append(data, anyTLSWireTestFrame(4, 0, []byte(settings))...)
			data = append(data, anyTLSWireTestFrame(1, streamID, nil)...)
			data = append(data, anyTLSWireTestFrame(2, streamID, []byte(anyTLSWireTestTarget[:4]))...)
			data = append(data, anyTLSWireTestFrame(2, streamID, []byte(anyTLSWireTestTarget[4:]+"first data"))...)
			data = append(data, anyTLSWireTestFrame(8, streamID, nil)...)
			data = append(data, anyTLSWireTestFrame(2, streamID, []byte(" and the rest"))...)
			data = append(data, anyTLSWireTestFrame(3, streamID, nil)...)

			conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
			stream, err := acceptAnyTLSStream(conn)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(stream)
			if err != nil || string(body) != "first data and the rest" {
				t.Fatalf("stream data = %q, err = %v", body, err)
			}
			var want []byte
			if version == 2 {
				want = append(anyTLSWireTestFrame(10, 0, []byte("v=2")), anyTLSWireTestFrame(7, streamID, nil)...)
			}
			want = append(want, anyTLSWireTestFrame(9, streamID, nil)...)
			if !bytes.Equal(conn.output.Bytes(), want) {
				t.Fatalf("control frames = %x, want %x", conn.output.Bytes(), want)
			}
			if _, err := stream.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("read after stream closure = %v", err)
			}
		})
	}
}

func TestAnyTLSWireRejectsInvalidOpenings(t *testing.T) {
	badAuth := anyTLSWireTestAuth()
	badAuth[0] ^= 1
	settings := anyTLSWireTestFrame(4, 0, []byte("v=2\npadding-md5="+defaultAnyTLSPadding.digest))
	syn := anyTLSWireTestFrame(1, 1, nil)
	badTarget := []byte(anyTLSWireTestTarget)
	badTarget[len(badTarget)-1] = 2
	tests := []struct {
		name   string
		input  []byte
		output []byte
	}{
		{"authentication", badAuth, nil},
		{"settings required", append(anyTLSWireTestAuth(), syn...), anyTLSWireTestFrame(5, 0, []byte("invalid AckTier AnyTLS session"))},
		{
			"built-in service only",
			append(append(append(anyTLSWireTestAuth(), settings...), syn...), anyTLSWireTestFrame(2, 1, badTarget)...),
			append(anyTLSWireTestFrame(10, 0, []byte("v=2")), anyTLSWireTestFrame(7, 1, []byte("target is not the AckTier peer service"))...),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn := &anyTLSWireTestConn{input: bytes.NewReader(test.input)}
			if _, err := acceptAnyTLSStream(conn); err == nil {
				t.Fatal("invalid stream was accepted")
			}
			if !bytes.Equal(conn.output.Bytes(), test.output) {
				t.Fatalf("control frames = %x, want %x", conn.output.Bytes(), test.output)
			}
		})
	}
}

func TestAnyTLSWirePaddingUpdateAndTruncatedData(t *testing.T) {
	data := anyTLSWireTestFrame(6, 0, []byte("stop=3\n2=64-64"))
	data = append(data, anyTLSWireTestFrame(2, 1, []byte("ready"))...)
	data = append(data, []byte{2, 0, 0, 0, 1, 0, 2, 'x'}...) // Declares two bytes, carries only one.
	conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
	stream, err := openAnyTLSStream(conn)
	if err != nil {
		t.Fatal(err)
	}
	var ready [5]byte
	if _, err := io.ReadFull(stream, ready[:]); err != nil || string(ready[:]) != "ready" {
		t.Fatalf("ready = %q, err = %v", ready, err)
	}
	conn.output.Reset()
	payload := []byte("hello")
	if n, err := stream.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	want := anyTLSWireTestFrame(2, 1, payload)
	want = append(want, anyTLSWireTestFrame(0, 0, make([]byte, 64-len(want)-7))...)
	if !bytes.Equal(conn.output.Bytes(), want) {
		t.Fatalf("padded record = %x, want %x", conn.output.Bytes(), want)
	}
	if data, err := io.ReadAll(stream); string(data) != "x" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated frame = %q, %v", data, err)
	}
}

func TestAnyTLSWireV1OmittedVersion(t *testing.T) {
	const streamID = 1
	settings := "padding-md5=" + defaultAnyTLSPadding.digest
	data := append(anyTLSWireTestAuth(), anyTLSWireTestFrame(4, 0, []byte(settings))...)
	data = append(data, anyTLSWireTestFrame(1, streamID, nil)...)
	data = append(data, anyTLSWireTestFrame(2, streamID, []byte(anyTLSWireTestTarget+"v1 payload"))...)
	data = append(data, anyTLSWireTestFrame(3, streamID, nil)...)

	conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
	stream, err := acceptAnyTLSStream(conn)
	if err != nil {
		t.Fatal(err)
	}
	if got := stream.peerVersion.Load(); got != 1 {
		t.Fatalf("peerVersion = %d, want 1", got)
	}
	if err := stream.Ping(); err == nil {
		t.Fatal("v1 stream should reject v2 Ping")
	}
	body, err := io.ReadAll(stream)
	if err != nil || string(body) != "v1 payload" {
		t.Fatalf("stream data = %q, err = %v", body, err)
	}
	if conn.output.Len() != 0 {
		t.Fatalf("v1 server wrote unexpected control frames: %x", conn.output.Bytes())
	}
}

func TestAnyTLSWireRejectsDuplicateServerControlAndPreOpeningFlood(t *testing.T) {
	t.Run("duplicate server config", func(t *testing.T) {
		data := append(anyTLSWireTestFrame(10, 0, []byte("v=2")), anyTLSWireTestFrame(10, 0, []byte("v=2"))...)
		conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
		stream, err := openAnyTLSStream(conn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Read(make([]byte, 1)); err == nil {
			t.Fatal("duplicate ServerConfig was accepted")
		}
	})

	t.Run("duplicate synack", func(t *testing.T) {
		data := append(anyTLSWireTestFrame(7, 1, nil), anyTLSWireTestFrame(7, 1, nil)...)
		conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
		stream, err := openAnyTLSStream(conn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Read(make([]byte, 1)); err == nil {
			t.Fatal("duplicate SYNACK was accepted")
		}
	})

	t.Run("pre-opening waste flood", func(t *testing.T) {
		data := anyTLSWireTestAuth()
		for range anyTLSMaxPreOpeningFrames + 1 {
			data = append(data, anyTLSWireTestFrame(0, 0, nil)...)
		}
		conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
		if _, err := acceptAnyTLSStream(conn); err == nil {
			t.Fatal("excessive pre-opening waste frames were accepted")
		}
	})
}

func TestAnyTLSWireTLSRecordAlignmentAndCoalescing(t *testing.T) {
	conn := &anyTLSWireTestConn{input: bytes.NewReader(nil)}
	stream, err := openAnyTLSStream(conn)
	if err != nil {
		t.Fatal(err)
	}
	// Advance past initial padding records into steady state.
	stream.writeMu.Lock()
	stream.padding = nil
	stream.writeMu.Unlock()

	conn.output.Reset()
	conn.writeCalls = 0
	conn.writeSizes = nil

	payload := make([]byte, 200<<10)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	n, err := stream.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if conn.writeCalls != 1 {
		t.Fatalf("writeCalls = %d, want 1 coalesced write", conn.writeCalls)
	}

	// Verify every full PSH frame is exactly 4*16 KiB TLS-record aligned (7 + 65529 = 65536).
	wire := conn.output.Bytes()
	var decoded []byte
	for len(wire) > 0 {
		if len(wire) < anyTLSHeaderSize {
			t.Fatalf("truncated frame header: %d bytes left", len(wire))
		}
		cmd := anyTLSCommand(wire[0])
		sid := binary.BigEndian.Uint32(wire[1:5])
		size := int(binary.BigEndian.Uint16(wire[5:7]))
		if cmd != anyTLSPush || sid != anyTLSClientStreamID {
			t.Fatalf("unexpected frame cmd=%d sid=%d", cmd, sid)
		}
		if len(wire) > anyTLSHeaderSize+size && anyTLSHeaderSize+size != 4*anyTLSMaxRecord {
			t.Fatalf("full PSH frame wire size = %d, want %d (4*16 KiB)", anyTLSHeaderSize+size, 4*anyTLSMaxRecord)
		}
		decoded = append(decoded, wire[anyTLSHeaderSize:anyTLSHeaderSize+size]...)
		wire = wire[anyTLSHeaderSize+size:]
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatal("decoded payload mismatch")
	}
}

type recordLimitedConn struct{ *anyTLSWireTestConn }

func (c recordLimitedConn) Read(p []byte) (int, error) {
	return c.input.Read(p[:min(len(p), anyTLSMaxRecord)])
}

func TestAnyTLSWireReadAcrossRecordsStopsAtPushBoundary(t *testing.T) {
	payload := bytes.Repeat([]byte{17}, 48<<10)
	data := append(anyTLSWireTestFrame(2, 1, payload), anyTLSWireTestFrame(2, 1, []byte("end"))...)
	conn := recordLimitedConn{&anyTLSWireTestConn{input: bytes.NewReader(data)}}
	s := &anyTLSStream{Conn: conn, id: 1}
	buf := make([]byte, 64<<10)
	if n, err := s.Read(buf); err != nil || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("bulk push: n=%d err=%v", n, err)
	}
	if n, err := s.Read(buf); err != nil || string(buf[:n]) != "end" {
		t.Fatalf("next push: n=%d err=%v", n, err)
	}
}

func TestAnyTLSWireHeartbeatUnderExpiredWriteDeadline(t *testing.T) {
	data := append(anyTLSWireTestFrame(10, 0, []byte("v=2")), anyTLSWireTestFrame(7, 1, nil)...)
	data = append(data, anyTLSWireTestFrame(8, 0, nil)...)
	data = append(data, anyTLSWireTestFrame(2, 1, []byte("alive"))...)
	conn := &anyTLSWireTestConn{input: bytes.NewReader(data)}
	stream, err := openAnyTLSStream(conn)
	if err != nil {
		t.Fatal(err)
	}
	stream.writeMu.Lock()
	stream.padding = nil
	stream.writeMu.Unlock()
	conn.output.Reset()

	// Simulate an idle TCPDriver connection whose previous write deadline already expired.
	expired := time.Now().Add(-time.Second)
	if err := stream.SetWriteDeadline(expired); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(stream, got); err != nil || string(got) != "alive" {
		t.Fatalf("ReadFull = %q, err = %v", got, err)
	}
	want := anyTLSWireTestFrame(9, 0, nil)
	if !bytes.Equal(conn.output.Bytes(), want) {
		t.Fatalf("heartbeat reply = %x, want %x", conn.output.Bytes(), want)
	}
	if !conn.writeDeadline.Equal(expired) {
		t.Fatalf("writeDeadline was not restored: got %v, want %v", conn.writeDeadline, expired)
	}
	if stream.peerVersion.Load() != 2 {
		t.Fatalf("peerVersion = %d, want 2", stream.peerVersion.Load())
	}
	// Ping should also succeed despite the expired idle deadline.
	conn.output.Reset()
	if err := stream.Ping(); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if !bytes.Equal(conn.output.Bytes(), anyTLSWireTestFrame(8, 0, nil)) {
		t.Fatalf("Ping frame = %x", conn.output.Bytes())
	}
}

type gatedDeadlineConn struct {
	anyTLSWireTestConn
	mu            sync.Mutex
	inWrite       chan struct{}
	releaseWrite  chan struct{}
	lastWriteDL   time.Time
	lastReadDL    time.Time
	writeDLDuring time.Time
}

func (c *gatedDeadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writeDLDuring = c.lastWriteDL
	inCh := c.inWrite
	relCh := c.releaseWrite
	c.mu.Unlock()
	if inCh != nil {
		close(inCh)
	}
	if relCh != nil {
		<-relCh
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.output.Write(p)
}

func (c *gatedDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.lastWriteDL = t
	c.mu.Unlock()
	return nil
}

func (c *gatedDeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.lastReadDL = t
	c.mu.Unlock()
	return nil
}

func (c *gatedDeadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.lastReadDL = t
	c.lastWriteDL = t
	c.mu.Unlock()
	return nil
}

func TestAnyTLSWriteControlAndSetWriteDeadlineConcurrency(t *testing.T) {
	newStream := func() (*anyTLSStream, *gatedDeadlineConn) {
		conn := &gatedDeadlineConn{}
		s := &anyTLSStream{Conn: conn, id: 1}
		s.peerVersion.Store(2)
		return s, conn
	}

	// Order 1: Caller sets a new shorter write deadline WHILE writeControl is blocked in network Write.
	// SetWriteDeadline must NOT block on Write and must NOT clobber the active control extension;
	// once writeControl completes, the underlying conn deadline MUST equal caller's new deadline.
	s1, conn1 := newStream()
	expired := time.Now().Add(-time.Second)
	if err := s1.SetWriteDeadline(expired); err != nil {
		t.Fatal(err)
	}
	conn1.inWrite = make(chan struct{})
	conn1.releaseWrite = make(chan struct{})
	pingDone := make(chan error, 1)
	go func() { pingDone <- s1.Ping() }()

	<-conn1.inWrite
	newShortDL := time.Now().Add(200 * time.Millisecond)
	setDone := make(chan error, 1)
	go func() { setDone <- s1.SetWriteDeadline(newShortDL) }()
	select {
	case err := <-setDone:
		if err != nil {
			t.Fatalf("SetWriteDeadline failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetWriteDeadline blocked while writeControl was in network I/O")
	}
	conn1.mu.Lock()
	midDL := conn1.lastWriteDL
	conn1.mu.Unlock()
	if !midDL.After(newShortDL) {
		t.Fatalf("SetWriteDeadline clobbered active control write extension: mid=%v newShort=%v", midDL, newShortDL)
	}
	close(conn1.releaseWrite)
	if err := <-pingDone; err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	conn1.mu.Lock()
	finalDL := conn1.lastWriteDL
	conn1.mu.Unlock()
	if !finalDL.Equal(newShortDL) {
		t.Fatalf("final write deadline = %v, want caller's latest %v", finalDL, newShortDL)
	}

	// Order 2: Caller clears deadline via SetDeadline(time.Time{}) WHILE writeControl is in Write.
	// Once writeControl completes, the underlying conn write deadline MUST remain cleared (zero).
	s2, conn2 := newStream()
	if err := s2.SetWriteDeadline(expired); err != nil {
		t.Fatal(err)
	}
	conn2.inWrite = make(chan struct{})
	conn2.releaseWrite = make(chan struct{})
	pingDone2 := make(chan error, 1)
	go func() { pingDone2 <- s2.Ping() }()

	<-conn2.inWrite
	if err := s2.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("SetDeadline(zero) failed: %v", err)
	}
	close(conn2.releaseWrite)
	if err := <-pingDone2; err != nil {
		t.Fatalf("Ping2 failed: %v", err)
	}
	conn2.mu.Lock()
	finalDL2 := conn2.lastWriteDL
	conn2.mu.Unlock()
	if !finalDL2.IsZero() {
		t.Fatalf("final write deadline after SetDeadline(zero) = %v, want zero", finalDL2)
	}
}

func BenchmarkAnyTLSStreamThroughput(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10, 200 << 10} {
		b.Run(strconv.Itoa(size/1024)+"KiB", func(b *testing.B) {
			cert, err := GenerateEphemeralTLSConfig()
			if err != nil {
				b.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()

			const warmRecords = 10
			warmBytes := int64(warmRecords * size)
			targetBytes := warmBytes + int64(b.N)*int64(size)
			warmed := make(chan struct{})
			allRead := make(chan struct{})
			serverErr := make(chan error, 1)
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				raw, err := ln.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer raw.Close()
				tlsConn := tls.Server(raw, cert)
				if err := tlsConn.Handshake(); err != nil {
					serverErr <- err
					return
				}
				stream, err := acceptAnyTLSStream(tlsConn)
				if err != nil {
					serverErr <- err
					return
				}
				buf := make([]byte, 256<<10)
				var total int64
				warmedClosed, allClosed := false, false
				for {
					n, err := stream.Read(buf)
					if n > 0 {
						total += int64(n)
						if !warmedClosed && total >= warmBytes {
							close(warmed)
							warmedClosed = true
						}
						if !allClosed && total >= targetBytes {
							close(allRead)
							allClosed = true
						}
					}
					if err != nil {
						if total < targetBytes {
							serverErr <- fmt.Errorf("short receive: got %d bytes, want %d (err=%v)", total, targetBytes, err)
							return
						}
						if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
							serverErr <- nil
						} else {
							serverErr <- err
						}
						return
					}
				}
			}()

			rawClient, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				b.Fatal(err)
			}
			tlsClient := tls.Client(rawClient, cert)
			if err := tlsClient.Handshake(); err != nil {
				rawClient.Close()
				b.Fatal(err)
			}
			clientStream, err := openAnyTLSStream(tlsClient)
			if err != nil {
				rawClient.Close()
				b.Fatal(err)
			}
			// Warm past initial padding records and wait until receiver drains warmup.
			payload := make([]byte, size)
			for range warmRecords {
				if _, err := clientStream.Write(payload); err != nil {
					clientStream.Close()
					b.Fatal(err)
				}
			}
			select {
			case <-warmed:
			case err := <-serverErr:
				clientStream.Close()
				b.Fatalf("receiver failed during warmup: %v", err)
			}

			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := clientStream.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			// Wait for receiver to confirm all benchmark bytes before stopping the timer.
			select {
			case <-allRead:
			case err := <-serverErr:
				b.Fatalf("receiver failed before confirming all bytes: %v", err)
			}
			b.StopTimer()
			_ = clientStream.Close()
			<-serverDone
			if err := <-serverErr; err != nil {
				b.Fatalf("receiver error: %v", err)
			}
		})
	}
}
