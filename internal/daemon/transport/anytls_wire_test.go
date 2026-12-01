package transport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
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
				for {
					if _, err := stream.Read(buf); err != nil {
						if errors.Is(err, io.EOF) {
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
			// Warm past initial padding records so benchmark measures steady-state data plane.
			payload := make([]byte, size)
			for range 10 {
				if _, err := clientStream.Write(payload); err != nil {
					clientStream.Close()
					b.Fatal(err)
				}
			}

			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := clientStream.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			_ = clientStream.Close()
			<-serverDone
			if err := <-serverErr; err != nil && !errors.Is(err, net.ErrClosed) {
				// Peer closed connection after benchmark completed.
				_ = err
			}
		})
	}
}
