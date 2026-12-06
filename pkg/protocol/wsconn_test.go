package protocol

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
)

// encodeRawWSFrame builds a raw RFC 6455 frame for protocol-level tests.
func encodeRawWSFrame(fin bool, opcode byte, masked bool, maskKey [4]byte, payload []byte) []byte {
	var out []byte
	b0 := opcode & 0x0F
	if fin {
		b0 |= wsBitFIN
	}
	out = append(out, b0)

	var maskBit byte
	if masked {
		maskBit = wsBitMask
	}
	n := len(payload)
	switch {
	case n <= 125:
		out = append(out, maskBit|byte(n))
	case n <= 65535:
		out = append(out, maskBit|126, byte(n>>8), byte(n))
	default:
		out = append(out, maskBit|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		out = append(out, ext[:]...)
	}

	if masked {
		out = append(out, maskKey[:]...)
		maskedPayload := make([]byte, n)
		maskBytes(maskedPayload, payload, maskKey)
		out = append(out, maskedPayload...)
	} else {
		out = append(out, payload...)
	}
	return out
}

// readRawWSFrame reads a single raw RFC 6455 frame directly from r.
func readRawWSFrame(t *testing.T, r io.Reader) (fin bool, opcode byte, masked bool, payload []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("readRawWSFrame header: %v", err)
	}
	fin = (hdr[0] & wsBitFIN) != 0
	opcode = hdr[0] & 0x0F
	masked = (hdr[1] & wsBitMask) != 0
	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			t.Fatalf("readRawWSFrame ext16: %v", err)
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			t.Fatalf("readRawWSFrame ext64: %v", err)
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			t.Fatalf("readRawWSFrame mask: %v", err)
		}
	}
	payload = make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			t.Fatalf("readRawWSFrame payload: %v", err)
		}
		if masked {
			unmaskInPlace(payload, maskKey, 0)
		}
	}
	return fin, opcode, masked, payload
}

func makePattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*31 + int(seed)*17 + i/251) & 0xFF)
	}
	return b
}

func TestComputeWebSocketAcceptAndNewKey(t *testing.T) {
	// RFC 6455 Section 1.3 official test vector.
	const want = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got := ComputeWebSocketAccept("dGhlIHNhbXBsZSBub25jZQ=="); got != want {
		t.Fatalf("ComputeWebSocketAccept = %q, want %q", got, want)
	}
	if got := ComputeWebSocketAccept("  dGhlIHNhbXBsZSBub25jZQ== \t\r\n"); got != want {
		t.Fatalf("ComputeWebSocketAccept with spaces = %q, want %q", got, want)
	}

	k1, err := NewWebSocketKey()
	if err != nil {
		t.Fatalf("NewWebSocketKey: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(k1)
	if err != nil {
		t.Fatalf("NewWebSocketKey invalid base64 %q: %v", k1, err)
	}
	if len(raw) != 16 {
		t.Fatalf("NewWebSocketKey decoded length = %d, want 16", len(raw))
	}
	k2, err := NewWebSocketKey()
	if err != nil {
		t.Fatalf("NewWebSocketKey second call: %v", err)
	}
	if k1 == k2 {
		t.Fatalf("NewWebSocketKey produced duplicate keys: %q", k1)
	}
}

func TestWebSocketConnRoundTripSizesAndPartialReads(t *testing.T) {
	sizes := []struct {
		name string
		size int
	}{
		{"small_7bit", 73},
		{"boundary_125", 125},
		{"boundary_126", 126},
		{"medium_4096", 4096},
		{"boundary_65535", 65535},
		{"large_96KiB", 96 * 1024},
	}

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	client := NewWebSocketConn(cRaw, nil, true)
	server := NewWebSocketConn(sRaw, nil, false)

	// Empty Write(nil) must return 0, nil without emitting any bytes.
	if n, err := client.Write(nil); n != 0 || err != nil {
		t.Fatalf("client.Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := server.Write([]byte{}); n != 0 || err != nil {
		t.Fatalf("server.Write(empty) = (%d, %v), want (0, nil)", n, err)
	}

	readExactChunked := func(r io.Reader, total int, chunkSize int) ([]byte, error) {
		out := make([]byte, 0, total)
		buf := make([]byte, chunkSize)
		for len(out) < total {
			want := total - len(out)
			if want > len(buf) {
				want = len(buf)
			}
			n, err := r.Read(buf[:want])
			if n > 0 {
				out = append(out, buf[:n]...)
			}
			if err != nil {
				return out, err
			}
		}
		return out, nil
	}

	// Test Client -> Server (masked frames) with 17-byte partial reads.
	for i, tc := range sizes {
		t.Run("c2s_"+tc.name, func(t *testing.T) {
			payload := makePattern(tc.size, byte(i+1))
			errCh := make(chan error, 1)
			go func() {
				n, err := client.Write(payload)
				if err == nil && n != len(payload) {
					err = io.ErrShortWrite
				}
				errCh <- err
			}()

			got, err := readExactChunked(server, len(payload), 17)
			if err != nil {
				t.Fatalf("server read: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("client write: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("client->server mismatch for size %d", tc.size)
			}
		})
	}

	// Test Server -> Client (unmasked frames) with 17-byte partial reads.
	for i, tc := range sizes {
		t.Run("s2c_"+tc.name, func(t *testing.T) {
			payload := makePattern(tc.size, byte(i+50))
			errCh := make(chan error, 1)
			go func() {
				n, err := server.Write(payload)
				if err == nil && n != len(payload) {
					err = io.ErrShortWrite
				}
				errCh <- err
			}()

			got, err := readExactChunked(client, len(payload), 17)
			if err != nil {
				t.Fatalf("client read: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("server write: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("server->client mismatch for size %d", tc.size)
			}
		})
	}
}

func TestWebSocketConnClientWriteDoesNotMutateCallerSlice(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	client := NewWebSocketConn(cRaw, nil, true)
	server := NewWebSocketConn(sRaw, nil, false)

	for _, size := range []int{37, 5000, 96 * 1024} {
		orig := makePattern(size, 9)
		snapshot := append([]byte(nil), orig...)

		done := make(chan error, 1)
		go func() {
			got := make([]byte, size)
			_, err := io.ReadFull(server, got)
			if err == nil && !bytes.Equal(got, snapshot) {
				err = errors.New("received payload mismatch")
			}
			done <- err
		}()

		if n, err := client.Write(orig); err != nil || n != size {
			t.Fatalf("client.Write(size=%d) = (%d, %v)", size, n, err)
		}
		if err := <-done; err != nil {
			t.Fatalf("server read(size=%d): %v", size, err)
		}
		if !bytes.Equal(orig, snapshot) {
			t.Fatalf("client.Write mutated caller slice for size %d", size)
		}
	}
}

func TestWebSocketConnFragmentedBinaryReassembly(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	server := NewWebSocketConn(sRaw, nil, false)

	part1 := []byte("acktier-fragment-one-")
	part2 := []byte("middle-chunk-")
	part3 := []byte("final-part-1234567890")
	want := append(append(append([]byte(nil), part1...), part2...), part3...)

	go func() {
		f1 := encodeRawWSFrame(false, wsOpBinary, true, [4]byte{1, 2, 3, 4}, part1)
		f2 := encodeRawWSFrame(false, wsOpContinuation, true, [4]byte{5, 6, 7, 8}, part2)
		f3 := encodeRawWSFrame(true, wsOpContinuation, true, [4]byte{9, 10, 11, 12}, part3)
		_, _ = cRaw.Write(f1)
		_, _ = cRaw.Write(f2)
		_, _ = cRaw.Write(f3)
	}()

	got := make([]byte, len(want))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("ReadFull fragmented: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reassembled = %q, want %q", got, want)
	}
}

func TestWebSocketConnInterleavedPingTriggersAutomaticPong(t *testing.T) {
	// Test both server (replies unmasked Pong) and client (replies masked Pong).
	for _, tc := range []struct {
		name           string
		receiverClient bool
		peerMasked     bool
		wantPongMasked bool
	}{
		{"server_receives_ping", false, true, false},
		{"client_receives_ping", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peerRaw, recvRaw := net.Pipe()
			defer peerRaw.Close()
			defer recvRaw.Close()

			recv := NewWebSocketConn(recvRaw, nil, tc.receiverClient)

			part1 := []byte("before-ping-")
			pingPayload := []byte("keepalive-probe-42")
			part2 := []byte("after-ping-payload")
			wantData := append(append([]byte(nil), part1...), part2...)

			pongDone := make(chan struct{})
			go func() {
				defer close(pongDone)
				// Send first fragment, then an interleaved Ping, an unsolicited Pong, then final continuation.
				f1 := encodeRawWSFrame(false, wsOpBinary, tc.peerMasked, [4]byte{0x11, 0x22, 0x33, 0x44}, part1)
				pingFrame := encodeRawWSFrame(true, wsOpPing, tc.peerMasked, [4]byte{0x55, 0x66, 0x77, 0x88}, pingPayload)
				pongIgnore := encodeRawWSFrame(true, wsOpPong, tc.peerMasked, [4]byte{0x99, 0xAA, 0xBB, 0xCC}, []byte("ignored"))
				f2 := encodeRawWSFrame(true, wsOpContinuation, tc.peerMasked, [4]byte{0xDD, 0xEE, 0xFF, 0x01}, part2)

				if _, err := peerRaw.Write(f1); err != nil {
					t.Errorf("write f1: %v", err)
					return
				}
				if _, err := peerRaw.Write(pingFrame); err != nil {
					t.Errorf("write ping: %v", err)
					return
				}

				// Receiver will automatically write a Pong reply upon processing Ping.
				fin, op, masked, pongBody := readRawWSFrame(t, peerRaw)
				if !fin || op != wsOpPong {
					t.Errorf("expected FIN Pong frame, got fin=%v op=0x%x", fin, op)
				}
				if masked != tc.wantPongMasked {
					t.Errorf("pong masked = %v, want %v", masked, tc.wantPongMasked)
				}
				if !bytes.Equal(pongBody, pingPayload) {
					t.Errorf("pong payload = %q, want %q", pongBody, pingPayload)
				}

				if _, err := peerRaw.Write(pongIgnore); err != nil {
					t.Errorf("write unsolicited pong: %v", err)
					return
				}
				if _, err := peerRaw.Write(f2); err != nil {
					t.Errorf("write f2: %v", err)
					return
				}
			}()

			got := make([]byte, len(wantData))
			if _, err := io.ReadFull(recv, got); err != nil {
				t.Fatalf("ReadFull across interleaved ping: %v", err)
			}
			<-pongDone
			if !bytes.Equal(got, wantData) {
				t.Fatalf("data = %q, want %q", got, wantData)
			}
		})
	}
}

func TestWebSocketConnCloseFrameReturnsEOF(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	server := NewWebSocketConn(sRaw, nil, false)

	closePayload := []byte{0x03, 0xE8, 'b', 'y', 'e'} // status 1000 + reason
	replyCh := make(chan []byte, 1)

	go func() {
		closeFrame := encodeRawWSFrame(true, wsOpClose, true, [4]byte{0xAB, 0xCD, 0xEF, 0x12}, closePayload)
		_, _ = cRaw.Write(closeFrame)

		fin, op, masked, body := readRawWSFrame(t, cRaw)
		if !fin || op != wsOpClose || masked {
			t.Errorf("unexpected close reply: fin=%v op=0x%x masked=%v", fin, op, masked)
		}
		replyCh <- body
	}()

	var buf [32]byte
	n, err := server.Read(buf[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read after Close frame = (%d, %v), want (0, io.EOF)", n, err)
	}

	replyBody := <-replyCh
	if !bytes.Equal(replyBody, []byte{0x03, 0xE8}) {
		t.Fatalf("close reply payload = %x, want 03e8", replyBody)
	}

	// Subsequent Read calls must continue returning io.EOF without touching the socket.
	n, err = server.Read(buf[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("second Read after Close frame = (%d, %v), want (0, io.EOF)", n, err)
	}
}

func TestWebSocketConnLeftoverBufioReaderBytes(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	firstPayload := []byte("pipelined-first-frame-after-http-101")
	secondPayload := []byte("second-frame-from-underlying-conn")
	firstFrame := encodeRawWSFrame(true, wsOpBinary, true, [4]byte{7, 8, 9, 10}, firstPayload)

	// Simulate an HTTP 101 Upgrade request followed immediately by a pipelined WS frame
	// in the same TCP segment already buffered inside *bufio.Reader.
	httpReq := "GET /relay/ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n"
	pipelined := append([]byte(httpReq), firstFrame...)

	go func() {
		_, _ = cRaw.Write(pipelined)
		client := NewWebSocketConn(cRaw, nil, true)
		_, _ = client.Write(secondPayload)
	}()

	br := bufio.NewReaderSize(sRaw, 4096)
	// Consume the HTTP headers up to \r\n\r\n, leaving firstFrame buffered in br.
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading HTTP header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if br.Buffered() == 0 {
		t.Fatalf("expected pipelined WebSocket bytes buffered in bufio.Reader")
	}

	server := NewWebSocketConn(sRaw, br, false)

	got1 := make([]byte, len(firstPayload))
	if _, err := io.ReadFull(server, got1); err != nil {
		t.Fatalf("reading first pipelined frame: %v", err)
	}
	if !bytes.Equal(got1, firstPayload) {
		t.Fatalf("first frame = %q, want %q", got1, firstPayload)
	}

	got2 := make([]byte, len(secondPayload))
	if _, err := io.ReadFull(server, got2); err != nil {
		t.Fatalf("reading second frame: %v", err)
	}
	if !bytes.Equal(got2, secondPayload) {
		t.Fatalf("second frame = %q, want %q", got2, secondPayload)
	}
}

func TestWebSocketConnProtocolWriteReadFrameEndToEnd(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	client := NewWebSocketConn(cRaw, nil, true)
	server := NewWebSocketConn(sRaw, nil, false)

	frames := [][]byte{
		makePattern(16, 1),
		makePattern(256, 2),
		makePattern(1500, 3),
		makePattern(16384, 4),
		makePattern(MaxFrameSize, 5),
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client sends all frames and reads echoed frames back.
	go func() {
		defer wg.Done()
		for i, f := range frames {
			if err := WriteFrame(client, f); err != nil {
				t.Errorf("client WriteFrame[%d]: %v", i, err)
				return
			}
		}
	}()

	// Server reads frames and echoes them back via WriteFrame.
	go func() {
		defer wg.Done()
		for i, want := range frames {
			got, err := ReadFrame(server)
			if err != nil {
				t.Errorf("server ReadFrame[%d]: %v", i, err)
				return
			}
			if !bytes.Equal(got, want) {
				t.Errorf("server frame[%d] mismatch (len %d vs %d)", i, len(got), len(want))
				return
			}
			if err := WriteFrame(server, got); err != nil {
				t.Errorf("server echo WriteFrame[%d]: %v", i, err)
				return
			}
		}
	}()

	for i, want := range frames {
		got, err := ReadFrame(client)
		if err != nil {
			t.Fatalf("client ReadFrame[%d]: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("client echoed frame[%d] mismatch (len %d vs %d)", i, len(got), len(want))
		}
	}
	wg.Wait()
}

func TestWebSocketConnServerRejectsUnmaskedAndOversized(t *testing.T) {
	t.Run("unmasked_client_frame", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		server := NewWebSocketConn(sRaw, nil, false)
		go func() {
			_, _ = cRaw.Write(encodeRawWSFrame(true, wsOpBinary, false, [4]byte{}, []byte("nope")))
		}()

		var buf [16]byte
		if _, err := server.Read(buf[:]); !errors.Is(err, errWSUnmaskedClient) {
			t.Fatalf("server.Read unmasked = %v, want %v", err, errWSUnmaskedClient)
		}
	})

	t.Run("oversized_frame_rejected_before_alloc", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		server := NewWebSocketConn(sRaw, nil, false)
		go func() {
			// Craft only the 14-byte header advertising wsMaxFramePayload+1 bytes.
			var hdr [14]byte
			hdr[0] = wsBitFIN | wsOpBinary
			hdr[1] = wsBitMask | 127
			binary.BigEndian.PutUint64(hdr[2:10], uint64(wsMaxFramePayload+1))
			hdr[10], hdr[11], hdr[12], hdr[13] = 1, 2, 3, 4
			_, _ = cRaw.Write(hdr[:])
		}()

		var buf [16]byte
		if _, err := server.Read(buf[:]); !errors.Is(err, errWSFrameTooLarge) {
			t.Fatalf("server.Read oversized = %v, want %v", err, errWSFrameTooLarge)
		}
	})

	t.Run("client_tolerates_masked_server_frame", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		client := NewWebSocketConn(cRaw, nil, true)
		want := []byte("masked-by-middlebox")
		go func() {
			_, _ = sRaw.Write(encodeRawWSFrame(true, wsOpBinary, true, [4]byte{0x13, 0x37, 0x42, 0x99}, want))
		}()

		got := make([]byte, len(want))
		if _, err := io.ReadFull(client, got); err != nil {
			t.Fatalf("client ReadFull masked: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("client got %q, want %q", got, want)
		}
	})
}

func TestWebSocketConnConcurrentWrites(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	client := NewWebSocketConn(cRaw, nil, true)
	server := NewWebSocketConn(sRaw, nil, false)

	const workers = 8
	const msgsPerWorker = 16
	const msgSize = 64

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id byte) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{id + 1}, msgSize)
			for i := 0; i < msgsPerWorker; i++ {
				if err := WriteFrame(client, payload); err != nil {
					t.Errorf("worker %d write %d: %v", id, i, err)
					return
				}
			}
		}(byte(w))
	}

	counts := make(map[byte]int)
	total := workers * msgsPerWorker
	for i := 0; i < total; i++ {
		frame, err := ReadFrame(server)
		if err != nil {
			t.Fatalf("server ReadFrame %d/%d: %v", i, total, err)
		}
		if len(frame) != msgSize {
			t.Fatalf("frame %d len = %d, want %d", i, len(frame), msgSize)
		}
		b := frame[0]
		if !bytes.Equal(frame, bytes.Repeat([]byte{b}, msgSize)) {
			t.Fatalf("corrupted interleaved frame %d", i)
		}
		counts[b]++
	}
	wg.Wait()

	for w := byte(1); w <= workers; w++ {
		if counts[w] != msgsPerWorker {
			t.Fatalf("worker %d count = %d, want %d", w, counts[w], msgsPerWorker)
		}
	}
}
