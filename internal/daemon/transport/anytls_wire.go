package transport

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Wire format: https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
// AckTier keeps one peer stream per TLS session; the TCP driver reuses that
// stream for peer traffic. Only the built-in peer service can be opened.
const (
	anyTLSHeaderSize = 7
	anyTLSAuthSize   = sha256.Size + 2
	anyTLSMaxPayload = 1<<16 - 1
	// Align full PSH frames to 4 full 16 KiB TLS records (7 + 65529 = 65536 = 4*16384)
	// so bulk writes avoid emitting a 6-byte runt TLS record every 64 KiB.
	anyTLSFramePayload = 4*anyTLSMaxRecord - anyTLSHeaderSize // 65529
	// Coalesce up to 4 aligned PSH frames (262144 wire bytes = 256 KiB, matching
	// TCPDriver's peerStreamBufferSize) into a single writePacket call.
	anyTLSMaxCoalescedFrames  = 4
	anyTLSMaxCoalescedPayload = anyTLSMaxCoalescedFrames * anyTLSFramePayload
	anyTLSMaxCoalescedWire    = anyTLSMaxCoalescedFrames * (anyTLSHeaderSize + anyTLSFramePayload)
	anyTLSSmallWriteBufCap    = anyTLSMaxRecord // 16 KiB
	anyTLSMaxMetadata         = 4 << 10
	anyTLSMaxPreOpeningFrames = 64
	anyTLSControlWriteTimeout = 5 * time.Second
	anyTLSServerSettings      = "v=2"
	anyTLSClientSettings      = "v=2\nclient=acktier/1\npadding-md5="
	anyTLSClientStreamID      = 1
)

type anyTLSCommand byte

const (
	anyTLSWaste anyTLSCommand = iota
	anyTLSSyn
	anyTLSPush
	anyTLSFin
	anyTLSSettings
	anyTLSAlert
	anyTLSUpdatePadding
	anyTLSSynAck
	anyTLSHeartRequest
	anyTLSHeartResponse
	anyTLSServerConfig
)

var (
	anyTLSPeerHash   = sha256.Sum256([]byte(peerCarrierAuth))
	anyTLSPeerTarget = anyTLSServiceAddress()

	anyTLSSmallWritePool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, anyTLSSmallWriteBufCap)
			return &b
		},
	}
	anyTLSLargeWritePool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, anyTLSMaxCoalescedWire)
			return &b
		},
	}
)

func getAnyTLSWriteBuf(need int) *[]byte {
	if need <= anyTLSSmallWriteBufCap {
		bp := anyTLSSmallWritePool.Get().(*[]byte)
		if cap(*bp) < need {
			*bp = make([]byte, 0, anyTLSSmallWriteBufCap)
		}
		return bp
	}
	bp := anyTLSLargeWritePool.Get().(*[]byte)
	if cap(*bp) < need {
		*bp = make([]byte, 0, max(need, anyTLSMaxCoalescedWire))
	}
	return bp
}

func putAnyTLSWriteBuf(bp *[]byte) {
	c := cap(*bp)
	*bp = (*bp)[:0]
	if c == anyTLSSmallWriteBufCap {
		anyTLSSmallWritePool.Put(bp)
	} else if c == anyTLSMaxCoalescedWire {
		anyTLSLargeWritePool.Put(bp)
	}
}

func anyTLSServiceAddress() []byte {
	host, port, err := net.SplitHostPort(peerCarrierService)
	if err != nil || len(host) == 0 || len(host) > 255 {
		panic("invalid built-in AnyTLS service host")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		panic("invalid built-in AnyTLS service port")
	}
	// RFC 1928 domain address: type, length, domain, and network-order port.
	return binary.BigEndian.AppendUint16(append([]byte{3, byte(len(host))}, host...), uint16(portNumber))
}

type anyTLSHeader struct {
	command anyTLSCommand
	stream  uint32
	size    int
}

func readAnyTLSHeaderInto(r io.Reader, wire *[anyTLSHeaderSize]byte) (anyTLSHeader, error) {
	if _, err := io.ReadFull(r, wire[:]); err != nil {
		return anyTLSHeader{}, err
	}
	return anyTLSHeader{
		command: anyTLSCommand(wire[0]),
		stream:  binary.BigEndian.Uint32(wire[1:5]),
		size:    int(binary.BigEndian.Uint16(wire[5:7])),
	}, nil
}

func putAnyTLSHeader(dst []byte, command anyTLSCommand, stream uint32, size int) {
	dst[0] = byte(command)
	binary.BigEndian.PutUint32(dst[1:5], stream)
	binary.BigEndian.PutUint16(dst[5:7], uint16(size))
}

func appendAnyTLSHeader(dst []byte, command anyTLSCommand, stream uint32, size int) []byte {
	dst = binary.BigEndian.AppendUint32(append(dst, byte(command)), stream)
	return binary.BigEndian.AppendUint16(dst, uint16(size))
}

func appendAnyTLSFrame(dst []byte, command anyTLSCommand, stream uint32, data []byte) []byte {
	return append(appendAnyTLSHeader(dst, command, stream, len(data)), data...)
}

func writeAnyTLSRecord(w io.Writer, data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}

func discardAnyTLSData(r io.Reader, size int) error {
	if size <= 0 {
		return nil
	}
	bufLen := min(size, anyTLSSmallWriteBufCap)
	bp := getAnyTLSWriteBuf(bufLen)
	defer putAnyTLSWriteBuf(bp)
	scratch := (*bp)[:bufLen]
	for size > 0 {
		n := min(size, len(scratch))
		if _, err := io.ReadFull(r, scratch[:n]); err != nil {
			return err
		}
		size -= n
	}
	return nil
}

func readAnyTLSMetadata(r io.Reader, frame anyTLSHeader) ([]byte, error) {
	if frame.size > anyTLSMaxMetadata {
		return nil, errors.New("AnyTLS control payload too large")
	}
	data := make([]byte, frame.size)
	_, err := io.ReadFull(r, data)
	return data, err
}

func readAnyTLSSettings(r io.Reader, frame anyTLSHeader, requireVersion bool) (version int, paddingDigest string, err error) {
	if frame.stream != 0 {
		return 0, "", errors.New("AnyTLS settings refer to a stream")
	}
	data, err := readAnyTLSMetadata(r, frame)
	if err != nil {
		return 0, "", err
	}
	if !utf8.Valid(data) {
		return 0, "", errors.New("AnyTLS settings are not UTF-8")
	}
	seenVersion := false
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		switch key {
		case "v":
			version, err = strconv.Atoi(value)
			if err != nil || version < 1 {
				return 0, "", errors.New("invalid AnyTLS version")
			}
			seenVersion = true
		case "padding-md5":
			paddingDigest = value
		}
	}
	if !seenVersion {
		if requireVersion {
			return 0, "", errors.New("missing AnyTLS version")
		}
		// AnyTLS v1 clients omit the "v=" key in Settings.
		version = 1
	}
	return version, paddingDigest, nil
}

func openAnyTLSStream(conn net.Conn) (*anyTLSStream, error) {
	paddingSize := 0
	if steps := defaultAnyTLSPadding.records[0]; len(steps) != 0 {
		paddingSize = steps[0].size()
	}
	// The entire authentication preface belongs to the first TLS write.
	preface := make([]byte, anyTLSAuthSize+paddingSize)
	copy(preface, anyTLSPeerHash[:])
	binary.BigEndian.PutUint16(preface[sha256.Size:], uint16(paddingSize))
	if _, err := writeAnyTLSRecord(conn, preface); err != nil {
		return nil, err
	}
	stream := &anyTLSStream{Conn: conn, id: anyTLSClientStreamID, client: true, padding: defaultAnyTLSPadding, nextRecord: 1}
	opening := appendAnyTLSFrame(nil, anyTLSSettings, 0, []byte(anyTLSClientSettings+defaultAnyTLSPadding.digest))
	opening = appendAnyTLSFrame(opening, anyTLSSyn, stream.id, nil)
	opening = appendAnyTLSFrame(opening, anyTLSPush, stream.id, anyTLSPeerTarget)
	if _, err := stream.writePacket(opening); err != nil {
		return nil, err
	}
	// Incoming control frames (including v2 acknowledgments) are processed
	// by Read. Older AckTier peers can send payload without a SYNACK.
	return stream, nil
}

func acceptAnyTLSStream(conn net.Conn) (*anyTLSStream, error) {
	var preface [anyTLSAuthSize]byte
	if _, err := io.ReadFull(conn, preface[:]); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(preface[:sha256.Size], anyTLSPeerHash[:]) != 1 {
		return nil, errors.New("invalid AnyTLS peer authentication")
	}
	if err := discardAnyTLSData(conn, int(binary.BigEndian.Uint16(preface[sha256.Size:]))); err != nil {
		return nil, err
	}
	streamID, version, err := readAnyTLSOpening(conn)
	if err != nil {
		_, _ = writeAnyTLSRecord(conn, appendAnyTLSFrame(nil, anyTLSAlert, 0, []byte("invalid AckTier AnyTLS session")))
		return nil, err
	}
	stream := &anyTLSStream{Conn: conn, id: streamID}
	stream.peerVersion.Store(int32(version))
	target := make([]byte, len(anyTLSPeerTarget))
	if _, err := io.ReadFull(stream, target); err != nil {
		return nil, err
	}
	if !bytes.Equal(target, anyTLSPeerTarget) {
		if version >= 2 {
			_ = stream.writeControl(anyTLSSynAck, streamID, []byte("target is not the AckTier peer service"))
		}
		return nil, errors.New("AnyTLS target is not the AckTier peer service")
	}
	if version >= 2 {
		if err := stream.writeControl(anyTLSSynAck, streamID, nil); err != nil {
			return nil, err
		}
	}
	return stream, nil
}

func readAnyTLSOpening(conn net.Conn) (uint32, int, error) {
	version := 0
	var wire [anyTLSHeaderSize]byte
	for frames := 0; frames < anyTLSMaxPreOpeningFrames; frames++ {
		frame, err := readAnyTLSHeaderInto(conn, &wire)
		if err != nil {
			return 0, 0, err
		}
		switch frame.command {
		case anyTLSWaste:
			err = discardAnyTLSData(conn, frame.size)
		case anyTLSSettings:
			if version != 0 {
				return 0, 0, errors.New("duplicate AnyTLS settings")
			}
			var digest string
			version, digest, err = readAnyTLSSettings(conn, frame, false)
			if err == nil {
				err = sendAnyTLSSettings(conn, version, digest)
			}
		case anyTLSSyn:
			if version == 0 || frame.stream == 0 || frame.size != 0 {
				return 0, 0, errors.New("invalid AnyTLS stream opening")
			}
			return frame.stream, version, nil
		case anyTLSHeartRequest, anyTLSHeartResponse:
			if version < 2 || frame.size != 0 {
				return 0, 0, errors.New("invalid AnyTLS heartbeat before stream opening")
			}
			if frame.command == anyTLSHeartRequest {
				_, err = writeAnyTLSRecord(conn, appendAnyTLSFrame(nil, anyTLSHeartResponse, frame.stream, nil))
			}
		default:
			return 0, 0, fmt.Errorf("unexpected AnyTLS command %d before stream opening", frame.command)
		}
		if err != nil {
			return 0, 0, err
		}
	}
	return 0, 0, errors.New("too many AnyTLS frames before stream opening")
}

func sendAnyTLSSettings(conn net.Conn, version int, digest string) error {
	var response []byte
	if version >= 2 {
		response = appendAnyTLSFrame(response, anyTLSServerConfig, 0, []byte(anyTLSServerSettings))
	}
	if digest != defaultAnyTLSPadding.digest {
		response = appendAnyTLSFrame(response, anyTLSUpdatePadding, 0, []byte(anyTLSDefaultPaddingSpec))
	}
	_, err := writeAnyTLSRecord(conn, response)
	return err
}

type anyTLSStream struct {
	net.Conn
	id          uint32
	client      bool
	peerVersion atomic.Int32

	deadlineMu           sync.Mutex // Short critical section coordinating Conn write deadlines; never held across I/O.
	userWriteDeadline    time.Time
	controlWriteActive   bool
	controlWriteDeadline time.Time
	closeOnce            sync.Once
	closeErr             error

	readMu           sync.Mutex
	readErr          error
	remaining        int
	readHdr          [anyTLSHeaderSize]byte
	serverConfigSeen bool
	synAckSeen       bool

	writeMu    sync.Mutex
	writeErr   error
	padding    *anyTLSPadding // Non-nil on a dialing stream while nextRecord < stop; guarded by writeMu.
	nextRecord uint64
}

func (s *anyTLSStream) SetWriteDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	s.userWriteDeadline = t
	if s.controlWriteActive && !t.IsZero() && t.Before(s.controlWriteDeadline) {
		return nil
	}
	return s.Conn.SetWriteDeadline(t)
}

func (s *anyTLSStream) SetDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	s.userWriteDeadline = t
	if err := s.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	if s.controlWriteActive && !t.IsZero() && t.Before(s.controlWriteDeadline) {
		return nil
	}
	return s.Conn.SetWriteDeadline(t)
}

// Close unblocks concurrent Read/Write calls without acquiring readMu or writeMu.
func (s *anyTLSStream) Close() error {
	s.closeOnce.Do(func() {
		_ = s.Conn.SetDeadline(time.Now())
		s.closeErr = s.Conn.Close()
	})
	return s.closeErr
}

// Ping sends an AnyTLS v2 session keepalive request.
func (s *anyTLSStream) Ping() error {
	if s.peerVersion.Load() < 2 {
		return errors.New("AnyTLS peer does not support v2 heartbeat")
	}
	return s.writeControl(anyTLSHeartRequest, 0, nil)
}

func (s *anyTLSStream) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.readErr != nil {
		return 0, s.readErr
	}
	for s.remaining == 0 {
		if err := s.readFrame(); err != nil {
			s.readErr = err
			return 0, err
		}
	}
	// A bulk PSH spans several TLS records. Read across record boundaries
	// only inside this declared frame and only for a bulk-sized reader.
	// Never wait for another PSH, including on the pre-auth path.
	buf := dst[:min(len(dst), s.remaining)]
	var n int
	var err error
	if len(buf) > anyTLSMaxRecord {
		n, err = io.ReadFull(s.Conn, buf)
	} else {
		n, err = s.Conn.Read(buf)
	}
	s.remaining -= n
	if err == io.EOF && s.remaining != 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		s.readErr = err
	}
	return n, err
}

func (s *anyTLSStream) readFrame() error {
	frame, err := readAnyTLSHeaderInto(s.Conn, &s.readHdr)
	if err != nil {
		return err
	}
	switch frame.command {
	case anyTLSWaste:
		return discardAnyTLSData(s.Conn, frame.size)
	case anyTLSPush:
		if frame.stream == s.id {
			s.remaining = frame.size
			return nil
		}
	case anyTLSFin:
		if frame.stream == s.id && frame.size == 0 {
			return io.EOF
		}
	case anyTLSHeartRequest, anyTLSHeartResponse:
		if frame.size == 0 {
			if frame.command == anyTLSHeartRequest {
				return s.writeControl(anyTLSHeartResponse, frame.stream, nil)
			}
			return nil
		}
	case anyTLSSynAck:
		if s.client && frame.stream == s.id && !s.synAckSeen {
			s.synAckSeen = true
			if frame.size == 0 {
				return nil
			}
			return s.peerError(frame, "stream rejected")
		}
	case anyTLSAlert:
		return s.peerError(frame, "session rejected")
	case anyTLSServerConfig:
		if s.client && !s.serverConfigSeen {
			version, _, err := readAnyTLSSettings(s.Conn, frame, true)
			if err != nil {
				return err
			}
			s.serverConfigSeen = true
			s.peerVersion.Store(int32(version))
			return nil
		}
	case anyTLSUpdatePadding:
		if s.client && frame.stream == 0 {
			return s.readPaddingUpdate(frame)
		}
	}
	return fmt.Errorf("unexpected AnyTLS command %d for stream %d", frame.command, frame.stream)
}

func (s *anyTLSStream) peerError(frame anyTLSHeader, message string) error {
	data, err := readAnyTLSMetadata(s.Conn, frame)
	if err != nil {
		return err
	}
	return fmt.Errorf("AnyTLS %s: %q", message, data)
}

func (s *anyTLSStream) readPaddingUpdate(frame anyTLSHeader) error {
	data, err := readAnyTLSMetadata(s.Conn, frame)
	if err != nil {
		return err
	}
	plan, err := parseAnyTLSPadding(data)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	if s.nextRecord < plan.stop {
		s.padding = plan
	} else {
		s.padding = nil
	}
	s.writeMu.Unlock()
	return nil
}

func anyTLSPayloadBytesWritten(wireWritten, batchLen int) int {
	payloadWritten := 0
	for wireWritten > anyTLSHeaderSize && payloadWritten < batchLen {
		chunk := min(batchLen-payloadWritten, anyTLSFramePayload)
		take := min(wireWritten-anyTLSHeaderSize, chunk)
		payloadWritten += take
		wireWritten -= anyTLSHeaderSize + take
	}
	return payloadWritten
}

func (s *anyTLSStream) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	written := 0
	for len(data) != 0 {
		batchLen := min(len(data), anyTLSMaxCoalescedPayload)
		frameCount := (batchLen + anyTLSFramePayload - 1) / anyTLSFramePayload
		wireLen := batchLen + frameCount*anyTLSHeaderSize

		bp := getAnyTLSWriteBuf(wireLen)
		buf := (*bp)[:wireLen]
		off := 0
		for rem := data[:batchLen]; len(rem) != 0; {
			chunk := min(len(rem), anyTLSFramePayload)
			putAnyTLSHeader(buf[off:], anyTLSPush, s.id, chunk)
			copy(buf[off+anyTLSHeaderSize:], rem[:chunk])
			off += anyTLSHeaderSize + chunk
			rem = rem[chunk:]
		}
		n, err := s.writePacket(buf)
		putAnyTLSWriteBuf(bp)
		if err != nil {
			written += anyTLSPayloadBytesWritten(n, batchLen)
			return written, err
		}
		written += batchLen
		data = data[batchLen:]
	}
	return written, nil
}

func (s *anyTLSStream) writeControl(command anyTLSCommand, id uint32, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeErr != nil {
		return s.writeErr
	}
	// TCPDriver leaves write deadlines set between batches; extend a stale or
	// near-expired deadline so idle heartbeat responses do not fail immediately,
	// then restore whatever caller deadline is latest once the write completes.
	// Never hold deadlineMu across network I/O.
	s.deadlineMu.Lock()
	now := time.Now()
	ext := now.Add(anyTLSControlWriteTimeout)
	needRestore := !s.userWriteDeadline.IsZero() && s.userWriteDeadline.Before(ext)
	if needRestore {
		s.controlWriteActive = true
		s.controlWriteDeadline = ext
		_ = s.Conn.SetWriteDeadline(ext)
	}
	s.deadlineMu.Unlock()

	wireLen := anyTLSHeaderSize + len(payload)
	bp := getAnyTLSWriteBuf(wireLen)
	buf := (*bp)[:wireLen]
	putAnyTLSHeader(buf, command, id, len(payload))
	copy(buf[anyTLSHeaderSize:], payload)
	_, err := s.writePacket(buf)
	putAnyTLSWriteBuf(bp)
	if needRestore {
		s.deadlineMu.Lock()
		s.controlWriteActive = false
		s.controlWriteDeadline = time.Time{}
		_ = s.Conn.SetWriteDeadline(s.userWriteDeadline)
		s.deadlineMu.Unlock()
	}
	return err
}

// writePacket runs before the stream is shared or while holding writeMu.
func (s *anyTLSStream) writePacket(packet []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	if s.padding == nil {
		n, err := writeAnyTLSRecord(s.Conn, packet)
		s.writeErr = err
		return n, err
	}
	var steps []anyTLSPaddingStep
	if s.nextRecord < s.padding.stop {
		steps = s.padding.records[s.nextRecord]
	}
	s.nextRecord++
	if s.nextRecord >= s.padding.stop {
		s.padding = nil
	}
	n, err := writeAnyTLSPadded(s.Conn, packet, steps)
	s.writeErr = err
	return n, err
}
