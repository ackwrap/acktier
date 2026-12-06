package protocol

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// WebSocketGUID is the RFC 6455 Section 1.3 handshake magic GUID.
const WebSocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA

	wsBitFIN  byte = 0x80
	wsBitRSV  byte = 0x70
	wsBitMask byte = 0x80

	wsMaxControlPayload = 125
	wsMaxFramePayload   = 4 << 20 // 4 MiB hard cap per single frame
	wsMaxReuseWriteBuf  = 64 << 10
)

var (
	errWSReservedBits     = errors.New("protocol: websocket reserved bits set")
	errWSUnmaskedClient   = errors.New("protocol: websocket client frame missing mask")
	errWSFrameTooLarge    = errors.New("protocol: websocket frame payload exceeds maximum")
	errWSControlFragment  = errors.New("protocol: websocket fragmented control frame")
	errWSControlTooLarge  = errors.New("protocol: websocket control frame payload exceeds 125 bytes")
	errWSBadContinuation  = errors.New("protocol: websocket unexpected continuation frame")
	errWSExpectedContinue = errors.New("protocol: websocket expected continuation frame")
)

// ComputeWebSocketAccept returns the RFC 6455 Section 1.3 Sec-WebSocket-Accept
// header value for the given Sec-WebSocket-Key.
func ComputeWebSocketAccept(clientKey string) string {
	sum := sha1.Sum([]byte(strings.TrimSpace(clientKey) + WebSocketGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// NewWebSocketKey generates a 16-byte cryptographically random Sec-WebSocket-Key
// encoded using standard base64 as specified by RFC 6455 Section 4.1.
func NewWebSocketKey() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}

// NewWebSocketConn wraps conn as a net.Conn carrying an arbitrary byte stream
// over RFC 6455 Binary frames. If br is non-nil, reads consume buffered bytes
// from br first (e.g. pipelined bytes remaining after an HTTP 101 hijack).
func NewWebSocketConn(conn net.Conn, br *bufio.Reader, isClient bool) net.Conn {
	var r io.Reader = conn
	if br != nil {
		r = br
	}
	return &wsConn{
		conn:     conn,
		r:        r,
		isClient: isClient,
	}
}

type wsConn struct {
	conn     net.Conn
	r        io.Reader
	isClient bool

	readMu  sync.Mutex
	rem     int64
	masked  bool
	maskKey [4]byte
	maskPos int
	inFrag  bool
	eof     bool

	writeMu   sync.Mutex
	writeBuf  []byte
	closeSent bool
}

var _ net.Conn = (*wsConn)(nil)

func (c *wsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	for c.rem == 0 {
		if err := c.nextDataFrame(); err != nil {
			return 0, err
		}
	}

	toRead := len(p)
	if int64(toRead) > c.rem {
		toRead = int(c.rem)
	}
	n, err := c.r.Read(p[:toRead])
	if n > 0 {
		if c.masked {
			c.maskPos = unmaskInPlace(p[:n], c.maskKey, c.maskPos)
		}
		c.rem -= int64(n)
	}
	return n, err
}

func (c *wsConn) nextDataFrame() error {
	var hdr [2]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return err
	}

	fin := (hdr[0] & wsBitFIN) != 0
	if hdr[0]&wsBitRSV != 0 {
		return errWSReservedBits
	}
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & wsBitMask) != 0
	payloadLen := uint64(hdr[1] & 0x7F)

	switch payloadLen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.r, ext[:]); err != nil {
			return err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.r, ext[:]); err != nil {
			return err
		}
		payloadLen = binary.BigEndian.Uint64(ext[:])
		if payloadLen&(1<<63) != 0 {
			return errWSFrameTooLarge
		}
	}

	if !c.isClient && !masked {
		return errWSUnmaskedClient
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.r, maskKey[:]); err != nil {
			return err
		}
	}

	// Control frames (opcode 0x8..0xF) may be interleaved between fragments.
	if opcode&0x08 != 0 {
		if !fin {
			return errWSControlFragment
		}
		if payloadLen > wsMaxControlPayload {
			return errWSControlTooLarge
		}
		var ctrlArr [wsMaxControlPayload]byte
		ctrl := ctrlArr[:payloadLen]
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.r, ctrl); err != nil {
				return err
			}
			if masked {
				unmaskInPlace(ctrl, maskKey, 0)
			}
		}
		switch opcode {
		case wsOpPing:
			if err := c.writeFrame(wsOpPong, ctrl); err != nil {
				return err
			}
			return nil
		case wsOpPong:
			return nil
		case wsOpClose:
			c.writeCloseReply(ctrl)
			c.eof = true
			return io.EOF
		default:
			return fmt.Errorf("protocol: websocket unsupported control opcode 0x%x", opcode)
		}
	}

	// Data frames (opcode 0x0..0x7).
	if payloadLen > wsMaxFramePayload {
		return errWSFrameTooLarge
	}

	switch opcode {
	case wsOpBinary:
		if c.inFrag {
			return errWSExpectedContinue
		}
		c.inFrag = !fin
	case wsOpContinuation:
		if !c.inFrag {
			return errWSBadContinuation
		}
		c.inFrag = !fin
	default:
		return fmt.Errorf("protocol: websocket unsupported data opcode 0x%x", opcode)
	}

	c.rem = int64(payloadLen)
	c.masked = masked
	c.maskKey = maskKey
	c.maskPos = 0
	return nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.writeFrame(wsOpBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeFrameLocked(opcode, payload)
}

func (c *wsConn) writeCloseReply(ctrlPayload []byte) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closeSent {
		return
	}
	c.closeSent = true
	var reply []byte
	if len(ctrlPayload) >= 2 {
		reply = ctrlPayload[:2]
	}
	_ = c.writeFrameLocked(wsOpClose, reply)
}

func (c *wsConn) writeFrameLocked(opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = wsBitFIN | (opcode & 0x0F)

	var maskBit byte
	if c.isClient {
		maskBit = wsBitMask
	}

	payloadLen := len(payload)
	var hdrLen int
	switch {
	case payloadLen <= 125:
		hdr[1] = maskBit | byte(payloadLen)
		hdrLen = 2
	case payloadLen <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(payloadLen))
		hdrLen = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(payloadLen))
		hdrLen = 10
	}

	var maskKey [4]byte
	if c.isClient {
		if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
			return err
		}
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
	}

	total := hdrLen + payloadLen
	if c.isClient {
		buf := c.acquireWriteBuf(total)
		copy(buf[:hdrLen], hdr[:hdrLen])
		maskBytes(buf[hdrLen:total], payload, maskKey)
		return writeFull(c.conn, buf)
	}

	// Server frames are unmasked; coalesce small/medium frames into a single
	// write call to avoid extra syscalls and keep wire writes atomic.
	if total <= wsMaxReuseWriteBuf {
		buf := c.acquireWriteBuf(total)
		copy(buf[:hdrLen], hdr[:hdrLen])
		copy(buf[hdrLen:total], payload)
		return writeFull(c.conn, buf)
	}
	if err := writeFull(c.conn, hdr[:hdrLen]); err != nil {
		return err
	}
	return writeFull(c.conn, payload)
}

func (c *wsConn) acquireWriteBuf(size int) []byte {
	if size <= wsMaxReuseWriteBuf {
		if cap(c.writeBuf) < size {
			c.writeBuf = make([]byte, size)
		}
		return c.writeBuf[:size]
	}
	return make([]byte, size)
}

func maskBytes(dst, src []byte, key [4]byte) {
	for i, b := range src {
		dst[i] = b ^ key[i&3]
	}
}

func unmaskInPlace(b []byte, key [4]byte, pos int) int {
	for i := range b {
		b[i] ^= key[pos&3]
		pos++
	}
	return pos & 3
}

func (c *wsConn) Close() error                       { return c.conn.Close() }
func (c *wsConn) NetConn() net.Conn                  { return c.conn }
func (c *wsConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
