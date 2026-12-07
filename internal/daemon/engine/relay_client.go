package engine

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

// DialFunc dials a stream connection (allows injecting in-memory pipes in tests).
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

var relayClientSlabPool = sync.Pool{
	New: func() any { return new([256 << 10]byte) },
}

const (
	centerRelayDisconnected uint32 = iota
	centerRelayWithData
	centerRelaySignalingOnly
)

var errRelayDataDisabled = errors.New("center relay is signaling only")

// RelayTLSConfig controls certificate-verified TLS wrapping on the Center Relay stream.
type RelayTLSConfig struct {
	UseTLS            bool
	ServerName        string
	RootCAs           *x509.CertPool
	EnforceNonLoopTLS bool // Reject plaintext TCP to non-loopback RelayAddr when UseTLS is false
}

// RelayClient maintains a persistent upgraded TLS/TCP stream to an acktier-server `/relay` endpoint
// and continuously measures server relay RTT for global path cost comparison.
type RelayClient struct {
	dial             DialFunc
	nodeKey          types.PublicKey
	onRecv           func(src types.PublicKey, inner []byte)
	onRecvBatch      func(srcs []types.PublicKey, inners [][]byte)
	onDataDisconnect func()

	mu            sync.RWMutex
	run           context.Context
	conn          *relayConnection
	legacyUpgrade map[string]bool
	mode          atomic.Uint32
	rttMicros     atomic.Int64
	lastPingID    atomic.Uint64
}

// SetBatchHandler attaches an optional batch receive callback for center-relayed bursts.
func (rc *RelayClient) SetBatchHandler(fn func(srcs []types.PublicKey, inners [][]byte)) {
	rc.mu.Lock()
	rc.onRecvBatch = fn
	rc.mu.Unlock()
}

type relayConnection struct {
	net.Conn
	mode              uint32
	writeMu           sync.Mutex
	writer            *bufio.Writer
	nextWriteDeadline time.Time
}

func (c *relayConnection) writeFrame(frame []byte) error {
	_, err := c.writeFrames([][]byte{frame})
	return err
}

func (c *relayConnection) writeFrames(frames [][]byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if now := time.Now(); !now.Before(c.nextWriteDeadline) {
		if err := c.SetWriteDeadline(now.Add(5 * time.Second)); err != nil {
			return 0, err
		}
		c.nextWriteDeadline = now.Add(time.Second)
	}
	if c.writer == nil {
		c.writer = bufio.NewWriterSize(c.Conn, 256<<10)
	}
	n, err := protocol.WriteFrames(c.writer, frames)
	if err != nil && err != protocol.ErrFrameTooLarge {
		_ = c.Conn.Close()
	}
	return n, err
}

func NewRelayClient(dial DialFunc, nodeKey types.PublicKey, onRecv func(src types.PublicKey, inner []byte)) *RelayClient {
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	return &RelayClient{
		dial:    dial,
		nodeKey: nodeKey,
		onRecv:  onRecv,
	}
}

func (rc *RelayClient) Connected() bool {
	return rc.mode.Load() != centerRelayDisconnected
}

func (rc *RelayClient) canRelayData() bool {
	return rc.mode.Load() == centerRelayWithData
}

// RTTMillis returns the smoothed EWMA round-trip latency (in ms) between this node and the Center Relay server.
func (rc *RelayClient) RTTMillis() float64 {
	us := rc.rttMicros.Load()
	if us <= 0 {
		return 0
	}
	return float64(us) / 1000.0
}

func isLoopbackHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func (rc *RelayClient) Run(ctx context.Context, relayAddr, nodeToken string, tlsOpts RelayTLSConfig) {
	rc.mu.Lock()
	if ctx.Err() != nil {
		rc.mu.Unlock()
		return
	}
	rc.run = ctx
	rc.mu.Unlock()
	defer func() {
		rc.mu.Lock()
		if rc.run == ctx {
			rc.run = nil
		}
		rc.mu.Unlock()
	}()

	backoff := 200 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		err := rc.connectAndServe(ctx, relayAddr, nodeToken, tlsOpts)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
		} else {
			backoff = 200 * time.Millisecond
		}
	}
}

func (rc *RelayClient) prefersLegacyUpgrade(addr string) bool {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return rc.legacyUpgrade[addr]
}

func (rc *RelayClient) setLegacyUpgrade(addr string, legacy bool) {
	rc.mu.Lock()
	if rc.legacyUpgrade == nil {
		rc.legacyUpgrade = make(map[string]bool)
	}
	if legacy {
		rc.legacyUpgrade[addr] = true
	} else {
		delete(rc.legacyUpgrade, addr)
	}
	rc.mu.Unlock()
}

func (rc *RelayClient) dialRelayStream(ctx context.Context, addr string, tlsOpts RelayTLSConfig) (net.Conn, func() bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	rawConn, err := rc.dial(dialCtx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	if !tlsOpts.UseTLS {
		return rawConn, stopClose, nil
	}
	sni := strings.TrimSpace(tlsOpts.ServerName)
	if sni == "" {
		if h, _, sErr := net.SplitHostPort(addr); sErr == nil && h != "" {
			sni = h
		} else {
			sni = addr
		}
	}
	tCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: sni,
		RootCAs:    tlsOpts.RootCAs,
	}
	tlsConn := tls.Client(rawConn, tCfg)
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		stopClose()
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("relay TLS certificate verification failed: %w", err)
	}
	return tlsConn, stopClose, nil
}

func performRelayUpgrade(conn net.Conn, addr string, useWebSocket bool) (net.Conn, *bufio.Reader, int, error) {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	var expectedAccept string
	var reqStr string
	if useWebSocket {
		wsKey, err := protocol.NewWebSocketKey()
		if err != nil {
			return nil, nil, 0, err
		}
		expectedAccept = protocol.ComputeWebSocketAccept(wsKey)
		reqStr = fmt.Sprintf(
			"GET /relay HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",
			addr, wsKey,
		)
	} else {
		reqStr = fmt.Sprintf("GET /relay HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: acktier-relay\r\n\r\n", addr)
	}
	if _, err := conn.Write([]byte(reqStr)); err != nil {
		return nil, nil, 0, err
	}
	br := bufio.NewReaderSize(conn, 256*1024)
	const maxUpgradeHeaders = 64 << 10
	remaining := maxUpgradeHeaders
	readLine := func() (string, error) {
		line, err := br.ReadSlice('\n')
		remaining -= len(line)
		if remaining < 0 || err == bufio.ErrBufferFull {
			return "", fmt.Errorf("relay upgrade headers exceed %d bytes", maxUpgradeHeaders)
		}
		return string(line), err
	}
	statusLine, err := readLine()
	if err != nil {
		return nil, nil, 0, err
	}
	statusCode := parseHTTPStatusCode(statusLine)
	var gotAccept, gotUpgrade string
	for {
		line, err := readLine()
		if err != nil {
			return nil, nil, statusCode, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			key := strings.TrimSpace(k)
			if strings.EqualFold(key, "Sec-WebSocket-Accept") {
				gotAccept = strings.TrimSpace(v)
			} else if strings.EqualFold(key, "Upgrade") {
				gotUpgrade = strings.TrimSpace(v)
			}
		}
	}
	if statusCode != 101 {
		return nil, nil, statusCode, fmt.Errorf("relay upgrade rejected: %s", strings.TrimSpace(statusLine))
	}
	if useWebSocket && !strings.EqualFold(gotUpgrade, "acktier-relay") {
		if !strings.EqualFold(gotUpgrade, "websocket") || gotAccept != expectedAccept {
			return nil, nil, statusCode, fmt.Errorf("relay websocket invalid Sec-WebSocket-Accept")
		}
		wsConn := protocol.NewWebSocketConn(conn, br, true)
		return wsConn, bufio.NewReaderSize(wsConn, 256*1024), statusCode, nil
	}
	if !strings.EqualFold(gotUpgrade, "acktier-relay") {
		return nil, nil, statusCode, fmt.Errorf("unexpected relay upgrade protocol %q", gotUpgrade)
	}
	return conn, br, statusCode, nil
}

func parseHTTPStatusCode(statusLine string) int {
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return 0
	}
	var code int
	for i := 0; i < len(fields[1]); i++ {
		c := fields[1][i]
		if c < '0' || c > '9' {
			return 0
		}
		code = code*10 + int(c-'0')
	}
	return code
}

func (rc *RelayClient) connectAndServe(ctx context.Context, addr, token string, tlsOpts RelayTLSConfig) error {
	if !tlsOpts.UseTLS && tlsOpts.EnforceNonLoopTLS && !isLoopbackHostPort(addr) {
		return fmt.Errorf("refusing to transmit relay token in cleartext to non-loopback %s; enable HTTPS/TLS on acktier-server", addr)
	}

	useWS := !rc.prefersLegacyUpgrade(addr)
	rawConn, stopClose, err := rc.dialRelayStream(ctx, addr, tlsOpts)
	if err != nil {
		return err
	}
	conn, br, statusCode, err := performRelayUpgrade(rawConn, addr, useWS)
	if err != nil {
		stopClose()
		_ = rawConn.Close()
		if useWS && (statusCode == 426 || statusCode == 400 || statusCode == 501) {
			// Legacy acktier-server only understands Upgrade: acktier-relay; retry immediately.
			rawConn, stopClose, err = rc.dialRelayStream(ctx, addr, tlsOpts)
			if err != nil {
				return err
			}
			conn, br, _, err = performRelayUpgrade(rawConn, addr, false)
			if err != nil {
				stopClose()
				_ = rawConn.Close()
				return err
			}
			rc.setLegacyUpgrade(addr, true)
		} else {
			if !useWS && statusCode != 0 && statusCode != 101 {
				rc.setLegacyUpgrade(addr, false)
			}
			return err
		}
	}
	defer stopClose()

	relay := &relayConnection{Conn: conn}
	defer func() {
		rc.mu.Lock()
		lost := rc.conn == relay && relay.mode == centerRelayWithData && ctx.Err() == nil
		if rc.conn == relay {
			rc.conn = nil
			rc.mode.Store(centerRelayDisconnected)
		}
		rc.mu.Unlock()
		_ = conn.Close()
		if lost && rc.onDataDisconnect != nil {
			rc.onDataDisconnect()
		}
	}()

	if err := protocol.WriteFrame(conn, protocol.EncodeRelayBind(rc.nodeKey, token)); err != nil {
		return err
	}
	ackFrame, err := protocol.ReadFrame(br)
	if err != nil {
		return err
	}
	ok, msg, err := protocol.DecodeRelayBindAck(ackFrame)
	if err != nil || !ok {
		return fmt.Errorf("relay bind failed: %s (%v)", msg, err)
	}
	relay.mode = centerRelayWithData
	if msg == protocol.RelayBindAckSignalingOnly {
		relay.mode = centerRelaySignalingOnly
	}
	_ = conn.SetDeadline(time.Time{})

	rc.mu.Lock()
	if rc.run != ctx || ctx.Err() != nil {
		rc.mu.Unlock()
		return context.Canceled
	}
	rc.conn = relay
	rc.mode.Store(relay.mode)
	rc.mu.Unlock()

	// Measure initial Relay Server RTT right away & keepalive every 15s
	rc.SendServerPing()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopWatch:
				return
			case <-ticker.C:
				rc.SendServerPing()
			}
		}
	}()

	rc.mu.RLock()
	batchFn := rc.onRecvBatch
	rc.mu.RUnlock()

	var batchSrcs [maxInboundBatch]types.PublicKey
	var batchInners [maxInboundBatch][]byte

	handlePong := func(frame []byte) {
		_, sender, probeID, txNano, _, err := protocol.DecodeProbePacket(frame)
		if err == nil && sender == rc.nodeKey && probeID != 0 && rc.lastPingID.CompareAndSwap(probeID, 0) {
			sampleUs := time.Since(time.Unix(0, txNano)).Microseconds()
			if sampleUs >= 0 && sampleUs < 10_000_000 {
				if sampleUs < 50 {
					sampleUs = 50
				}
				prev := rc.rttMicros.Load()
				if prev <= 0 {
					rc.rttMicros.Store(sampleUs)
				} else {
					rc.rttMicros.Store((prev*3 + sampleUs) / 4)
				}
			}
		}
	}

	for {
		if batchFn != nil {
			if _, err := br.Peek(2); err != nil {
				return err
			}
			slabPtr := relayClientSlabPool.Get().(*[256 << 10]byte)
			slab := slabPtr[:]
			frame, err := protocol.ReadFrameInto(br, slab)
			if err != nil {
				relayClientSlabPool.Put(slabPtr)
				return err
			}
			if err := ctx.Err(); err != nil {
				relayClientSlabPool.Put(slabPtr)
				return err
			}
			used := 0
			if len(frame) > 0 && len(frame) <= len(slab) && &frame[0] == &slab[0] {
				used = len(frame)
			}
			count := 0
			processOne := func(f []byte) {
				pType, _, _, err := protocol.ParseHeader(f)
				if err != nil {
					return
				}
				switch pType {
				case protocol.PacketPong:
					handlePong(f)
				case protocol.PacketRelayForward:
					_, src, dst, inner, err := protocol.DecodeRelayForward(f)
					if err != nil || dst != rc.nodeKey {
						return
					}
					batchSrcs[count] = src
					batchInners[count] = inner
					count++
				}
			}
			processOne(frame)
			for count < maxInboundBatch && br.Buffered() >= 2 {
				hdr, err := br.Peek(2)
				if err != nil {
					break
				}
				need := int(binary.BigEndian.Uint16(hdr))
				if need == 0 || br.Buffered() < 2+need || len(slab)-used < need {
					break
				}
				next, err := protocol.ReadFrameInto(br, slab[used:])
				if err != nil {
					break
				}
				used += len(next)
				processOne(next)
			}
			if count > 0 {
				batchFn(batchSrcs[:count], batchInners[:count])
				clear(batchInners[:count])
			}
			relayClientSlabPool.Put(slabPtr)
			continue
		}
		frame, err := protocol.ReadFrame(br)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		pType, _, _, err := protocol.ParseHeader(frame)
		if err != nil {
			continue
		}
		switch pType {
		case protocol.PacketPong:
			handlePong(frame)
		case protocol.PacketRelayForward:
			_, src, dst, inner, err := protocol.DecodeRelayForward(frame)
			if err == nil && dst == rc.nodeKey && rc.onRecv != nil {
				rc.onRecv(src, inner)
			}
		}
	}
}

// SendServerPing transmits a CSPRNG-tagged probe frame to measure RTT to the Center Relay server.
func (rc *RelayClient) SendServerPing() {
	rc.mu.RLock()
	conn := rc.conn
	rc.mu.RUnlock()
	if conn == nil || !rc.Connected() {
		return
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	pid := binary.LittleEndian.Uint64(b[:])
	if pid == 0 {
		pid = 1
	}
	rc.lastPingID.Store(pid)
	ping := protocol.EncodeProbePacket(protocol.PacketPing, rc.nodeKey, pid, time.Now().UnixNano(), "")
	_ = conn.writeFrame(ping)
}

func (rc *RelayClient) Send(dst types.PublicKey, inner []byte) error {
	_, err := rc.SendBatch(dst, [][]byte{inner})
	return err
}

func (rc *RelayClient) SendBatch(dst types.PublicKey, packets [][]byte) (int, error) {
	rc.mu.RLock()
	conn := rc.conn
	rc.mu.RUnlock()
	if conn == nil || !rc.Connected() {
		return 0, errors.New("relay not connected")
	}
	var policyErr error
	if conn.mode == centerRelaySignalingOnly {
		for i, pkt := range packets {
			if !protocol.IsRelaySignalingPacket(pkt) {
				if i == 0 {
					return 0, errRelayDataDisabled
				}
				packets = packets[:i]
				policyErr = errRelayDataDisabled
				break
			}
		}
	}
	bufs := relayBatchBufPool.Get().(*[maxOutboundBatch][outboundWireBufSize]byte)
	defer relayBatchBufPool.Put(bufs)

	var scratch [maxOutboundBatch][]byte
	totalSent := 0
	for totalSent < len(packets) {
		chunk := min(len(packets)-totalSent, maxOutboundBatch)
		frames := scratch[:0]
		for i := range chunk {
			frames = append(frames, protocol.EncodeRelayForwardInto(bufs[i][:], protocol.DefaultHopTTL, rc.nodeKey, dst, packets[totalSent+i]))
		}
		n, err := conn.writeFrames(frames)
		totalSent += n
		if err != nil {
			return totalSent, err
		}
	}
	return totalSent, policyErr
}

// CloseCurrent drops the current connection. Run will reconnect until canceled.
func (rc *RelayClient) CloseCurrent() {
	rc.mu.Lock()
	conn := rc.conn
	rc.conn = nil
	rc.mode.Store(centerRelayDisconnected)
	rc.rttMicros.Store(0)
	rc.lastPingID.Store(0)
	rc.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
