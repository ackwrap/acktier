package rendezvous

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
)

const (
	// maxMQTTPacketSize strictly bounds incoming MQTT packet bodies to 8 KiB to prevent OOM from untrusted brokers.
	maxMQTTPacketSize = 8 * 1024

	defaultMQTTKeepAlive = 45 * time.Second
	defaultDialTimeout   = 10 * time.Second
	defaultWriteTimeout  = 10 * time.Second
	defaultAckTimeout    = 10 * time.Second

	mqttTypeConnect     byte = 1
	mqttTypeConnAck     byte = 2
	mqttTypePublish     byte = 3
	mqttTypeSubscribe   byte = 8
	mqttTypeSubAck      byte = 9
	mqttTypeUnsubscribe byte = 10
	mqttTypeUnsubAck    byte = 11
	mqttTypePingReq     byte = 12
	mqttTypePingResp    byte = 13
	mqttTypeDisconnect  byte = 14
)

var (
	ErrMQTTPacketTooLarge = errors.New("rendezvous: mqtt packet exceeds 8 KiB limit")
	ErrMQTTProtocol       = errors.New("rendezvous: malformed mqtt packet")
	ErrMQTTClosed         = errors.New("rendezvous: mqtt client closed")
)

type mqttWSConfig struct {
	URL          string
	DialFunc     func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig    *tls.Config
	KeepAlive    time.Duration
	OnPublish    func(topic string, payload []byte)
	OnDisconnect func(err error)
	Logger       func(string, ...any)
}

type mqttWSClient struct {
	cfg       mqttWSConfig
	ws        net.Conn
	keepAlive time.Duration

	writeMu sync.Mutex

	ackMu    sync.Mutex
	nextID   uint16
	waitAcks map[uint16]mqttAck

	closing   atomic.Bool
	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

type mqttAck struct {
	kind   byte
	count  int
	result chan error
}

func dialMQTTWS(ctx context.Context, cfg mqttWSConfig) (*mqttWSClient, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: parse broker url: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("rendezvous: unsupported broker scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("rendezvous: broker url missing host")
	}
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}

	keepAlive := cfg.KeepAlive
	if keepAlive <= 0 {
		keepAlive = defaultMQTTKeepAlive
	}
	keepAliveSec := int(keepAlive / time.Second)
	if keepAliveSec < 1 {
		keepAliveSec = 1
	}
	if keepAliveSec > 65535 {
		keepAliveSec = 65535
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, cancel = context.WithTimeout(ctx, defaultDialTimeout)
		defer cancel()
	}

	addr := net.JoinHostPort(host, port)
	var rawConn net.Conn
	if cfg.DialFunc != nil {
		rawConn, err = cfg.DialFunc(dialCtx, "tcp", addr)
	} else {
		d := &net.Dialer{Timeout: defaultDialTimeout}
		rawConn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("rendezvous: dial %s: %w", addr, err)
	}

	conn := rawConn
	if scheme == "wss" {
		var tlsCfg *tls.Config
		if cfg.TLSConfig != nil {
			tlsCfg = cfg.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("rendezvous: tls handshake %s: %w", addr, err)
		}
		conn = tlsConn
	}

	// Cancel in-flight HTTP upgrade or MQTT CONNECT if dialCtx finishes.
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultDialTimeout))
	}

	wsConn, err := upgradeWebSocket(conn, u)
	if err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, err
	}

	clientID, err := newMQTTClientID()
	if err != nil {
		stopCancel()
		_ = wsConn.Close()
		return nil, err
	}

	connectPkt, err := encodeMQTTConnect(clientID, uint16(keepAliveSec))
	if err != nil {
		stopCancel()
		_ = wsConn.Close()
		return nil, err
	}
	if _, err := wsConn.Write(connectPkt); err != nil {
		stopCancel()
		_ = wsConn.Close()
		return nil, fmt.Errorf("rendezvous: write mqtt connect: %w", err)
	}

	pktType, flags, body, err := readMQTTPacket(wsConn, maxMQTTPacketSize)
	stopCancel()
	if err != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("rendezvous: read mqtt connack: %w", err)
	}
	if pktType != mqttTypeConnAck || flags != 0 || len(body) != 2 {
		_ = wsConn.Close()
		return nil, fmt.Errorf("rendezvous: invalid mqtt connack (type=%d flags=%d len=%d)", pktType, flags, len(body))
	}
	if body[1] != 0 {
		_ = wsConn.Close()
		return nil, fmt.Errorf("rendezvous: mqtt broker rejected connect with return code %d", body[1])
	}

	// Clear handshake deadline before entering steady-state loops.
	_ = wsConn.SetDeadline(time.Time{})

	c := &mqttWSClient{
		cfg:       cfg,
		ws:        wsConn,
		keepAlive: keepAlive,
		waitAcks:  make(map[uint16]mqttAck),
		done:      make(chan struct{}),
	}

	c.wg.Add(2)
	go c.readLoop()
	go c.keepAliveLoop()

	return c, nil
}

func upgradeWebSocket(conn net.Conn, u *url.URL) (net.Conn, error) {
	wsKey, err := protocol.NewWebSocketKey()
	if err != nil {
		return nil, fmt.Errorf("rendezvous: generate websocket key: %w", err)
	}

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("Sec-WebSocket-Protocol: mqtt\r\n")
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return nil, fmt.Errorf("rendezvous: write websocket upgrade: %w", err)
	}

	br := bufio.NewReaderSize(conn, 4096)
	dummyReq := &http.Request{Method: http.MethodGet, URL: u}
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: read websocket upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("rendezvous: websocket upgrade failed with HTTP %d", resp.StatusCode)
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") {
		return nil, fmt.Errorf("rendezvous: websocket upgrade missing Upgrade: websocket header")
	}
	if !headerHasToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, fmt.Errorf("rendezvous: websocket upgrade missing Connection: Upgrade header")
	}
	expectedAccept := protocol.ComputeWebSocketAccept(wsKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != expectedAccept {
		return nil, fmt.Errorf("rendezvous: websocket upgrade invalid Sec-WebSocket-Accept")
	}

	return protocol.NewWebSocketConn(conn, br, true), nil
}

func headerHasToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func newMQTTClientID() (string, error) {
	var raw [8]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return "ack-" + hex.EncodeToString(raw[:]), nil
}

func (c *mqttWSClient) allocPacketID(kind byte, count int) (uint16, chan error) {
	c.ackMu.Lock()
	defer c.ackMu.Unlock()
	for {
		c.nextID++
		if c.nextID == 0 {
			c.nextID = 1
		}
		if _, exists := c.waitAcks[c.nextID]; !exists {
			ch := make(chan error, 1)
			c.waitAcks[c.nextID] = mqttAck{kind, count, ch}
			return c.nextID, ch
		}
	}
}

func (c *mqttWSClient) clearWaitAck(id uint16) {
	c.ackMu.Lock()
	delete(c.waitAcks, id)
	c.ackMu.Unlock()
}

func (c *mqttWSClient) resolveAck(kind, flags byte, body []byte) {
	if len(body) < 2 {
		return
	}
	id := binary.BigEndian.Uint16(body)
	c.ackMu.Lock()
	ack, ok := c.waitAcks[id]
	if ok {
		delete(c.waitAcks, id)
	}
	c.ackMu.Unlock()
	if ok {
		var err error
		if flags != 0 || kind != ack.kind || len(body)-2 != ack.count {
			err = ErrMQTTProtocol
		} else {
			for _, result := range body[2:] {
				if result != 0 { // All our subscriptions request QoS 0.
					err = fmt.Errorf("rendezvous: subscription failed (result %#x)", result)
					break
				}
			}
		}
		ack.result <- err
	}
}

func (c *mqttWSClient) writeFrame(frame []byte) error {
	if c.closing.Load() {
		return ErrMQTTClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closing.Load() {
		return ErrMQTTClosed
	}
	_ = c.ws.SetWriteDeadline(time.Now().Add(defaultWriteTimeout))
	_, err := c.ws.Write(frame)
	_ = c.ws.SetWriteDeadline(time.Time{})
	return err
}

// Subscribe subscribes to one or more MQTT topics at QoS 0 and waits for SUBACK.
func (c *mqttWSClient) Subscribe(ctx context.Context, topics []string) error {
	if len(topics) == 0 {
		return nil
	}
	id, ackCh := c.allocPacketID(mqttTypeSubAck, len(topics))
	pkt, err := encodeMQTTSubscribe(id, topics)
	if err != nil {
		c.clearWaitAck(id)
		return err
	}
	if err := c.writeFrame(pkt); err != nil {
		c.clearWaitAck(id)
		return err
	}

	timer := time.NewTimer(defaultAckTimeout)
	defer timer.Stop()

	select {
	case err := <-ackCh:
		return err
	case <-c.done:
		c.clearWaitAck(id)
		return ErrMQTTClosed
	case <-ctx.Done():
		c.clearWaitAck(id)
		return ctx.Err()
	case <-timer.C:
		c.clearWaitAck(id)
		return fmt.Errorf("rendezvous: mqtt suback timeout")
	}
}

// Unsubscribe unsubscribes from one or more MQTT topics and waits for UNSUBACK.
func (c *mqttWSClient) Unsubscribe(ctx context.Context, topics []string) error {
	if len(topics) == 0 {
		return nil
	}
	id, ackCh := c.allocPacketID(mqttTypeUnsubAck, 0)
	pkt, err := encodeMQTTUnsubscribe(id, topics)
	if err != nil {
		c.clearWaitAck(id)
		return err
	}
	if err := c.writeFrame(pkt); err != nil {
		c.clearWaitAck(id)
		return err
	}

	timer := time.NewTimer(defaultAckTimeout)
	defer timer.Stop()

	select {
	case err := <-ackCh:
		return err
	case <-c.done:
		c.clearWaitAck(id)
		return ErrMQTTClosed
	case <-ctx.Done():
		c.clearWaitAck(id)
		return ctx.Err()
	case <-timer.C:
		c.clearWaitAck(id)
		return fmt.Errorf("rendezvous: mqtt unsuback timeout")
	}
}

// Publish sends a QoS 0, non-retained MQTT PUBLISH packet.
func (c *mqttWSClient) Publish(topic string, payload []byte) error {
	pkt, err := encodeMQTTPublish(topic, payload)
	if err != nil {
		return err
	}
	return c.writeFrame(pkt)
}

func (c *mqttWSClient) readLoop() {
	defer c.wg.Done()

	var readErr error
	readTimeout := c.keepAlive*2 + 5*time.Second
	if readTimeout < 10*time.Second {
		readTimeout = 10 * time.Second
	}

	for {
		_ = c.ws.SetReadDeadline(time.Now().Add(readTimeout))
		pktType, flags, body, err := readMQTTPacket(c.ws, maxMQTTPacketSize)
		if err != nil {
			readErr = err
			break
		}

		switch pktType {
		case mqttTypePublish:
			topic, payload, err := parseMQTTPublish(flags, body)
			if err != nil {
				readErr = err
				break
			}
			if c.cfg.OnPublish != nil {
				c.cfg.OnPublish(topic, payload)
			}
		case mqttTypeSubAck, mqttTypeUnsubAck:
			c.resolveAck(pktType, flags, body)
		case mqttTypePingResp:
			// Keepalive acknowledged; read deadline refreshes on next iteration.
		}
		if readErr != nil {
			break
		}
	}

	wasClosing := c.closing.Swap(true)
	c.closeSignalOnly()
	_ = c.ws.Close()

	if !wasClosing && c.cfg.OnDisconnect != nil {
		c.cfg.OnDisconnect(readErr)
	}
}

func (c *mqttWSClient) keepAliveLoop() {
	defer c.wg.Done()

	interval := c.keepAlive * 2 / 3
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	pingFrame := []byte{mqttTypePingReq << 4, 0x00}
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			if err := c.writeFrame(pingFrame); err != nil {
				_ = c.ws.Close()
				return
			}
		}
	}
}

func (c *mqttWSClient) closeSignalOnly() {
	c.closeOnce.Do(func() {
		close(c.done)
	})
}

// Close terminates the MQTT connection and waits for all client goroutines to exit.
func (c *mqttWSClient) Close() error {
	if !c.closing.Swap(true) {
		// Best-effort MQTT DISCONNECT with a brief deadline.
		c.writeMu.Lock()
		_ = c.ws.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = c.ws.Write([]byte{mqttTypeDisconnect << 4, 0x00})
		c.writeMu.Unlock()
	}
	c.closeSignalOnly()
	err := c.ws.Close()
	c.wg.Wait()
	return err
}

func encodeMQTTString(dst []byte, s string) ([]byte, error) {
	if len(s) > 0xFFFF {
		return nil, ErrMQTTProtocol
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(s)))
	dst = append(dst, s...)
	return dst, nil
}

func encodeRemainingLength(n int) ([]byte, error) {
	if n < 0 || n > 268435455 {
		return nil, ErrMQTTProtocol
	}
	var out [4]byte
	i := 0
	for {
		encoded := byte(n % 128)
		n /= 128
		if n > 0 {
			encoded |= 0x80
		}
		out[i] = encoded
		i++
		if n == 0 {
			break
		}
	}
	return out[:i], nil
}

func buildMQTTPacket(fixedHeader byte, body []byte) ([]byte, error) {
	remLen, err := encodeRemainingLength(len(body))
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, 0, 1+len(remLen)+len(body))
	pkt = append(pkt, fixedHeader)
	pkt = append(pkt, remLen...)
	pkt = append(pkt, body...)
	return pkt, nil
}

func encodeMQTTConnect(clientID string, keepAliveSec uint16) ([]byte, error) {
	body := make([]byte, 0, 10+2+len(clientID))
	// Protocol Name "MQTT" (length 4) + Protocol Level 4 + Clean Session (0x02) + Keep Alive
	body = append(body, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02)
	body = binary.BigEndian.AppendUint16(body, keepAliveSec)
	var err error
	body, err = encodeMQTTString(body, clientID)
	if err != nil {
		return nil, err
	}
	return buildMQTTPacket(mqttTypeConnect<<4, body)
}

func encodeMQTTSubscribe(packetID uint16, topics []string) ([]byte, error) {
	body := make([]byte, 0, 2+len(topics)*48)
	body = binary.BigEndian.AppendUint16(body, packetID)
	var err error
	for _, t := range topics {
		body, err = encodeMQTTString(body, t)
		if err != nil {
			return nil, err
		}
		body = append(body, 0x00) // QoS 0
	}
	// MQTT 3.1.1 Section 3.8.1: fixed header flags MUST be 0b0010.
	return buildMQTTPacket((mqttTypeSubscribe<<4)|0x02, body)
}

func encodeMQTTUnsubscribe(packetID uint16, topics []string) ([]byte, error) {
	body := make([]byte, 0, 2+len(topics)*48)
	body = binary.BigEndian.AppendUint16(body, packetID)
	var err error
	for _, t := range topics {
		body, err = encodeMQTTString(body, t)
		if err != nil {
			return nil, err
		}
	}
	// MQTT 3.1.1 Section 3.10.1: fixed header flags MUST be 0b0010.
	return buildMQTTPacket((mqttTypeUnsubscribe<<4)|0x02, body)
}

func encodeMQTTPublish(topic string, payload []byte) ([]byte, error) {
	if 2+len(topic)+len(payload) > maxMQTTPacketSize {
		return nil, ErrMQTTPacketTooLarge
	}
	body := make([]byte, 0, 2+len(topic)+len(payload))
	var err error
	body, err = encodeMQTTString(body, topic)
	if err != nil {
		return nil, err
	}
	body = append(body, payload...)
	// QoS 0, DUP=0, RETAIN=0 -> fixed header 0x30.
	return buildMQTTPacket(mqttTypePublish<<4, body)
}

func readMQTTPacket(r io.Reader, maxLen int) (pktType byte, flags byte, body []byte, err error) {
	var hdr [1]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}

	multiplier := 1
	remLen := 0
	for i := 0; i < 4; i++ {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, 0, nil, err
		}
		remLen += int(b[0]&0x7F) * multiplier
		if remLen > maxLen {
			return 0, 0, nil, ErrMQTTPacketTooLarge
		}
		if b[0]&0x80 == 0 {
			break
		}
		if i == 3 {
			return 0, 0, nil, ErrMQTTProtocol
		}
		multiplier *= 128
	}

	if remLen > maxLen {
		return 0, 0, nil, ErrMQTTPacketTooLarge
	}

	if remLen > 0 {
		body = make([]byte, remLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return hdr[0] >> 4, hdr[0] & 0x0F, body, nil
}

func parseMQTTPublish(flags byte, body []byte) (topic string, payload []byte, err error) {
	if len(body) < 2 {
		return "", nil, ErrMQTTProtocol
	}
	topicLen := int(binary.BigEndian.Uint16(body[:2]))
	offset := 2 + topicLen
	if offset > len(body) {
		return "", nil, ErrMQTTProtocol
	}
	topic = string(body[2:offset])

	qos := (flags >> 1) & 0x03
	if qos == 3 {
		return "", nil, ErrMQTTProtocol
	}
	if qos > 0 {
		if offset+2 > len(body) {
			return "", nil, ErrMQTTProtocol
		}
		offset += 2
	}

	return topic, body[offset:], nil
}
