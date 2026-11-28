package relay

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/protocol"
	"github.com/ackwrap/acktier/pkg/types"
)

const (
	relayIdleReadTimeout = 90 * time.Second
	relayStreamBufSize   = 64 * 1024
	relaySendQueueCap    = 4096
	relaySendQueueBytes  = 4 << 20
)

// AuthFunc validates whether a nodeKey and nodeToken may bind to the relay.
type AuthFunc func(nodeKey types.PublicKey, nodeToken string) bool

type clientSession struct {
	nodeKey     types.PublicKey
	conn        net.Conn
	sendCh      chan []byte
	queuedBytes atomic.Int64
	done        chan struct{}
	closeOnce   sync.Once
}

func (cs *clientSession) close() {
	cs.closeOnce.Do(func() {
		close(cs.done)
		_ = cs.conn.Close()
	})
}

// enqueue safely delivers frame without ever closing sendCh, eliminating send-on-closed-channel races.
func (cs *clientSession) enqueue(frame []byte) bool {
	select {
	case <-cs.done:
		return false
	default:
	}
	size := int64(len(frame))
	if cs.queuedBytes.Add(size) <= relaySendQueueBytes {
		select {
		case <-cs.done:
		case cs.sendCh <- frame:
			return true
		default:
		}
	}
	// Neither a slow receiver nor a burst of large frames may grow the queue past its budget.
	cs.queuedBytes.Add(-size)
	return false
}

// Server provides encrypted frame relaying (DERP-like fallback) and UDP STUN endpoint reflection.
type Server struct {
	auth            AuthFunc
	mu              sync.RWMutex
	sessions        map[types.PublicKey]*clientSession
	forwardedFrames atomic.Uint64
	forwardedBytes  atomic.Uint64
}

func NewServer(auth AuthFunc) *Server {
	return &Server{
		auth:     auth,
		sessions: make(map[types.PublicKey]*clientSession),
	}
}

func (s *Server) Stats() (connectedClients int, frames uint64, bytes uint64) {
	s.mu.RLock()
	connectedClients = len(s.sessions)
	s.mu.RUnlock()
	return connectedClients, s.forwardedFrames.Load(), s.forwardedBytes.Load()
}

// Disconnect immediately terminates any active Center Relay session for nodeKey (e.g. on node deletion or rekey).
func (s *Server) Disconnect(nodeKey types.PublicKey) {
	s.mu.Lock()
	sess, ok := s.sessions[nodeKey]
	if ok {
		delete(s.sessions, nodeKey)
	}
	s.mu.Unlock()
	if ok && sess != nil {
		sess.close()
	}
}

// ServeConn handles an upgraded TLS/TCP stream from an acktierd client.
func (s *Server) ServeConn(conn net.Conn) {
	br := bufio.NewReaderSize(conn, relayStreamBufSize)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	bindPkt, err := protocol.ReadFrame(br)
	if err != nil {
		_ = conn.Close()
		return
	}
	nodeKey, token, err := protocol.DecodeRelayBind(bindPkt)
	if err != nil || nodeKey.IsZero() {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = protocol.WriteFrame(conn, protocol.EncodeRelayBindAck(false, "unauthorized"))
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	// A bind and Disconnect must agree on ordering. Revocation updates the
	// store before disconnecting, so no already-revoked bind can attach later.
	if s.auth != nil && !s.auth(nodeKey, token) {
		s.mu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = protocol.WriteFrame(conn, protocol.EncodeRelayBindAck(false, "unauthorized"))
		_ = conn.Close()
		return
	}
	sess := &clientSession{
		nodeKey: nodeKey,
		conn:    conn,
		sendCh:  make(chan []byte, relaySendQueueCap),
		done:    make(chan struct{}),
	}
	old := s.sessions[nodeKey]
	s.sessions[nodeKey] = sess
	s.mu.Unlock()
	if old != nil {
		old.close()
	}

	defer func() {
		s.mu.Lock()
		if cur, ok := s.sessions[nodeKey]; ok && cur == sess {
			delete(s.sessions, nodeKey)
		}
		s.mu.Unlock()
		sess.close()
	}()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := protocol.WriteFrame(conn, protocol.EncodeRelayBindAck(true, "ok")); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	// Writer goroutine exits cleanly via sess.done without closing sendCh, coalescing bursts into buffered flushes.
	go func() {
		bw := bufio.NewWriterSize(conn, relayStreamBufSize)
		var nextWriteDeadline time.Time
		for {
			select {
			case <-sess.done:
				return
			case frame := <-sess.sendCh:
				if now := time.Now(); now.After(nextWriteDeadline) {
					_ = conn.SetWriteDeadline(now.Add(10 * time.Second))
					nextWriteDeadline = now.Add(2 * time.Second)
				}
				n := 1 + min(len(sess.sendCh), 64)
				for i := range n {
					if i != 0 {
						frame = <-sess.sendCh
					}
					sess.queuedBytes.Add(-int64(len(frame)))
					if err := protocol.WriteFrame(bw, frame); err != nil {
						sess.close()
						return
					}
				}
				if err := bw.Flush(); err != nil {
					sess.close()
					return
				}
			}
		}
	}()

	// Reader loop with rolling idle deadline to prevent half-open socket exhaustion.
	var nextReadDeadline time.Time
	for {
		if now := time.Now(); now.After(nextReadDeadline) {
			_ = conn.SetReadDeadline(now.Add(relayIdleReadTimeout))
			nextReadDeadline = now.Add(15 * time.Second)
		}
		frame, err := protocol.ReadFrame(br)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				select {
				case <-sess.done:
				default:
					log.Printf("[relay] read from %s closed: %v", nodeKey.ShortString(), err)
				}
			}
			return
		}
		pType, _, _, err := protocol.ParseHeader(frame)
		if err != nil {
			continue
		}
		switch pType {
		case protocol.PacketPing:
			_, sender, probeID, txNano, _, err := protocol.DecodeProbePacket(frame)
			if err == nil && sender == nodeKey {
				pong := protocol.EncodeProbePacket(protocol.PacketPong, nodeKey, probeID, txNano, conn.RemoteAddr().String())
				sess.enqueue(pong)
			}
		case protocol.PacketRelayForward:
			ttl, src, dst, _, err := protocol.DecodeRelayForward(frame)
			if err != nil || ttl == 0 || src != nodeKey {
				continue
			}
			s.mu.RLock()
			target := s.sessions[dst]
			s.mu.RUnlock()
			if target == nil {
				continue
			}
			// ReadFrame owns this slice; forwarding can reuse it after updating the hop limit.
			protocol.WriteHeader(frame, protocol.PacketRelayForward, ttl-1)
			if target.enqueue(frame) {
				s.forwardedFrames.Add(1)
				s.forwardedBytes.Add(uint64(len(frame)))
			}
		}
	}
}

// ServeSTUNLoop processes UDP STUN-like Probe packets and reflects the caller's public IP:Port.
func ServeSTUNLoop(conn net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n > 160 {
			continue // Reject oversized amplification attempts
		}
		pType, sender, probeID, txNano, obsIn, err := protocol.DecodeProbePacket(buf[:n])
		if err != nil || pType != protocol.PacketPing || obsIn != "" || sender.IsZero() {
			continue
		}
		pong := protocol.EncodeProbePacket(protocol.PacketPong, sender, probeID, txNano, raddr.String())
		_, _ = conn.WriteTo(pong, raddr)
	}
}
