package relay

import (
	"bufio"
	"bytes"
	"encoding/binary"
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
	relayPreAuthBufSize  = 4 * 1024
	relayStreamBufSize   = 256 * 1024
	relaySendQueueCap    = 4096
	relaySendQueueBytes  = 4 << 20
	relayFramePoolSize   = 2048
)

var relayFrameBufPool = sync.Pool{
	New: func() any { return new([relayFramePoolSize]byte) },
}

type queuedFrame struct {
	data    []byte
	poolBuf *[relayFramePoolSize]byte
}

// memBytes charges the actual backing buffer size held by this queued frame
// so pooled 2 KiB buffers cannot exceed the queue's byte budget.
func (f queuedFrame) memBytes() int64 {
	if f.poolBuf != nil {
		return relayFramePoolSize
	}
	return int64(len(f.data))
}

func (f *queuedFrame) release() {
	if f.poolBuf != nil {
		relayFrameBufPool.Put(f.poolBuf)
		f.poolBuf = nil
	}
	f.data = nil
}

// AuthFunc validates whether a nodeKey and nodeToken may bind to the relay.
type AuthFunc func(nodeKey types.PublicKey, nodeToken string) bool

type clientSession struct {
	nodeKey     types.PublicKey
	conn        net.Conn
	sendCh      chan queuedFrame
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
func (cs *clientSession) enqueue(frame queuedFrame) bool {
	select {
	case <-cs.done:
		frame.release()
		return false
	default:
	}
	size := frame.memBytes()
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
	frame.release()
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
	// Use a small 4 KiB buffer prior to token authentication to limit pre-auth memory use.
	preAuthBR := bufio.NewReaderSize(conn, relayPreAuthBufSize)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	bindPkt, err := protocol.ReadFrame(preAuthBR)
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
		sendCh:  make(chan queuedFrame, relaySendQueueCap),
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

	// Upgrade to the 256 KiB stream buffer only after token authentication succeeds.
	var br *bufio.Reader
	if preAuthBR.Buffered() > 0 {
		rem := make([]byte, preAuthBR.Buffered())
		_, _ = io.ReadFull(preAuthBR, rem)
		br = bufio.NewReaderSize(io.MultiReader(bytes.NewReader(rem), conn), relayStreamBufSize)
	} else {
		br = bufio.NewReaderSize(conn, relayStreamBufSize)
	}

	// Writer goroutine exits cleanly via sess.done without closing sendCh, coalescing bursts into buffered flushes.
	go func() {
		bw := bufio.NewWriterSize(conn, relayStreamBufSize)
		var nextWriteDeadline time.Time
		var hdr [2]byte
		for {
			select {
			case <-sess.done:
				return
			case qf := <-sess.sendCh:
				if now := time.Now(); now.After(nextWriteDeadline) {
					_ = conn.SetWriteDeadline(now.Add(10 * time.Second))
					nextWriteDeadline = now.Add(2 * time.Second)
				}
				n := 1 + min(len(sess.sendCh), 127)
				for i := range n {
					if i != 0 {
						qf = <-sess.sendCh
					}
					sess.queuedBytes.Add(-qf.memBytes())
					if len(qf.data) > protocol.MaxFrameSize {
						qf.release()
						sess.close()
						return
					}
					binary.BigEndian.PutUint16(hdr[:], uint16(len(qf.data)))
					_, err1 := bw.Write(hdr[:])
					_, err2 := bw.Write(qf.data)
					qf.release()
					if err1 != nil || err2 != nil {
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

	// Reader loop with rolling idle deadline and pooled frame buffers.
	var nextReadDeadline time.Time
	for {
		if now := time.Now(); now.After(nextReadDeadline) {
			_ = conn.SetReadDeadline(now.Add(relayIdleReadTimeout))
			nextReadDeadline = now.Add(15 * time.Second)
		}
		pb := relayFrameBufPool.Get().(*[relayFramePoolSize]byte)
		frame, err := protocol.ReadFrameInto(br, pb[:])
		if err != nil {
			relayFrameBufPool.Put(pb)
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				select {
				case <-sess.done:
				default:
					log.Printf("[relay] read from %s closed: %v", nodeKey.ShortString(), err)
				}
			}
			return
		}
		var qf queuedFrame
		if len(frame) <= len(pb) && &frame[0] == &pb[0] {
			qf = queuedFrame{data: frame, poolBuf: pb}
		} else {
			relayFrameBufPool.Put(pb)
			qf = queuedFrame{data: frame}
		}
		pType, _, _, err := protocol.ParseHeader(qf.data)
		if err != nil {
			qf.release()
			continue
		}
		switch pType {
		case protocol.PacketPing:
			_, sender, probeID, txNano, _, err := protocol.DecodeProbePacket(qf.data)
			qf.release()
			if err == nil && sender == nodeKey {
				pong := protocol.EncodeProbePacket(protocol.PacketPong, nodeKey, probeID, txNano, conn.RemoteAddr().String())
				sess.enqueue(queuedFrame{data: pong})
			}
		case protocol.PacketRelayForward:
			ttl, src, dst, _, err := protocol.DecodeRelayForward(qf.data)
			if err != nil || ttl == 0 || src != nodeKey {
				qf.release()
				continue
			}
			s.mu.RLock()
			target := s.sessions[dst]
			s.mu.RUnlock()
			if target == nil {
				qf.release()
				continue
			}
			// Owned frame slice; forwarding reuses it in place after decrementing TTL.
			protocol.WriteHeader(qf.data, protocol.PacketRelayForward, ttl-1)
			frameLen := uint64(len(qf.data))
			if target.enqueue(qf) {
				s.forwardedFrames.Add(1)
				s.forwardedBytes.Add(frameLen)
			}
		default:
			qf.release()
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
