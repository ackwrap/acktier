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
	relayIdleReadTimeout        = 90 * time.Second
	relayPreAuthBufSize         = 4 * 1024
	relayStreamBufSize          = 256 * 1024
	relaySendQueueCap           = 4096
	relaySendQueueBytes         = 4 << 20
	relayFramePoolSize          = 2048
	defaultMaxRelayPreAuthConns = 128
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

// AuthExpiryFunc validates a relay bind and returns the authorization's expiry
// timestamp (zero means no authorization expiry, e.g. legacy non-owner mode).
type AuthExpiryFunc func(nodeKey types.PublicKey, nodeToken string, now time.Time) (expiresAt time.Time, allowed bool)

// SessionPolicyFunc re-evaluates whether an already-bound node remains
// authorized to use the relay and returns its updated authorization expiry.
type SessionPolicyFunc func(nodeKey types.PublicKey, now time.Time) (expiresAt time.Time, allowed bool)

type clientSession struct {
	nodeKey           types.PublicKey
	conn              net.Conn
	sendCh            chan queuedFrame
	queuedBytes       atomic.Int64
	authExpiresAtUnix atomic.Int64 // UnixNano; 0 means no authorization expiry
	done              chan struct{}
	closeOnce         sync.Once
}

func (cs *clientSession) setExpiresAt(t time.Time) {
	if t.IsZero() {
		cs.authExpiresAtUnix.Store(0)
		return
	}
	cs.authExpiresAtUnix.Store(t.UnixNano())
}

func (cs *clientSession) expiresAt() time.Time {
	ns := cs.authExpiresAtUnix.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (cs *clientSession) isExpired(now time.Time) bool {
	ns := cs.authExpiresAtUnix.Load()
	return ns > 0 && !now.Before(time.Unix(0, ns))
}

func (cs *clientSession) close() {
	cs.closeOnce.Do(func() {
		close(cs.done)
		_ = cs.conn.Close()
	})
}

type enqueueResult uint8

const (
	enqueueOK enqueueResult = iota
	enqueueFull
	enqueueClosed
)

// tryEnqueue attempts to queue frame without releasing it when the session is
// already closed, allowing callers with a cached session to retry once against
// a freshly replaced session without dropping the first frame on reconnect.
func (cs *clientSession) tryEnqueue(frame queuedFrame) enqueueResult {
	select {
	case <-cs.done:
		return enqueueClosed
	default:
	}
	size := frame.memBytes()
	if cs.queuedBytes.Add(size) <= relaySendQueueBytes {
		select {
		case <-cs.done:
			cs.queuedBytes.Add(-size)
			return enqueueClosed
		case cs.sendCh <- frame:
			return enqueueOK
		default:
		}
	}
	// Neither a slow receiver nor a burst of large frames may grow the queue past its budget.
	cs.queuedBytes.Add(-size)
	frame.release()
	return enqueueFull
}

// enqueue safely delivers frame without ever closing sendCh, eliminating send-on-closed-channel races.
func (cs *clientSession) enqueue(frame queuedFrame) bool {
	res := cs.tryEnqueue(frame)
	if res == enqueueClosed {
		frame.release()
	}
	return res == enqueueOK
}

// Server provides encrypted frame relaying (DERP-like fallback) and UDP STUN endpoint reflection.
type Server struct {
	auth             AuthFunc
	authExpiry       AuthExpiryFunc
	disableRelayData bool
	nowFn            func() time.Time

	mu              sync.RWMutex
	sessions        map[types.PublicKey]*clientSession
	preAuthSem      chan struct{}
	sessionGen      atomic.Uint64
	tcpBufBudget    relayTCPBufBudget
	forwardedFrames atomic.Uint64
	forwardedBytes  atomic.Uint64
}

func NewServer(auth AuthFunc, disableRelayData bool) *Server {
	return &Server{
		auth:             auth,
		disableRelayData: disableRelayData,
		nowFn:            time.Now,
		sessions:         make(map[types.PublicKey]*clientSession),
		preAuthSem:       make(chan struct{}, defaultMaxRelayPreAuthConns),
	}
}

// AcquirePreAuth reserves one pre-authentication slot before hijacking or
// reading an unauthenticated relay stream. Returns a one-shot release function.
func (s *Server) AcquirePreAuth() (func(), bool) {
	s.mu.RLock()
	sem := s.preAuthSem
	s.mu.RUnlock()
	if sem == nil {
		return func() {}, true
	}
	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, true
	default:
		return nil, false
	}
}

func (s *Server) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// SetAuthExpiry configures an expiry-aware relay authenticator that binds each
// session's lifetime to the current Owner authorization snapshot.
func (s *Server) SetAuthExpiry(fn AuthExpiryFunc) {
	s.mu.Lock()
	s.authExpiry = fn
	s.mu.Unlock()
}

// RefreshAuthorizations re-evaluates all active relay sessions against policy,
// extending valid sessions' deadlines and immediately closing revoked or expired ones.
func (s *Server) RefreshAuthorizations(policy SessionPolicyFunc) {
	if policy == nil {
		return
	}
	now := s.now()
	var toClose []*clientSession
	s.mu.Lock()
	for key, sess := range s.sessions {
		exp, ok := policy(key, now)
		if !ok || (!exp.IsZero() && !now.Before(exp)) {
			delete(s.sessions, key)
			s.sessionGen.Add(1)
			toClose = append(toClose, sess)
			continue
		}
		sess.setExpiresAt(exp)
		deadline := now.Add(relayIdleReadTimeout)
		if !exp.IsZero() && exp.Before(deadline) {
			deadline = exp
		}
		_ = sess.conn.SetReadDeadline(deadline)
	}
	s.mu.Unlock()
	for _, sess := range toClose {
		sess.close()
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
		s.sessionGen.Add(1)
	}
	s.mu.Unlock()
	if ok && sess != nil {
		sess.close()
	}
}

// disconnectIfSessionExpired closes expected only if it is still the active
// session for nodeKey and remains expired at now, preventing a stale forward
// check from closing a freshly reconnected or renewed session.
func (s *Server) disconnectIfSessionExpired(nodeKey types.PublicKey, expected *clientSession, now time.Time) {
	if expected == nil || !expected.isExpired(now) {
		return
	}
	s.mu.Lock()
	cur, ok := s.sessions[nodeKey]
	if ok && cur == expected && cur.isExpired(now) {
		delete(s.sessions, nodeKey)
		s.sessionGen.Add(1)
	} else {
		cur = nil
	}
	s.mu.Unlock()
	if cur != nil {
		cur.close()
	}
}

// ServeConn handles an upgraded TLS/TCP stream from an AckTier node.
func (s *Server) ServeConn(conn net.Conn) {
	releasePreAuth, ok := s.AcquirePreAuth()
	if !ok {
		_ = conn.Close()
		return
	}
	s.ServeConnWithPreAuth(conn, releasePreAuth)
}

// ServeConnWithPreAuth handles an upgraded relay stream whose caller already
// acquired a pre-authentication slot via AcquirePreAuth.
func (s *Server) ServeConnWithPreAuth(conn net.Conn, releasePreAuth func()) {
	if releasePreAuth == nil {
		releasePreAuth = func() {}
	}
	defer releasePreAuth()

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
	var authExp time.Time
	authorized := true
	if s.authExpiry != nil {
		authExp, authorized = s.authExpiry(nodeKey, token, s.now())
	} else if s.auth != nil {
		authorized = s.auth(nodeKey, token)
	}
	if !authorized {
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
	sess.setExpiresAt(authExp)
	old := s.sessions[nodeKey]
	s.sessions[nodeKey] = sess
	s.sessionGen.Add(1)
	s.mu.Unlock()
	// Release the pre-auth slot immediately once authentication succeeds.
	releasePreAuth()
	if old != nil {
		old.close()
	}

	defer func() {
		s.mu.Lock()
		if cur, ok := s.sessions[nodeKey]; ok && cur == sess {
			delete(s.sessions, nodeKey)
			s.sessionGen.Add(1)
		}
		s.mu.Unlock()
		sess.close()
	}()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	message := "ok"
	if s.disableRelayData {
		message = protocol.RelayBindAckSignalingOnly
	}
	if err := protocol.WriteFrame(conn, protocol.EncodeRelayBindAck(true, message)); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	// Upgrade to the 256 KiB stream buffer and attach high-BDP TCP buffer tuning
	// only after token authentication succeeds.
	var tcpBuf relayTCPBuffer
	tcpBuf.init(conn, &s.tcpBufBudget)
	defer tcpBuf.release()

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
				now := time.Now()
				if now.After(nextWriteDeadline) {
					_ = conn.SetWriteDeadline(now.Add(10 * time.Second))
					nextWriteDeadline = now.Add(2 * time.Second)
				}
				n := 1 + min(len(sess.sendCh), 127)
				flushedBytes := 0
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
					flushedBytes += 2 + len(qf.data)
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
				tcpBuf.sampleTx(now, flushedBytes)
			}
		}
	}()

	// Reader loop with rolling idle deadline, pooled frame buffers, and per-burst
	// destination session caching (eliminating per-frame RLock and time.Now overhead).
	var nextReadDeadline time.Time
	var lastDst types.PublicKey
	var lastTarget *clientSession
	var lastGen uint64
	rxSampleBytes := 0
	burstFrames := 0
	setBoundedReadDeadline := func(now time.Time) bool {
		if sess.isExpired(now) {
			return false
		}
		deadline := now.Add(relayIdleReadTimeout)
		if exp := sess.expiresAt(); !exp.IsZero() && exp.Before(deadline) {
			deadline = exp
		}
		_ = conn.SetReadDeadline(deadline)
		return true
	}
	for {
		if br.Buffered() == 0 {
			// Clear burst cache before blocking on the next socket read so session
			// replacements or disconnects are observed immediately.
			lastTarget = nil
			now := s.now()
			if sess.isExpired(now) {
				return
			}
			if rxSampleBytes > 0 {
				tcpBuf.sampleRx(now, rxSampleBytes)
				rxSampleBytes = 0
			}
			if now.After(nextReadDeadline) {
				if !setBoundedReadDeadline(now) {
					return
				}
				nextReadDeadline = now.Add(15 * time.Second)
			}
			burstFrames = 0
		} else if burstFrames >= 64 {
			now := s.now()
			if sess.isExpired(now) {
				return
			}
			if rxSampleBytes > 0 {
				tcpBuf.sampleRx(now, rxSampleBytes)
				rxSampleBytes = 0
			}
			if now.After(nextReadDeadline) {
				if !setBoundedReadDeadline(now) {
					return
				}
				nextReadDeadline = now.Add(15 * time.Second)
			}
			burstFrames = 0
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
		rxSampleBytes += 2 + len(frame)
		burstFrames++
		var qf queuedFrame
		if len(frame) > 0 && len(frame) <= len(pb) && &frame[0] == &pb[0] {
			qf = queuedFrame{data: frame, poolBuf: pb}
		} else {
			relayFrameBufPool.Put(pb)
			qf = queuedFrame{data: frame}
		}
		if sess.isExpired(s.now()) {
			qf.release()
			return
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
			ttl, src, dst, inner, err := protocol.DecodeRelayForward(qf.data)
			if err != nil || ttl == 0 || src != nodeKey {
				qf.release()
				continue
			}
			if s.disableRelayData && !protocol.IsRelaySignalingPacket(inner) {
				qf.release()
				continue
			}
			gen := s.sessionGen.Load()
			var target *clientSession
			if lastTarget != nil && dst == lastDst && gen == lastGen {
				target = lastTarget
			} else {
				s.mu.RLock()
				target = s.sessions[dst]
				gen = s.sessionGen.Load()
				s.mu.RUnlock()
				if target != nil {
					lastDst = dst
					lastTarget = target
					lastGen = gen
				} else {
					lastTarget = nil
				}
			}
			if target == nil {
				qf.release()
				continue
			}
			if now := s.now(); target.isExpired(now) {
				qf.release()
				lastTarget = nil
				s.disconnectIfSessionExpired(dst, target, now)
				continue
			}
			// Owned frame slice; forwarding reuses it in place after decrementing TTL.
			protocol.WriteHeader(qf.data, protocol.PacketRelayForward, ttl-1)
			frameLen := uint64(len(qf.data))
			res := target.tryEnqueue(qf)
			if res == enqueueClosed {
				// Target session closed/replaced right before enqueue: refresh once
				// so the first frame after reconnect is delivered instead of dropped.
				s.mu.RLock()
				fresh := s.sessions[dst]
				gen = s.sessionGen.Load()
				s.mu.RUnlock()
				if fresh != nil && fresh != target {
					lastDst = dst
					lastTarget = fresh
					lastGen = gen
					res = fresh.tryEnqueue(qf)
				} else {
					lastTarget = nil
				}
				if res == enqueueClosed {
					qf.release()
				}
			}
			if res == enqueueOK {
				s.forwardedFrames.Add(1)
				s.forwardedBytes.Add(frameLen)
			}
		default:
			qf.release()
		}
	}
}

// ServeSTUNLoop reflects the caller's UDP endpoint on a single listener.
func ServeSTUNLoop(conn net.PacketConn) {
	ServeSTUNWithAlternates(conn, STUNAlternates{})
}

// ServeSTUNWithAlternates also supports tests from other configured sources.
func ServeSTUNWithAlternates(conn net.PacketConn, alternates STUNAlternates) {
	ServeSTUNWithLimiter(conn, alternates, NewSTUNRateLimiter(DefaultSTUNRateLimitConfig()))
}

// ServeSTUNWithLimiter serves RFC 5389 STUN Binding Requests and AckTier
// native NAT probes on conn while enforcing limiter when non-nil.
func ServeSTUNWithLimiter(conn net.PacketConn, alternates STUNAlternates, limiter *STUNRateLimiter) {
	probeKey := newNATProbeKey()
	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if limiter != nil && !limiter.AllowNetAddr(raddr) {
			continue
		}
		serveNATProbe(conn, alternates, probeKey, buf[:n], raddr)
	}
}
