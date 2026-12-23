package relay

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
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
	tenantID          string
	tenant            *tenantState
	nodeKey           types.PublicKey
	conn              net.Conn
	sendCh            chan queuedFrame
	queuedBytes       atomic.Int64
	authExpiresAtUnix atomic.Int64 // UnixNano; 0 means no authorization expiry
	done              chan struct{}
	closeMu           sync.RWMutex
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
		if cs.conn != nil {
			_ = cs.conn.Close()
		}
		cs.closeMu.Lock()
		for {
			select {
			case qf := <-cs.sendCh:
				size := qf.memBytes()
				cs.queuedBytes.Add(-size)
				if cs.tenant != nil {
					cs.tenant.releaseBuffer(size)
				}
				qf.release()
			default:
				cs.closeMu.Unlock()
				return
			}
		}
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
	cs.closeMu.RLock()
	select {
	case <-cs.done:
		cs.closeMu.RUnlock()
		return enqueueClosed
	default:
	}
	size := frame.memBytes()
	if cs.queuedBytes.Add(size) <= relaySendQueueBytes {
		if cs.tenant == nil || cs.tenant.reserveBuffer(size) {
			select {
			case cs.sendCh <- frame:
				cs.closeMu.RUnlock()
				return enqueueOK
			default:
			}
			if cs.tenant != nil {
				cs.tenant.releaseBuffer(size)
			}
		}
	}
	// Neither a slow receiver nor a burst of large frames may grow the queue past its budget.
	cs.queuedBytes.Add(-size)
	cs.closeMu.RUnlock()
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
	// Serialize authentication with policy replacement and revocation, but
	// never hold the forwarding table lock during a store lookup.
	authMu              sync.Mutex
	auth                AuthFunc
	authExpiry          AuthExpiryFunc
	tenantAuth          TenantAuthFunc
	tenantAuthExpiry    TenantAuthExpiryFunc
	tenantSessionPolicy TenantSessionPolicyFunc
	disableRelayData    bool
	nowFn               func() time.Time

	mu               sync.RWMutex
	sessions         map[sessionKey]*clientSession
	tenants          map[string]*tenantState
	defaultQuota     TenantQuota
	preAuthSem       chan struct{}
	sessionGen       atomic.Uint64
	tcpBufBudget     relayTCPBufBudget
	forwardedFrames  atomic.Uint64
	forwardedBytes   atomic.Uint64
	CrossTenantDrops atomic.Uint64
}

func NewServer(auth AuthFunc, disableRelayData bool) *Server {
	return &Server{
		auth:             auth,
		disableRelayData: disableRelayData,
		nowFn:            time.Now,
		sessions:         make(map[sessionKey]*clientSession),
		tenants:          make(map[string]*tenantState),
		defaultQuota:     DefaultTenantQuota(),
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
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.mu.Lock()
	s.authExpiry = fn
	s.mu.Unlock()
}

// SetTenantAuth configures a multi-tenant authenticator that maps (nodeKey, token)
// to its owning tenant namespace. When nil, the server falls back to the legacy
// single-tenant AuthFunc / AuthExpiryFunc under DefaultTenantID.
func (s *Server) SetTenantAuth(fn TenantAuthFunc) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.mu.Lock()
	s.tenantAuth = fn
	s.mu.Unlock()
}

// SetTenantAuthExpiry configures a tenant-scoped authorization expiry callback
// evaluated on bind and during authorization refreshes.
func (s *Server) SetTenantAuthExpiry(fn TenantAuthExpiryFunc) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.mu.Lock()
	s.tenantAuthExpiry = fn
	s.mu.Unlock()
}

// SetTenantSessionPolicy configures a tenant-scoped policy callback used by
// RefreshTenantAuthorizations when no explicit policy is passed.
func (s *Server) SetTenantSessionPolicy(fn TenantSessionPolicyFunc) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.mu.Lock()
	s.tenantSessionPolicy = fn
	s.mu.Unlock()
}

func (s *Server) installSessionLocked(key sessionKey, sess *clientSession) *clientSession {
	old := s.sessions[key]
	s.sessions[key] = sess
	if old == nil && sess.tenant != nil {
		sess.tenant.activeSessions.Add(1)
	}
	s.sessionGen.Add(1)
	return old
}

func (s *Server) removeSessionLocked(key sessionKey) *clientSession {
	sess, ok := s.sessions[key]
	if !ok {
		return nil
	}
	delete(s.sessions, key)
	if sess != nil && sess.tenant != nil {
		sess.tenant.activeSessions.Add(-1)
	}
	s.sessionGen.Add(1)
	return sess
}

func (s *Server) removeSessionIfMatchLocked(key sessionKey, expected *clientSession) bool {
	cur, ok := s.sessions[key]
	if !ok || cur != expected {
		return false
	}
	delete(s.sessions, key)
	if cur != nil && cur.tenant != nil {
		cur.tenant.activeSessions.Add(-1)
	}
	s.sessionGen.Add(1)
	return true
}

func (s *Server) refreshSessions(filterTenant string, filterAll bool, eval func(key sessionKey, now time.Time) (time.Time, bool)) {
	if eval == nil {
		return
	}
	s.mu.RLock()
	snapshot := make(map[sessionKey]*clientSession)
	for key, sess := range s.sessions {
		if filterAll || key.tenantID == filterTenant {
			snapshot[key] = sess
		}
	}
	s.mu.RUnlock()
	for key, sess := range snapshot {
		exp, ok := eval(key, s.now())
		now := s.now()
		s.mu.Lock()
		if s.sessions[key] != sess {
			s.mu.Unlock()
			continue
		}
		if !ok || (!exp.IsZero() && !now.Before(exp)) {
			s.removeSessionLocked(key)
			s.mu.Unlock()
			sess.close()
			continue
		}
		sess.setExpiresAt(exp)
		s.mu.Unlock()
		deadline := now.Add(relayIdleReadTimeout)
		if !exp.IsZero() && exp.Before(deadline) {
			deadline = exp
		}
		_ = sess.conn.SetReadDeadline(deadline)
	}
}

// RefreshAuthorizations re-evaluates active relay sessions against policy,
// extending valid sessions' deadlines and immediately closing revoked or expired ones.
// When policy is non-nil, it evaluates DefaultTenantID sessions for legacy callers.
// When policy is nil, it evaluates all tenants using TenantSessionPolicyFunc or
// TenantAuthExpiryFunc if configured.
func (s *Server) RefreshAuthorizations(policy SessionPolicyFunc) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if policy != nil {
		s.refreshSessions(DefaultTenantID, false, func(key sessionKey, now time.Time) (time.Time, bool) {
			return policy(key.nodeKey, now)
		})
		return
	}
	s.mu.RLock()
	tenantPolicy := s.tenantSessionPolicy
	tenantExpiry := s.tenantAuthExpiry
	s.mu.RUnlock()
	if tenantPolicy != nil {
		s.refreshSessions("", true, func(key sessionKey, now time.Time) (time.Time, bool) {
			return tenantPolicy(key.tenantID, key.nodeKey, now)
		})
		return
	}
	if tenantExpiry != nil {
		s.refreshSessions("", true, func(key sessionKey, now time.Time) (time.Time, bool) {
			return tenantExpiry(key.tenantID, key.nodeKey, now)
		})
	}
}

// RefreshTenantAuthorizations re-evaluates active relay sessions for tenantID
// using the configured TenantSessionPolicyFunc or TenantAuthExpiryFunc.
func (s *Server) RefreshTenantAuthorizations(tenantID string) {
	s.RefreshTenantAuthorizationsWithPolicy(tenantID, nil)
}

// RefreshTenantAuthorizationsWithPolicy re-evaluates active relay sessions for
// tenantID using policy, falling back to the server's configured tenant policy
// or tenant expiry callback when policy is nil.
func (s *Server) RefreshTenantAuthorizationsWithPolicy(tenantID string, policy TenantSessionPolicyFunc) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	tenantID = normalizeTenantID(tenantID)
	if policy == nil {
		s.mu.RLock()
		if s.tenantSessionPolicy != nil {
			policy = s.tenantSessionPolicy
		} else if s.tenantAuthExpiry != nil {
			expiryFn := s.tenantAuthExpiry
			policy = func(tid string, nodeKey types.PublicKey, now time.Time) (time.Time, bool) {
				return expiryFn(tid, nodeKey, now)
			}
		}
		s.mu.RUnlock()
	}
	if policy == nil {
		return
	}
	s.refreshSessions(tenantID, false, func(key sessionKey, now time.Time) (time.Time, bool) {
		return policy(key.tenantID, key.nodeKey, now)
	})
}

func (s *Server) Stats() (connectedClients int, frames uint64, bytes uint64) {
	s.mu.RLock()
	connectedClients = len(s.sessions)
	s.mu.RUnlock()
	return connectedClients, s.forwardedFrames.Load(), s.forwardedBytes.Load()
}

// Disconnect immediately terminates any active Center Relay session for nodeKey
// in DefaultTenantID (e.g. on node deletion or rekey).
func (s *Server) Disconnect(nodeKey types.PublicKey) {
	s.DisconnectTenantNode(DefaultTenantID, nodeKey)
}

// DisconnectNode is an alias for Disconnect targeting DefaultTenantID.
func (s *Server) DisconnectNode(nodeKey types.PublicKey) {
	s.DisconnectTenantNode(DefaultTenantID, nodeKey)
}

// DisconnectTenantNode immediately terminates the active relay session for
// (tenantID, nodeKey) without affecting any other tenant holding the same key.
func (s *Server) DisconnectTenantNode(tenantID string, nodeKey types.PublicKey) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	key := sessionKey{tenantID: normalizeTenantID(tenantID), nodeKey: nodeKey}
	s.mu.Lock()
	sess := s.removeSessionLocked(key)
	s.mu.Unlock()
	if sess != nil {
		sess.close()
	}
}

// DisconnectTenant immediately terminates all active relay sessions belonging
// to tenantID without affecting sessions in other tenants.
func (s *Server) DisconnectTenant(tenantID string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	tenantID = normalizeTenantID(tenantID)
	var toClose []*clientSession
	s.mu.Lock()
	for key := range s.sessions {
		if key.tenantID == tenantID {
			if sess := s.removeSessionLocked(key); sess != nil {
				toClose = append(toClose, sess)
			}
		}
	}
	s.mu.Unlock()
	for _, sess := range toClose {
		sess.close()
	}
}

// disconnectIfSessionExpired closes expected only if it is still the active
// session for key and remains expired at now, preventing a stale forward
// check from closing a freshly reconnected or renewed session.
func (s *Server) disconnectIfSessionExpired(key sessionKey, expected *clientSession, now time.Time) {
	if expected == nil || !expected.isExpired(now) {
		return
	}
	s.mu.Lock()
	cur, ok := s.sessions[key]
	if ok && cur == expected && cur.isExpired(now) {
		s.removeSessionLocked(key)
	} else {
		cur = nil
	}
	s.mu.Unlock()
	if cur != nil {
		cur.close()
	}
}

func (s *Server) authenticateBindLocked(nodeKey types.PublicKey, token string, now time.Time) (string, time.Time, bool) {
	tenantID := DefaultTenantID
	var authExp time.Time
	authorized := true

	switch {
	case s.tenantAuth != nil:
		tid, ok := s.tenantAuth(nodeKey, token)
		if !ok || strings.TrimSpace(tid) == "" {
			return "", time.Time{}, false
		}
		tenantID = normalizeTenantID(tid)
		if s.tenantAuthExpiry != nil {
			authExp, authorized = s.tenantAuthExpiry(tenantID, nodeKey, now)
		}
	case s.tenantAuthExpiry != nil:
		// Tenant expiry checks membership, not the presented credential.
		// Preserve the legacy credential check, including its earlier expiry.
		if s.authExpiry != nil {
			authExp, authorized = s.authExpiry(nodeKey, token, now)
		} else {
			authorized = s.auth != nil && s.auth(nodeKey, token)
		}
		if !authorized {
			return "", time.Time{}, false
		}
		tenantExp, ok := s.tenantAuthExpiry(tenantID, nodeKey, now)
		authorized = ok
		if authExp.IsZero() || (!tenantExp.IsZero() && tenantExp.Before(authExp)) {
			authExp = tenantExp
		}
	case s.authExpiry != nil:
		authExp, authorized = s.authExpiry(nodeKey, token, now)
	case s.auth != nil:
		authorized = s.auth(nodeKey, token)
	}
	if !authorized || (!authExp.IsZero() && !now.Before(authExp)) {
		return "", time.Time{}, false
	}
	return tenantID, authExp, true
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
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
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
	s.authMu.Lock()
	// A bind and Disconnect must agree on ordering. Revocation updates the
	// store before disconnecting, so no already-revoked bind can attach later.
	tenantID, authExp, authorized := s.authenticateBindLocked(nodeKey, token, s.now())
	if !authorized || !authExp.IsZero() && !s.now().Before(authExp) {
		s.authMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = protocol.WriteFrame(conn, protocol.EncodeRelayBindAck(false, "unauthorized"))
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	key := sessionKey{tenantID: tenantID, nodeKey: nodeKey}
	ts := s.getOrCreateTenantLocked(tenantID)
	if _, replacing := s.sessions[key]; !replacing {
		if maxSess := ts.maxSessions.Load(); maxSess > 0 && ts.activeSessions.Load() >= maxSess {
			ts.quotaRejectedBinds.Add(1)
			s.mu.Unlock()
			s.authMu.Unlock()
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = protocol.WriteFrame(conn, protocol.EncodeRelayBindAck(false, "tenant_session_quota_exceeded"))
			_ = conn.Close()
			return
		}
	}
	sess := &clientSession{
		tenantID: tenantID,
		tenant:   ts,
		nodeKey:  nodeKey,
		conn:     conn,
		sendCh:   make(chan queuedFrame, relaySendQueueCap),
		done:     make(chan struct{}),
	}
	sess.setExpiresAt(authExp)
	old := s.installSessionLocked(key, sess)
	s.mu.Unlock()
	s.authMu.Unlock()
	// Release the pre-auth slot immediately once authentication succeeds.
	releasePreAuth()
	if old != nil {
		old.close()
	}

	defer func() {
		s.mu.Lock()
		s.removeSessionIfMatchLocked(key, sess)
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
						var ok bool
						select {
						case qf = <-sess.sendCh:
							ok = true
						default:
						}
						if !ok {
							break
						}
					}
					mem := qf.memBytes()
					sess.queuedBytes.Add(-mem)
					if sess.tenant != nil {
						sess.tenant.releaseBuffer(mem)
					}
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
			targetKey := sessionKey{tenantID: sess.tenantID, nodeKey: dst}
			gen := s.sessionGen.Load()
			var target *clientSession
			if lastTarget != nil && dst == lastDst && lastTarget.tenantID == sess.tenantID && gen == lastGen {
				target = lastTarget
			} else {
				s.mu.RLock()
				target = s.sessions[targetKey]
				gen = s.sessionGen.Load()
				s.mu.RUnlock()
				if target != nil && target.tenantID == sess.tenantID {
					lastDst = dst
					lastTarget = target
					lastGen = gen
				} else {
					target = nil
					lastTarget = nil
				}
			}
			if target == nil {
				s.CrossTenantDrops.Add(1)
				if sess.tenant != nil {
					sess.tenant.crossTenantDrops.Add(1)
				}
				qf.release()
				continue
			}
			now := s.now()
			if target.isExpired(now) {
				qf.release()
				lastTarget = nil
				s.disconnectIfSessionExpired(targetKey, target, now)
				continue
			}
			frameLen := uint64(len(qf.data))
			if sess.tenant != nil && !sess.tenant.allowBytes(now, int64(frameLen)) {
				qf.release()
				continue
			}
			// Compact small frames under queue pressure so a stalled client
			// does not pin a full pool slab per ACK. Charge the actual capacity.
			if qf.poolBuf != nil && len(qf.data) <= 256 && (len(target.sendCh) >= 32 || sess.tenant != nil && sess.tenant.maxBufferBytes.Load() > 0) {
				small := make([]byte, len(qf.data))
				copy(small, qf.data)
				qf.release()
				qf = queuedFrame{data: small}
			}
			// Owned frame slice; forwarding reuses it in place after decrementing TTL.
			protocol.WriteHeader(qf.data, protocol.PacketRelayForward, ttl-1)
			res := target.tryEnqueue(qf)
			if res == enqueueClosed {
				// Target session closed/replaced right before enqueue: refresh once
				// so the first frame after reconnect is delivered instead of dropped.
				s.mu.RLock()
				fresh := s.sessions[targetKey]
				gen = s.sessionGen.Load()
				s.mu.RUnlock()
				if fresh != nil && fresh != target && fresh.tenantID == sess.tenantID && !fresh.isExpired(now) {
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
				if sess.tenant != nil {
					sess.tenant.forwardedFrames.Add(1)
					sess.tenant.forwardedBytes.Add(frameLen)
				}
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
