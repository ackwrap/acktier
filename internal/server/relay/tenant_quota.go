package relay

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// DefaultTenantID is the tenant namespace assigned to legacy single-tenant
// callers when no multi-tenant authenticator is configured.
const DefaultTenantID = "default"

// sessionKey uniquely scopes a relay session to (tenantID, nodeKey) so two
// tenants may register identical public keys without colliding or kicking each
// other.
type sessionKey struct {
	tenantID string
	nodeKey  types.PublicKey
}

func normalizeTenantID(tenantID string) string {
	if tenantID == "" {
		return DefaultTenantID
	}
	return tenantID
}

// TenantAuthFunc authenticates a relay bind and resolves the tenant namespace
// that owns (nodeKey, token).
type TenantAuthFunc func(nodeKey types.PublicKey, token string) (tenantID string, ok bool)

// TenantAuthExpiryFunc evaluates whether nodeKey within tenantID is authorized
// to use the relay at now and returns its authorization expiry (zero means no
// expiry).
type TenantAuthExpiryFunc func(tenantID string, nodeKey types.PublicKey, now time.Time) (expiresAt time.Time, allowed bool)

// TenantSessionPolicyFunc re-evaluates whether an active relay session within
// tenantID remains authorized at now and returns its updated expiry.
type TenantSessionPolicyFunc func(tenantID string, nodeKey types.PublicKey, now time.Time) (expiresAt time.Time, allowed bool)

// TenantQuota defines per-tenant resource caps enforced by the relay server.
// Zero or negative values mean unlimited for that dimension.
type TenantQuota struct {
	MaxSessions    int
	MaxBufferBytes int64
	MaxBytesPerSec int64
}

// DefaultTenantQuota returns the default per-tenant relay quota (unlimited).
func DefaultTenantQuota() TenantQuota {
	return TenantQuota{}
}

// Stats summarizes relay session and forwarding counters for a tenant or the
// entire server.
type Stats struct {
	ActiveSessions     int
	ForwardedFrames    uint64
	ForwardedBytes     uint64
	CrossTenantDrops   uint64
	QuotaRejectedBinds uint64
	RateLimitDrops     uint64
	BufferQuotaDrops   uint64
}

type tenantState struct {
	id string

	activeSessions     atomic.Int64
	queuedBytes        atomic.Int64
	forwardedFrames    atomic.Uint64
	forwardedBytes     atomic.Uint64
	crossTenantDrops   atomic.Uint64
	quotaRejectedBinds atomic.Uint64
	rateLimitDrops     atomic.Uint64
	bufferQuotaDrops   atomic.Uint64

	quotaOverride  atomic.Bool
	maxSessions    atomic.Int64
	maxBufferBytes atomic.Int64
	maxBytesPerSec atomic.Int64

	rateMu     sync.Mutex
	rateTokens float64
	rateLast   time.Time
	rateInit   bool
}

func newTenantState(id string, q TenantQuota) *tenantState {
	ts := &tenantState{id: id}
	ts.applyQuota(q)
	return ts
}

func (ts *tenantState) applyQuota(q TenantQuota) {
	ts.maxSessions.Store(int64(q.MaxSessions))
	ts.maxBufferBytes.Store(q.MaxBufferBytes)
	ts.maxBytesPerSec.Store(q.MaxBytesPerSec)

	ts.rateMu.Lock()
	if q.MaxBytesPerSec > 0 {
		capBytes := float64(q.MaxBytesPerSec)
		if !ts.rateInit || ts.rateTokens > capBytes {
			ts.rateTokens = capBytes
		}
	} else {
		ts.rateTokens = 0
		ts.rateInit = false
		ts.rateLast = time.Time{}
	}
	ts.rateMu.Unlock()
}

func (ts *tenantState) currentQuota() TenantQuota {
	return TenantQuota{
		MaxSessions:    int(ts.maxSessions.Load()),
		MaxBufferBytes: ts.maxBufferBytes.Load(),
		MaxBytesPerSec: ts.maxBytesPerSec.Load(),
	}
}

func (ts *tenantState) reserveBuffer(size int64) bool {
	maxBuf := ts.maxBufferBytes.Load()
	next := ts.queuedBytes.Add(size)
	if maxBuf > 0 && next > maxBuf {
		ts.queuedBytes.Add(-size)
		ts.bufferQuotaDrops.Add(1)
		return false
	}
	return true
}

func (ts *tenantState) releaseBuffer(size int64) {
	ts.queuedBytes.Add(-size)
}

func (ts *tenantState) allowBytes(now time.Time, n int64) bool {
	limit := ts.maxBytesPerSec.Load()
	if limit <= 0 || n <= 0 {
		return true
	}
	rate := float64(limit)
	cost := float64(n)

	ts.rateMu.Lock()
	defer ts.rateMu.Unlock()

	if !ts.rateInit {
		ts.rateTokens = rate
		ts.rateLast = now
		ts.rateInit = true
	} else if elapsed := now.Sub(ts.rateLast).Seconds(); elapsed > 0 {
		ts.rateTokens += elapsed * rate
		if ts.rateTokens > rate {
			ts.rateTokens = rate
		}
		ts.rateLast = now
	}
	if ts.rateTokens < cost {
		ts.rateLimitDrops.Add(1)
		return false
	}
	ts.rateTokens -= cost
	return true
}

func (ts *tenantState) snapshotStats() Stats {
	return Stats{
		ActiveSessions:     int(ts.activeSessions.Load()),
		ForwardedFrames:    ts.forwardedFrames.Load(),
		ForwardedBytes:     ts.forwardedBytes.Load(),
		CrossTenantDrops:   ts.crossTenantDrops.Load(),
		QuotaRejectedBinds: ts.quotaRejectedBinds.Load(),
		RateLimitDrops:     ts.rateLimitDrops.Load(),
		BufferQuotaDrops:   ts.bufferQuotaDrops.Load(),
	}
}

// getOrCreateTenantLocked returns the tenantState for tenantID, creating it
// with the server's default quota if absent. Caller must hold s.mu.Lock().
func (s *Server) getOrCreateTenantLocked(tenantID string) *tenantState {
	tenantID = normalizeTenantID(tenantID)
	if s.tenants == nil {
		s.tenants = make(map[string]*tenantState)
	}
	ts, ok := s.tenants[tenantID]
	if !ok {
		ts = newTenantState(tenantID, s.defaultQuota)
		s.tenants[tenantID] = ts
	}
	return ts
}

// SetDefaultTenantQuota configures the fallback quota applied to all tenants
// that do not have an explicit per-tenant override set via SetTenantQuota.
func (s *Server) SetDefaultTenantQuota(q TenantQuota) {
	s.mu.Lock()
	s.defaultQuota = q
	for _, ts := range s.tenants {
		if !ts.quotaOverride.Load() {
			ts.applyQuota(q)
		}
	}
	s.mu.Unlock()
}

// SetTenantQuota configures an explicit resource quota for tenantID.
func (s *Server) SetTenantQuota(tenantID string, q TenantQuota) {
	tenantID = normalizeTenantID(tenantID)
	s.mu.Lock()
	ts := s.getOrCreateTenantLocked(tenantID)
	ts.quotaOverride.Store(true)
	ts.applyQuota(q)
	s.mu.Unlock()
}

// TenantQuota returns the effective quota currently applied to tenantID.
func (s *Server) TenantQuota(tenantID string) TenantQuota {
	tenantID = normalizeTenantID(tenantID)
	s.mu.RLock()
	ts := s.tenants[tenantID]
	def := s.defaultQuota
	s.mu.RUnlock()
	if ts == nil {
		return def
	}
	return ts.currentQuota()
}

// TenantStats returns a point-in-time snapshot of relay counters for tenantID.
func (s *Server) TenantStats(tenantID string) Stats {
	tenantID = normalizeTenantID(tenantID)
	s.mu.RLock()
	ts := s.tenants[tenantID]
	s.mu.RUnlock()
	if ts == nil {
		return Stats{}
	}
	return ts.snapshotStats()
}

// GlobalStats returns a point-in-time snapshot of aggregate relay counters
// across all tenants.
func (s *Server) GlobalStats() Stats {
	s.mu.RLock()
	active := len(s.sessions)
	var rejected, rateDrops, bufDrops uint64
	for _, ts := range s.tenants {
		rejected += ts.quotaRejectedBinds.Load()
		rateDrops += ts.rateLimitDrops.Load()
		bufDrops += ts.bufferQuotaDrops.Load()
	}
	s.mu.RUnlock()
	return Stats{
		ActiveSessions:     active,
		ForwardedFrames:    s.forwardedFrames.Load(),
		ForwardedBytes:     s.forwardedBytes.Load(),
		CrossTenantDrops:   s.CrossTenantDrops.Load(),
		QuotaRejectedBinds: rejected,
		RateLimitDrops:     rateDrops,
		BufferQuotaDrops:   bufDrops,
	}
}
