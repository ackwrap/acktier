package presence

import (
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// DefaultTenantID is the canonical tenant identifier used when no explicit
// tenant ID is supplied (single-tenant compatibility mode).
const DefaultTenantID = "default"

const numShards = 32

// NodePresence holds ephemeral per-node runtime state that changes frequently
// on heartbeats and map-stream connect/disconnect events and therefore lives
// in memory rather than hitting the durable relational store.
type NodePresence struct {
	Online           bool
	LastSeen         time.Time
	Endpoints        []types.Endpoint
	Links            []types.PeerLink
	NAT              types.NATReport
	ControlMapPath   string
	ControlViaRelay  string
	TransportPorts   types.TransportPorts
	CanRelay         bool
	MeshSourceRoute  bool
	PreferredRelayID string
	UpdatedAt        time.Time
}

// Clone returns a deep copy of NodePresence so callers cannot mutate slices or
// maps held inside the store or race with concurrent readers.
func (p NodePresence) Clone() NodePresence {
	out := p
	out.Endpoints = cloneSlice(p.Endpoints)
	out.Links = cloneLinks(p.Links)
	out.TransportPorts = maps.Clone(p.TransportPorts)
	return out
}

func cloneSlice[T any](in []T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	copy(out, in)
	return out
}

func cloneLinks(in []types.PeerLink) []types.PeerLink {
	if in == nil {
		return nil
	}
	out := make([]types.PeerLink, len(in))
	for i, link := range in {
		link.Protos = cloneSlice(link.Protos)
		out[i] = link
	}
	return out
}

// NormalizeTenantID trims whitespace and maps an empty tenant ID to DefaultTenantID.
func NormalizeTenantID(tenantID string) string {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return DefaultTenantID
	}
	return tenantID
}

type presenceKey struct {
	tenantID string
	nodeKey  types.PublicKey
}

type shard struct {
	mu           sync.RWMutex
	entries      map[presenceKey]NodePresence
	tenantKeys   map[string]map[types.PublicKey]struct{}
	tenantOnline map[string]int
}

func (sh *shard) addTenantKeyLocked(tenantID string, key types.PublicKey) {
	keys := sh.tenantKeys[tenantID]
	if keys == nil {
		keys = make(map[types.PublicKey]struct{})
		sh.tenantKeys[tenantID] = keys
	}
	keys[key] = struct{}{}
}

func (sh *shard) removeTenantKeyLocked(tenantID string, key types.PublicKey) {
	keys := sh.tenantKeys[tenantID]
	if keys == nil {
		return
	}
	delete(keys, key)
	if len(keys) == 0 {
		delete(sh.tenantKeys, tenantID)
	}
}

func (sh *shard) decTenantOnlineLocked(tenantID string) {
	n := sh.tenantOnline[tenantID] - 1
	if n <= 0 {
		delete(sh.tenantOnline, tenantID)
		return
	}
	sh.tenantOnline[tenantID] = n
}

// Store is a sharded, concurrency-safe in-memory ephemeral presence store
// isolated by (tenantID, nodeKey).
type Store struct {
	shards      [numShards]shard
	totalOnline atomic.Int64
}

// New constructs an initialized sharded presence store.
func New() *Store {
	s := &Store{}
	for i := range s.shards {
		s.shards[i] = shard{
			entries:      make(map[presenceKey]NodePresence),
			tenantKeys:   make(map[string]map[types.PublicKey]struct{}),
			tenantOnline: make(map[string]int),
		}
	}
	return s
}

func (s *Store) shardFor(tenantID string, key types.PublicKey) *shard {
	return &s.shards[shardIndex(tenantID, key)]
}

// shardIndex computes an allocation-free 64-bit FNV-1a hash over
// (tenantID, key) and folds it onto [0, numShards).
func shardIndex(tenantID string, key types.PublicKey) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(tenantID); i++ {
		h ^= uint64(tenantID[i])
		h *= prime64
	}
	h ^= 0xff
	h *= prime64
	for _, b := range key {
		h ^= uint64(b)
		h *= prime64
	}
	return (h ^ (h >> 32)) & (numShards - 1)
}

func normalizeTime(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

// SetOnline marks a node online for tenantID and updates its stream path and
// relay hint. It returns true when online state or control path/relay changed.
func (s *Store) SetOnline(tenantID string, key types.PublicKey, now time.Time, controlPath, controlViaRelay string) (changed bool) {
	tid := NormalizeTenantID(tenantID)
	ts := normalizeTime(now)
	pk := presenceKey{tenantID: tid, nodeKey: key}
	sh := s.shardFor(tid, key)

	sh.mu.Lock()
	cur, existed := sh.entries[pk]
	wasOnline := cur.Online
	changed = !wasOnline || cur.ControlMapPath != controlPath || cur.ControlViaRelay != controlViaRelay

	cur.Online = true
	cur.LastSeen = ts
	cur.ControlMapPath = controlPath
	cur.ControlViaRelay = controlViaRelay
	cur.UpdatedAt = ts
	sh.entries[pk] = cur
	if !existed {
		sh.addTenantKeyLocked(tid, key)
	}
	if !wasOnline {
		sh.tenantOnline[tid]++
		s.totalOnline.Add(1)
	}
	sh.mu.Unlock()
	return changed
}

// SetOffline marks an existing node offline for tenantID and clears live stream
// routing hints. It returns true when the node transitioned from online or
// cleared active stream path state.
func (s *Store) SetOffline(tenantID string, key types.PublicKey, now time.Time) (changed bool) {
	tid := NormalizeTenantID(tenantID)
	ts := normalizeTime(now)
	pk := presenceKey{tenantID: tid, nodeKey: key}
	sh := s.shardFor(tid, key)

	sh.mu.Lock()
	cur, existed := sh.entries[pk]
	if !existed {
		sh.mu.Unlock()
		return false
	}
	wasOnline := cur.Online
	changed = wasOnline || cur.ControlMapPath != "" || cur.ControlViaRelay != ""
	if changed {
		cur.Online = false
		cur.ControlMapPath = ""
		cur.ControlViaRelay = ""
		cur.LastSeen = ts
		cur.UpdatedAt = ts
		sh.entries[pk] = cur
		if wasOnline {
			sh.decTenantOnlineLocked(tid)
			s.totalOnline.Add(-1)
		}
	}
	sh.mu.Unlock()
	return changed
}

// Update invokes fn under the entry's shard write lock against an isolated copy
// of the current presence state. When fn returns true, the mutated presence is
// deep-copied into the store (maintaining online counters) and a fresh deep
// copy is returned. When fn returns false, the store is left unmodified.
func (s *Store) Update(tenantID string, key types.PublicKey, fn func(p *NodePresence) bool) (snapshot NodePresence, changed bool) {
	tid := NormalizeTenantID(tenantID)
	pk := presenceKey{tenantID: tid, nodeKey: key}
	sh := s.shardFor(tid, key)

	sh.mu.Lock()
	cur, existed := sh.entries[pk]
	if fn == nil {
		snap := cur.Clone()
		sh.mu.Unlock()
		return snap, false
	}

	work := cur.Clone()
	if !fn(&work) {
		snap := cur.Clone()
		sh.mu.Unlock()
		return snap, false
	}

	if work.UpdatedAt.IsZero() || work.UpdatedAt.Equal(cur.UpdatedAt) {
		work.UpdatedAt = time.Now().UTC()
	}

	stored := work.Clone()
	sh.entries[pk] = stored
	if !existed {
		sh.addTenantKeyLocked(tid, key)
	}
	if !cur.Online && stored.Online {
		sh.tenantOnline[tid]++
		s.totalOnline.Add(1)
	} else if cur.Online && !stored.Online {
		sh.decTenantOnlineLocked(tid)
		s.totalOnline.Add(-1)
	}

	snap := stored.Clone()
	sh.mu.Unlock()
	return snap, true
}

// Get returns a deep-cloned copy of the node's presence state, if recorded.
func (s *Store) Get(tenantID string, key types.PublicKey) (NodePresence, bool) {
	tid := NormalizeTenantID(tenantID)
	pk := presenceKey{tenantID: tid, nodeKey: key}
	sh := s.shardFor(tid, key)

	sh.mu.RLock()
	cur, ok := sh.entries[pk]
	if !ok {
		sh.mu.RUnlock()
		return NodePresence{}, false
	}
	snap := cur.Clone()
	sh.mu.RUnlock()
	return snap, true
}

// ApplyToPeer overlays ephemeral presence onto a durable types.PeerNode copy.
// When no presence record exists for peer.NodeKey in tenantID, Online is set
// to false and live stream fields are cleared.
func (s *Store) ApplyToPeer(tenantID string, peer *types.PeerNode) {
	if peer == nil {
		return
	}
	p, ok := s.Get(tenantID, peer.NodeKey)
	applyToPeer(peer, p, ok)
}

// TenantSnapshot owns its copies of the presence records for one topology wave.
type TenantSnapshot map[types.PublicKey]NodePresence

func (snapshot TenantSnapshot) ApplyToPeer(peer *types.PeerNode) {
	p, ok := snapshot[peer.NodeKey]
	applyToPeer(peer, p, ok)
}

func applyToPeer(peer *types.PeerNode, p NodePresence, ok bool) {
	if !ok {
		peer.Online = false
		peer.ControlMapPath = ""
		peer.ControlViaRelay = ""
		return
	}
	peer.Online = p.Online
	if !p.LastSeen.IsZero() {
		peer.LastSeen = p.LastSeen
	}
	peer.Endpoints = p.Endpoints
	peer.Links = p.Links
	peer.NAT = p.NAT
	peer.ControlMapPath = p.ControlMapPath
	peer.ControlViaRelay = p.ControlViaRelay
	peer.TransportPorts = p.TransportPorts
	peer.CanRelay = p.CanRelay
	peer.MeshSourceRoute = p.MeshSourceRoute
	peer.PreferredRelayID = p.PreferredRelayID
}

// Delete removes a single node's presence record from tenantID.
func (s *Store) Delete(tenantID string, key types.PublicKey) {
	tid := NormalizeTenantID(tenantID)
	pk := presenceKey{tenantID: tid, nodeKey: key}
	sh := s.shardFor(tid, key)

	sh.mu.Lock()
	cur, ok := sh.entries[pk]
	if ok {
		delete(sh.entries, pk)
		sh.removeTenantKeyLocked(tid, key)
		if cur.Online {
			sh.decTenantOnlineLocked(tid)
			s.totalOnline.Add(-1)
		}
	}
	sh.mu.Unlock()
}

// DeleteTenant removes all presence entries belonging to tenantID across all shards.
func (s *Store) DeleteTenant(tenantID string) {
	tid := NormalizeTenantID(tenantID)
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		if keys := sh.tenantKeys[tid]; len(keys) > 0 {
			for k := range keys {
				delete(sh.entries, presenceKey{tenantID: tid, nodeKey: k})
			}
			delete(sh.tenantKeys, tid)
		}
		if removedOnline := sh.tenantOnline[tid]; removedOnline > 0 {
			delete(sh.tenantOnline, tid)
			s.totalOnline.Add(-int64(removedOnline))
		}
		sh.mu.Unlock()
	}
}

// OnlineCount returns the number of currently online nodes in tenantID.
func (s *Store) OnlineCount(tenantID string) int {
	tid := NormalizeTenantID(tenantID)
	total := 0
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		total += sh.tenantOnline[tid]
		sh.mu.RUnlock()
	}
	return total
}

// TotalOnline returns the total number of currently online nodes across all tenants.
func (s *Store) TotalOnline() int {
	return int(s.totalOnline.Load())
}

// SnapshotTenant returns a map of deep-cloned NodePresence entries for all
// tracked nodes in tenantID.
func (s *Store) SnapshotTenant(tenantID string) TenantSnapshot {
	tid := NormalizeTenantID(tenantID)
	out := make(map[types.PublicKey]NodePresence)
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		if keys := sh.tenantKeys[tid]; len(keys) > 0 {
			for k := range keys {
				if cur, ok := sh.entries[presenceKey{tenantID: tid, nodeKey: k}]; ok {
					out[k] = cur.Clone()
				}
			}
		}
		sh.mu.RUnlock()
	}
	return out
}
