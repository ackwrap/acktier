package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ackwrap/acktier/internal/server/vault"
)

const (
	DefaultTenantID = "default"

	TenantStatusActive    = "active"
	TenantStatusSuspended = "suspended"

	RoleSuperAdmin  = "super_admin"
	RoleTenantAdmin = "tenant_admin"
)

var (
	ErrTenantNotFound     = errors.New("store: tenant not found")
	ErrTenantStateChanged = errors.New("store: tenant state changed; retry against the current snapshot")
	ErrTenantExists       = errors.New("store: tenant id, slug, or network id already exists")
	ErrInvalidTenantSlug  = errors.New("store: invalid tenant slug")
	ErrInvalidTenant      = errors.New("store: invalid tenant configuration")
	ErrTenantSuspended    = errors.New("store: tenant is suspended")
	ErrCannotDeleteTenant = errors.New("store: cannot delete default or last active tenant")
	ErrUserNotFound       = errors.New("store: user not found")
	ErrUserExists         = errors.New("store: username already exists")
	ErrInvalidRole        = errors.New("store: invalid user role")
	ErrUserAuth           = errors.New("store: invalid username or password")
	ErrUserDisabled       = errors.New("store: user account is disabled")
)

var reservedTenantSlugs = map[string]bool{
	"admin":      true,
	"system":     true,
	"api":        true,
	"relay":      true,
	"static":     true,
	"assets":     true,
	"well-known": true,
	"health":     true,
	"healthz":    true,
	"metrics":    true,
}

// PlatformConfig configures OpenPlatformStore.
// When Driver is empty it is auto-detected from DSN:
// "" -> "memory", "postgres://" / "postgresql://" -> "postgres", else "sqlite".
type PlatformConfig struct {
	Driver          string
	DSN             string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
}

// TenantRecord describes a tenant in the platform directory.
type TenantRecord struct {
	ID           string    `json:"id"`
	Slug         string    `json:"slug"`
	Name         string    `json:"name"`
	NetworkID    string    `json:"networkId,omitempty"`
	Status       string    `json:"status"`
	MaxNodes     int       `json:"maxNodes,omitempty"`
	MaxRelayMbps float64   `json:"maxRelayMbps,omitempty"`
	NextNodeID   uint64    `json:"nextNodeId,omitempty"`
	Revision     uint64    `json:"revision"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// CreateTenantRequest supplies parameters for creating a new tenant.
type CreateTenantRequest struct {
	ID           string  `json:"id,omitempty"`
	Slug         string  `json:"slug"`
	Name         string  `json:"name"`
	MaxNodes     int     `json:"maxNodes,omitempty"`
	MaxRelayMbps float64 `json:"maxRelayMbps,omitempty"`
}

// PlatformStore manages multi-tenant coordination storage, platform users/RBAC,
// platform-level settings, and cached per-tenant *FileStore instances.
//
// Lock ordering rule: never call methods on a *FileStore while holding ps.mu.
type PlatformStore struct {
	driver  string
	dsn     string
	dialect Dialect
	writeDB *sql.DB
	readDB  *sql.DB

	// Cold loads may run concurrently. An invalidation waits until any
	// in-flight snapshot has been installed before looking up its pointer.
	cacheLoads      sync.RWMutex
	mu              sync.RWMutex
	closed          bool
	defaultTenantID string
	tenants         map[string]*FileStore
	cfTunnel        *CFTunnelConfig

	// Pure in-memory state when driver == "memory".
	memTenants map[string]TenantRecord
	memUsers   map[string]storedUser

	// Change subscribers protected by a dedicated leaf lock.
	subMu      sync.RWMutex
	nextSubID  uint64
	subs       map[uint64]func(tenantID, kind string)
	listenStop context.CancelFunc
	listenDone chan struct{}
}

type storedUser struct {
	Record   UserRecord
	Password PasswordHash
}

func resolveDriver(cfg PlatformConfig) (string, error) {
	d := strings.ToLower(strings.TrimSpace(cfg.Driver))
	switch d {
	case "":
		dsn := strings.TrimSpace(cfg.DSN)
		if dsn == "" {
			return "memory", nil
		}
		lower := strings.ToLower(dsn)
		if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
			return "postgres", nil
		}
		return "sqlite", nil
	case "memory", "mem":
		return "memory", nil
	case "sqlite", "sqlite3":
		return "sqlite", nil
	case "postgres", "postgresql", "pg", "pgx":
		return "postgres", nil
	default:
		return "", fmt.Errorf("store: unsupported database driver %q", cfg.Driver)
	}
}

// OpenPlatformStore opens a multi-tenant platform store backed by memory,
// SQLite (WAL mode with automatic legacy v0->v1 upgrade), or PostgreSQL.
func OpenPlatformStore(ctx context.Context, cfg PlatformConfig) (*PlatformStore, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	driver, err := resolveDriver(cfg)
	if err != nil {
		return nil, err
	}
	ps := &PlatformStore{
		driver:          driver,
		dsn:             strings.TrimSpace(cfg.DSN),
		defaultTenantID: DefaultTenantID,
		tenants:         make(map[string]*FileStore),
		subs:            make(map[uint64]func(tenantID, kind string)),
	}
	switch driver {
	case "memory":
		now := nextMonotonicTime(time.Time{}, time.Now())
		ps.memTenants = map[string]TenantRecord{
			DefaultTenantID: {
				ID:         DefaultTenantID,
				Slug:       DefaultTenantID,
				Name:       "Default",
				Status:     TenantStatusActive,
				NextNodeID: 1,
				Revision:   1,
				CreatedAt:  now,
				UpdatedAt:  now,
			},
		}
		ps.memUsers = make(map[string]storedUser)
		ps.tenants[DefaultTenantID] = newFileStore(DefaultTenantID, &memTenantBackend{ps: ps, tenantID: DefaultTenantID})
		return ps, nil
	case "sqlite":
		if err := ps.openSQLitePlatform(ctx, cfg); err != nil {
			return nil, err
		}
		return ps, nil
	case "postgres":
		if err := ps.openPostgresPlatform(ctx, cfg); err != nil {
			return nil, err
		}
		return ps, nil
	default:
		return nil, fmt.Errorf("store: unsupported database driver %q", driver)
	}
}

// Driver returns the active storage driver ("memory", "sqlite", or "postgres").
func (ps *PlatformStore) Driver() string {
	return ps.driver
}

// Close shuts down background listeners and closes all database pools.
func (ps *PlatformStore) Close() error {
	ps.mu.Lock()
	if ps.closed {
		ps.mu.Unlock()
		return nil
	}
	ps.closed = true
	stop := ps.listenStop
	done := ps.listenDone
	writeDB := ps.writeDB
	readDB := ps.readDB
	ps.mu.Unlock()

	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
	var errs []error
	if readDB != nil && readDB != writeDB {
		errs = append(errs, readDB.Close())
	}
	if writeDB != nil {
		errs = append(errs, writeDB.Close())
	}
	return errors.Join(errs...)
}

// ValidateTenantSlug checks whether slug is valid for subdomain/URL routing.
func ValidateTenantSlug(slug string) bool {
	if len(slug) < 1 || len(slug) > 63 || reservedTenantSlugs[slug] {
		return false
	}
	for i := 0; i < len(slug); i++ {
		ch := slug[i]
		alnum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if !alnum && ch != '-' {
			return false
		}
		if (i == 0 || i == len(slug)-1) && !alnum {
			return false
		}
	}
	return true
}

func validateTenantStatus(status string) bool {
	return status == TenantStatusActive || status == TenantStatusSuspended
}

// CreateTenant registers a new isolated tenant.
func (ps *PlatformStore) CreateTenant(ctx context.Context, req CreateTenantRequest) (TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	slug := strings.TrimSpace(req.Slug)
	if !ValidateTenantSlug(slug) {
		return TenantRecord{}, ErrInvalidTenantSlug
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = slug
	}
	if req.MaxNodes < 0 || req.MaxRelayMbps < 0 {
		return TenantRecord{}, ErrInvalidTenant
	}
	id := strings.TrimSpace(req.ID)
	if id != "" {
		if !ValidateTenantSlug(id) || vault.ValidateTenantID(id) != nil {
			return TenantRecord{}, ErrInvalidTenantSlug
		}
	} else {
		id = "t-" + randomHex(6)
	}
	now := nextMonotonicTime(time.Time{}, time.Now())
	rec := TenantRecord{
		ID:           id,
		Slug:         slug,
		Name:         name,
		Status:       TenantStatusActive,
		MaxNodes:     req.MaxNodes,
		MaxRelayMbps: req.MaxRelayMbps,
		NextNodeID:   1,
		Revision:     1,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		for _, existing := range ps.memTenants {
			if existing.ID == rec.ID || existing.Slug == rec.Slug {
				ps.mu.Unlock()
				return TenantRecord{}, ErrTenantExists
			}
		}
		ps.memTenants[rec.ID] = rec
		ps.tenants[rec.ID] = newFileStore(rec.ID, &memTenantBackend{ps: ps, tenantID: rec.ID})
		ps.mu.Unlock()
		ps.notifySubscribers(rec.ID, "created")
		return rec, nil
	}
	if err := ps.sqlCreateTenant(ctx, rec); err != nil {
		return TenantRecord{}, err
	}
	ps.notifySubscribers(rec.ID, "created")
	return rec, nil
}

// GetTenant returns a tenant's metadata by ID.
func (ps *PlatformStore) GetTenant(ctx context.Context, id string) (TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return TenantRecord{}, ErrTenantNotFound
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		rec, ok := ps.memTenants[id]
		ps.mu.RUnlock()
		if !ok {
			return TenantRecord{}, ErrTenantNotFound
		}
		return rec, nil
	}
	return ps.sqlGetTenant(ctx, "id", id)
}

// ResolveTenantBySlug resolves a tenant by its unique URL/subdomain slug.
func (ps *PlatformStore) ResolveTenantBySlug(ctx context.Context, slug string) (TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	slug = strings.ToLower(strings.TrimSpace(slug))
	if slug == "" {
		return TenantRecord{}, ErrTenantNotFound
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		for _, rec := range ps.memTenants {
			if rec.Slug == slug {
				ps.mu.RUnlock()
				return rec, nil
			}
		}
		ps.mu.RUnlock()
		return TenantRecord{}, ErrTenantNotFound
	}
	return ps.sqlGetTenant(ctx, "slug", slug)
}

// ResolveTenantByNetworkID resolves a tenant by its owner Ed25519 NetworkID.
func (ps *PlatformStore) ResolveTenantByNetworkID(ctx context.Context, networkID string) (TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	networkID = strings.TrimSpace(networkID)
	if networkID == "" {
		return TenantRecord{}, ErrTenantNotFound
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		for _, rec := range ps.memTenants {
			if rec.NetworkID == networkID {
				ps.mu.RUnlock()
				return rec, nil
			}
		}
		ps.mu.RUnlock()
		return TenantRecord{}, ErrTenantNotFound
	}
	return ps.sqlGetTenant(ctx, "network_id", networkID)
}

// ResolveTenantByPairingHash finds the active tenant currently awaiting
// trusted-node pairing with the given SHA-256 pairing hash.
func (ps *PlatformStore) ResolveTenantByPairingHash(ctx context.Context, pairingHash string, now time.Time) (TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if pairingHash == "" {
		return TenantRecord{}, ErrTenantNotFound
	}
	tenants, err := ps.ListTenants(ctx)
	if err != nil {
		return TenantRecord{}, err
	}
	for _, rec := range tenants {
		if rec.Status != TenantStatusActive {
			continue
		}
		st, err := ps.Tenant(rec.ID)
		if err != nil {
			continue
		}
		if st.TrustedNodePairingAllowed(pairingHash, now) {
			return rec, nil
		}
	}
	return TenantRecord{}, ErrTenantNotFound
}

// ListTenants returns all tenants ordered by creation time then ID.
func (ps *PlatformStore) ListTenants(ctx context.Context) ([]TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		out := make([]TenantRecord, 0, len(ps.memTenants))
		for _, rec := range ps.memTenants {
			out = append(out, rec)
		}
		ps.mu.RUnlock()
		sortTenants(out)
		return out, nil
	}
	return ps.sqlListTenants(ctx)
}

func sortTenants(out []TenantRecord) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
}

// UpdateTenant atomically updates a tenant's mutable metadata (name, status,
// quotas) via fn and persists the change.
func (ps *PlatformStore) UpdateTenant(ctx context.Context, id string, fn func(*TenantRecord) error) (TenantRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		return ps.GetTenant(ctx, id)
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		prev, ok := ps.memTenants[id]
		if !ok {
			ps.mu.Unlock()
			return TenantRecord{}, ErrTenantNotFound
		}
		next := prev
		if err := fn(&next); err != nil {
			ps.mu.Unlock()
			return TenantRecord{}, err
		}
		if err := validateUpdatedTenant(prev, &next); err != nil {
			ps.mu.Unlock()
			return TenantRecord{}, err
		}
		for otherID, other := range ps.memTenants {
			if otherID != id && other.Slug == next.Slug {
				ps.mu.Unlock()
				return TenantRecord{}, ErrTenantExists
			}
		}
		next.Revision = prev.Revision + 1
		next.UpdatedAt = nextMonotonicTime(prev.UpdatedAt, time.Now())
		ps.memTenants[id] = next
		ps.mu.Unlock()
		ps.notifySubscribers(id, "tenant")
		return next, nil
	}
	updated, err := ps.sqlUpdateTenant(ctx, id, fn)
	if err != nil {
		return TenantRecord{}, err
	}
	ps.notifySubscribers(id, "tenant")
	return updated, nil
}

func validateUpdatedTenant(prev TenantRecord, next *TenantRecord) error {
	next.ID = prev.ID
	next.NetworkID = prev.NetworkID
	next.NextNodeID = prev.NextNodeID
	next.CreatedAt = prev.CreatedAt
	next.Slug = strings.ToLower(strings.TrimSpace(next.Slug))
	if next.Slug == "" {
		next.Slug = prev.Slug
	}
	if next.Slug != prev.Slug && !ValidateTenantSlug(next.Slug) {
		return ErrInvalidTenantSlug
	}
	next.Name = strings.TrimSpace(next.Name)
	if next.Name == "" || !validateTenantStatus(next.Status) || next.MaxNodes < 0 || next.MaxRelayMbps < 0 {
		return ErrInvalidTenant
	}
	return nil
}

// DeleteTenant deletes a non-default tenant and cascade-deletes all of its
// tenant-scoped data and user bindings.
func (ps *PlatformStore) DeleteTenant(ctx context.Context, id string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if id == "" {
		return ErrTenantNotFound
	}
	if id == DefaultTenantID || id == ps.DefaultTenantID() {
		return ErrCannotDeleteTenant
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		if _, ok := ps.memTenants[id]; !ok {
			ps.mu.Unlock()
			return ErrTenantNotFound
		}
		activeCount := 0
		for tid, t := range ps.memTenants {
			if tid != id && t.Status == TenantStatusActive {
				activeCount++
			}
		}
		if activeCount == 0 {
			ps.mu.Unlock()
			return ErrCannotDeleteTenant
		}
		delete(ps.memTenants, id)
		delete(ps.tenants, id)
		for uid, u := range ps.memUsers {
			u.Record.TenantIDs = slices.DeleteFunc(slices.Clone(u.Record.TenantIDs), func(tid string) bool {
				return tid == id
			})
			ps.memUsers[uid] = u
		}
		ps.mu.Unlock()
		ps.notifySubscribers(id, "deleted")
		return nil
	}
	if err := ps.sqlDeleteTenant(ctx, id); err != nil {
		return err
	}
	ps.cacheLoads.Lock()
	ps.mu.Lock()
	delete(ps.tenants, id)
	ps.mu.Unlock()
	ps.cacheLoads.Unlock()
	ps.notifySubscribers(id, "deleted")
	return nil
}

// Tenant returns the cached, lazily loaded tenant-scoped *FileStore for id.
func (ps *PlatformStore) Tenant(id string) (*FileStore, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, ErrTenantNotFound
	}
	ps.mu.RLock()
	st, ok := ps.tenants[id]
	ps.mu.RUnlock()
	if ok {
		return st, nil
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		if st, ok := ps.tenants[id]; ok {
			return st, nil
		}
		if _, exists := ps.memTenants[id]; !exists {
			return nil, ErrTenantNotFound
		}
		st = newFileStore(id, &memTenantBackend{ps: ps, tenantID: id})
		ps.tenants[id] = st
		return st, nil
	}
	// Verify tenant exists and load snapshot outside ps.mu so we never hold
	// ps.mu while performing DB I/O or touching a FileStore.
	ps.cacheLoads.RLock()
	defer ps.cacheLoads.RUnlock()
	if _, err := ps.sqlGetTenant(context.Background(), "id", id); err != nil {
		return nil, err
	}
	backend := &sqlTenantBackend{ps: ps, tenantID: id}
	loaded := newFileStore(id, backend)
	if _, err := backend.load(loaded); err != nil {
		return nil, err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if existing, ok := ps.tenants[id]; ok {
		return existing, nil
	}
	ps.tenants[id] = loaded
	return loaded, nil
}

// DefaultTenant returns the *FileStore for the platform's default tenant.
func (ps *PlatformStore) DefaultTenant() *FileStore {
	id := ps.DefaultTenantID()
	st, err := ps.Tenant(id)
	if err == nil {
		return st
	}
	return nil
}

// DefaultTenantID returns the configured default tenant ID (initially "default").
func (ps *PlatformStore) DefaultTenantID() string {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	if ps.defaultTenantID == "" {
		return DefaultTenantID
	}
	return ps.defaultTenantID
}

// SetDefaultTenantID changes the platform's default tenant ID.
func (ps *PlatformStore) SetDefaultTenantID(ctx context.Context, id string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := ps.GetTenant(ctx, id); err != nil {
		return err
	}
	if ps.driver != "memory" {
		if err := ps.sqlSavePlatformSetting(ctx, "defaultTenant", id); err != nil {
			return err
		}
	}
	ps.mu.Lock()
	ps.defaultTenantID = id
	ps.mu.Unlock()
	return nil
}

// CFTunnel returns the platform-level Cloudflare Tunnel configuration and
// whether it has been explicitly configured.
func (ps *PlatformStore) CFTunnel() (CFTunnelConfig, bool) {
	ps.mu.RLock()
	cfg := ps.cfTunnel
	ps.mu.RUnlock()
	if cfg == nil {
		return defaultCFTunnelConfig(), false
	}
	out := *cfg
	if out.Mode == "" {
		out.Mode = "off"
	}
	return out, true
}

// SaveCFTunnel persists the platform-level Cloudflare Tunnel configuration.
func (ps *PlatformStore) SaveCFTunnel(cfg CFTunnelConfig) error {
	clean, err := normalizeCFTunnelConfig(cfg)
	if err != nil {
		return err
	}
	ps.mu.Lock()
	var prevAt time.Time
	var prevRev uint64
	if ps.cfTunnel != nil {
		prevAt = ps.cfTunnel.UpdatedAt
		prevRev = ps.cfTunnel.Revision
	}
	clean.UpdatedAt = nextMonotonicTime(prevAt, time.Now())
	clean.Revision = prevRev + 1
	ps.mu.Unlock()

	if ps.driver != "memory" {
		if err := ps.sqlSavePlatformSetting(context.Background(), "cfTunnel", clean); err != nil {
			return err
		}
	}
	ps.mu.Lock()
	ps.cfTunnel = &clean
	ps.mu.Unlock()
	return nil
}

// SubscribeTenantChanges registers a callback invoked whenever a tenant's
// persisted state changes locally or via PostgreSQL LISTEN/NOTIFY.
func (ps *PlatformStore) SubscribeTenantChanges(fn func(tenantID, kind string)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}
	ps.subMu.Lock()
	ps.nextSubID++
	id := ps.nextSubID
	ps.subs[id] = fn
	ps.subMu.Unlock()
	return func() {
		ps.subMu.Lock()
		delete(ps.subs, id)
		ps.subMu.Unlock()
	}
}

func (ps *PlatformStore) notifySubscribers(tenantID, kind string) {
	ps.subMu.RLock()
	fns := make([]func(string, string), 0, len(ps.subs))
	for _, fn := range ps.subs {
		fns = append(fns, fn)
	}
	ps.subMu.RUnlock()
	for _, fn := range fns {
		fn(tenantID, kind)
	}
}

func changeKind(c stateChange) string {
	switch {
	case c.owner || c.publication != nil:
		return "owner"
	case c.registrationRefresh:
		return "registration-refresh"
	case c.registrationConnectivity != "":
		return c.registrationConnectivity
	case c.node != 0 || len(c.completedInvites) != 0 || c.retiredKey != "":
		return "node"
	case c.key != "":
		return "key"
	case c.draft != "":
		return "draft"
	case c.unsignedPolicy:
		return "policy"
	case c.delegation:
		return "delegation"
	case c.password:
		return "password"
	case c.cfTunnel:
		return "cftunnel"
	case c.inventory != "":
		return "inventory"
	case len(c.audit) != 0:
		return "audit"
	default:
		return "update"
	}
}

func ownerNetworkIDOf(o *storedOwner) string {
	if o == nil || o.Mode == OwnerManagedPending || o.Mode == OwnerTrustedWaiting {
		return ""
	}
	return o.Trust.NetworkID()
}

type memTenantBackend struct {
	ps       *PlatformStore
	tenantID string
}

func (m *memTenantBackend) save(data *snapshot, c stateChange) error {
	m.ps.mu.Lock()
	defer m.ps.mu.Unlock()
	st := m.ps.tenants[m.tenantID]
	if st == nil || st.backend != m {
		return ErrTenantNotFound
	}
	if !c.owner && !c.nextID && !c.addsActiveNode {
		return nil
	}
	rec := m.ps.memTenants[m.tenantID]
	if c.addsActiveNode {
		if err := data.checkNodeQuota(rec.MaxNodes); err != nil {
			return err
		}
	}
	if c.nextID {
		rec.NextNodeID = uint64(data.NextNodeID)
	}
	if c.owner {
		netID := ownerNetworkIDOf(data.Owner)
		for otherID, other := range m.ps.memTenants {
			if netID != "" && otherID != m.tenantID && other.NetworkID == netID {
				return ErrTenantExists
			}
		}
		rec.NetworkID = netID
	}
	rec.Revision++
	rec.UpdatedAt = nextMonotonicTime(rec.UpdatedAt, time.Now())
	m.ps.memTenants[m.tenantID] = rec
	return nil
}

func (m *memTenantBackend) notify(kind string) { m.ps.notifySubscribers(m.tenantID, kind) }

func (m *memTenantBackend) load(_ *FileStore) (bool, error) {
	return false, nil
}
