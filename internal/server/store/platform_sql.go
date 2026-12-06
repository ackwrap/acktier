package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/secfile"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func sqliteWALURI(path string, readOnly bool) string {
	uri := filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" && len(path) > 1 && path[1] == ':' {
		uri = "/" + uri
	}
	u := url.URL{Scheme: "file", Path: uri}
	q := url.Values{
		"_busy_timeout": {"5000"},
	}
	if readOnly {
		q.Set("mode", "ro")
		q["_pragma"] = []string{"journal_mode(WAL)", "foreign_keys(ON)", "query_only(ON)", "temp_store(MEMORY)"}
	} else {
		q.Set("mode", "rw")
		q.Set("_txlock", "immediate")
		q["_pragma"] = []string{"journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(ON)", "temp_store(MEMORY)"}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (ps *PlatformStore) openSQLitePlatform(ctx context.Context, cfg PlatformConfig) (err error) {
	if cfg.DSN == "" {
		return errors.New("a persistent SQLite database path is required")
	}
	path, err := filepath.Abs(cfg.DSN)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	fresh := os.IsNotExist(err)
	if err != nil && !fresh {
		return err
	}
	if !fresh && info.Size() == 0 {
		return fmt.Errorf("center database %s is empty; refusing to overwrite it", path)
	}
	if err := secfile.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if err := secfile.CheckPrivateFile(path + suffix); err != nil && !os.IsNotExist(err) {
			return err
		} else if fresh && err == nil {
			return fmt.Errorf("database %s is missing but its journal exists; recover the database before starting", path)
		}
	}
	if fresh {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if os.IsExist(err) {
			return ErrCenterInUse
		}
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if err := secfile.CheckPrivateFile(path); err != nil {
		return err
	}

	writeDB, err := sql.Open("sqlite", sqliteWALURI(path, false))
	if err != nil {
		return err
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	defer func() {
		if err != nil {
			_ = writeDB.Close()
		}
	}()

	ps.dialect = sqliteDialect{}
	ps.writeDB = writeDB
	ps.readDB = writeDB

	if err = ps.migrateSQLite(ctx, fresh); err != nil {
		return sqliteError(err)
	}

	readDB, err := sql.Open("sqlite", sqliteWALURI(path, true))
	if err != nil {
		return err
	}
	readConns := cfg.MaxOpenConns
	if readConns <= 0 {
		readConns = max(4, runtime.NumCPU())
	}
	readDB.SetMaxOpenConns(readConns)
	if cfg.MaxIdleConns > 0 {
		readDB.SetMaxIdleConns(cfg.MaxIdleConns)
	} else {
		readDB.SetMaxIdleConns(min(4, readConns))
	}
	if cfg.ConnMaxLifetime > 0 {
		readDB.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	}
	ps.readDB = readDB
	if err = ps.loadPlatformSettings(ctx); err != nil {
		_ = readDB.Close()
		return err
	}
	return nil
}

func (ps *PlatformStore) migrateSQLite(ctx context.Context, fresh bool) error {
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var appID int
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if !fresh && appID != sqliteApplicationID {
		return errors.New("not an AckTier center database")
	}

	hasMigrations, err := sqliteTableExists(ctx, tx, "schema_migrations")
	if err != nil {
		return err
	}
	hasLegacySettings, err := sqliteTableExists(ctx, tx, "settings")
	if err != nil {
		return err
	}

	ddl, err := ps.dialect.MigrationSQL(1)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("apply sqlite schema v1: %w", err)
	}

	var applied int
	if hasMigrations {
		_ = tx.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations WHERE version = 1").Scan(&applied)
	}
	if applied == 0 && hasLegacySettings {
		if err := migrateLegacySQLiteV0ToV1(ctx, tx, ps.dialect); err != nil {
			return fmt.Errorf("migrate legacy sqlite database: %w", err)
		}
	}
	now := nextMonotonicTime(time.Time{}, time.Now())
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?) ON CONFLICT(version) DO NOTHING",
		ps.dialect.EncodeTime(now),
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", sqliteApplicationID)); err != nil {
		return err
	}
	if err := ps.ensureDefaultTenantTx(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

func sqliteTableExists(ctx context.Context, tx *sql.Tx, name string) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", name).Scan(&count)
	return count > 0, err
}

func migrateLegacySQLiteV0ToV1(ctx context.Context, tx *sql.Tx, d Dialect) error {
	// Validate the entire legacy database before moving any data.
	legacy := newFileStore(DefaultTenantID, nil)
	if err := readSQLite(tx, legacy); err != nil {
		return err
	}

	now := nextMonotonicTime(time.Time{}, time.Now())
	netID := ownerNetworkIDOf(legacy.data.Owner)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO tenants (id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id, revision, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, 0, 0, ?, 1, ?, ?)
ON CONFLICT(id) DO UPDATE SET network_id=excluded.network_id, next_node_id=excluded.next_node_id, updated_at=excluded.updated_at`,
		DefaultTenantID, DefaultTenantID, "Default", netID, TenantStatusActive,
		int64(legacy.data.NextNodeID), d.EncodeTime(now), d.EncodeTime(now),
	); err != nil {
		return err
	}

	// Copy settings rows byte-for-byte into tenant_settings (excluding nextNodeId which lives on tenants).
	rows, err := tx.QueryContext(ctx, "SELECT name, record FROM settings")
	if err != nil {
		return err
	}
	type rawSetting struct {
		name string
		raw  []byte
	}
	var settings []rawSetting
	for rows.Next() {
		var s rawSetting
		if err := rows.Scan(&s.name, &s.raw); err != nil {
			_ = rows.Close()
			return err
		}
		settings = append(settings, s)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, s := range settings {
		if s.name == "nextNodeId" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO tenant_settings (tenant_id, name, record, revision) VALUES (?, ?, ?, 1) ON CONFLICT(tenant_id, name) DO UPDATE SET record=excluded.record",
			DefaultTenantID, s.name, s.raw,
		); err != nil {
			return err
		}
		if s.name == "cfTunnel" && legacy.data.CFTunnel != nil {
			if _, err := tx.ExecContext(ctx,
				"INSERT INTO platform_settings (name, record, revision) VALUES ('cfTunnel', ?, 1) ON CONFLICT(name) DO UPDATE SET record=excluded.record",
				s.raw,
			); err != nil {
				return err
			}
		}
	}

	// Copy nodes preserving exact JSON record bytes.
	nodeRows, err := tx.QueryContext(ctx, "SELECT id, machine_key, node_key, name, record FROM nodes")
	if err != nil {
		return err
	}
	type rawNode struct {
		id, mk, nk, name string
		raw              []byte
	}
	var nodes []rawNode
	for nodeRows.Next() {
		var n rawNode
		if err := nodeRows.Scan(&n.id, &n.mk, &n.nk, &n.name, &n.raw); err != nil {
			_ = nodeRows.Close()
			return err
		}
		nodes = append(nodes, n)
	}
	if err := nodeRows.Err(); err != nil {
		_ = nodeRows.Close()
		return err
	}
	_ = nodeRows.Close()

	for _, n := range nodes {
		idVal, err := strconv.ParseUint(n.id, 10, 64)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO tenant_nodes (tenant_id, id, machine_key, node_key, name, name_lower, record) VALUES (?, ?, ?, ?, ?, ?, ?)",
			DefaultTenantID, int64(idVal), n.mk, n.nk, n.name, strings.ToLower(n.name), n.raw,
		); err != nil {
			return err
		}
	}

	// Copy pre_auth_keys preserving exact JSON record bytes and extracting key_hash.
	keyRows, err := tx.QueryContext(ctx, "SELECT id, record FROM pre_auth_keys")
	if err != nil {
		return err
	}
	type rawKey struct {
		id  string
		raw []byte
	}
	var keys []rawKey
	for keyRows.Next() {
		var k rawKey
		if err := keyRows.Scan(&k.id, &k.raw); err != nil {
			_ = keyRows.Close()
			return err
		}
		keys = append(keys, k)
	}
	if err := keyRows.Err(); err != nil {
		_ = keyRows.Close()
		return err
	}
	_ = keyRows.Close()

	for _, k := range keys {
		var pak storedAuthKey
		if err := json.Unmarshal(k.raw, &pak); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO tenant_pre_auth_keys (tenant_id, id, key_hash, record) VALUES (?, ?, ?, ?)",
			DefaultTenantID, k.id, pak.KeyHash, k.raw,
		); err != nil {
			return err
		}
	}

	for _, stmt := range []string{
		"INSERT INTO tenant_retired_keys (tenant_id, id) SELECT 'default', id FROM retired_keys",
		"INSERT INTO tenant_drafts (tenant_id, id, record) SELECT 'default', id, record FROM drafts",
		"INSERT INTO tenant_inventory (tenant_id, id, record) SELECT 'default', id, record FROM inventory",
		"INSERT INTO tenant_publications (tenant_id, id, record) SELECT 'default', id, record FROM publications",
		"INSERT INTO tenant_audit (tenant_id, record) SELECT 'default', record FROM audit ORDER BY seq ASC",
		"DROP TABLE audit",
		"DROP TABLE publications",
		"DROP TABLE inventory",
		"DROP TABLE drafts",
		"DROP TABLE retired_keys",
		"DROP TABLE pre_auth_keys",
		"DROP TABLE nodes",
		"DROP TABLE settings",
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (ps *PlatformStore) openPostgresPlatform(ctx context.Context, cfg PlatformConfig) (err error) {
	if cfg.DSN == "" {
		return errors.New("a PostgreSQL DSN is required")
	}
	db, err := sql.Open("pgx", cfg.DSN)
	if err != nil {
		return err
	}
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = min(5, maxOpen)
	}
	lifetime := cfg.ConnMaxLifetime
	if lifetime <= 0 {
		lifetime = 30 * time.Minute
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(lifetime)
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()

	if err = db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect postgres: %w", err)
	}
	ps.dialect = postgresDialect{}
	ps.writeDB = db
	ps.readDB = db

	if err = ps.migratePostgres(ctx); err != nil {
		return err
	}
	if err = ps.loadPlatformSettings(ctx); err != nil {
		return err
	}
	ps.startPGNotifyLoop()
	return nil
}

func (ps *PlatformStore) migratePostgres(ctx context.Context) error {
	conn, err := ps.writeDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", pgAdvisoryLockKeySeed); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", pgAdvisoryLockKeySeed)
	}()

	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	ddl, err := ps.dialect.MigrationSQL(1)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("apply postgres schema v1: %w", err)
	}
	now := nextMonotonicTime(time.Time{}, time.Now())
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO schema_migrations (version, applied_at) VALUES (1, $1) ON CONFLICT (version) DO NOTHING",
		ps.dialect.EncodeTime(now),
	); err != nil {
		return err
	}
	if err := ps.ensureDefaultTenantTx(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (ps *PlatformStore) ensureDefaultTenantTx(ctx context.Context, tx *sql.Tx, now time.Time) error {
	q := ps.dialect.Rebind(`
INSERT INTO tenants (id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id, revision, created_at, updated_at)
VALUES (?, ?, ?, '', ?, 0, 0, 1, 1, ?, ?)
ON CONFLICT(id) DO NOTHING`)
	if _, err := tx.ExecContext(ctx, q, DefaultTenantID, DefaultTenantID, "Default", TenantStatusActive,
		ps.dialect.EncodeTime(now), ps.dialect.EncodeTime(now)); err != nil {
		return err
	}
	return ps.initTenantSettingsTx(ctx, tx, DefaultTenantID, emptySnapshot())
}

func (ps *PlatformStore) initTenantSettingsTx(ctx context.Context, tx *sql.Tx, tenantID string, data snapshot) error {
	q := ps.dialect.Rebind(`
INSERT INTO tenant_settings (tenant_id, name, record, revision)
VALUES (?, ?, ?, 1)
ON CONFLICT(tenant_id, name) DO NOTHING`)
	for _, row := range []struct {
		name  string
		value any
	}{
		{"snapshotVersion", randomHex(16)},
		{"owner", data.Owner},
		{"unsignedPolicy", unsignedPolicyOf(&data)},
		{"adminPassword", data.AdminPassword},
		{"delegation", data.Delegation},
		{"cfTunnel", data.CFTunnel},
	} {
		raw, err := json.Marshal(row.value)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, q, tenantID, row.name, raw); err != nil {
			return err
		}
	}
	return nil
}

func (ps *PlatformStore) loadPlatformSettings(ctx context.Context) error {
	rows, err := ps.readDB.QueryContext(ctx, "SELECT name, record FROM platform_settings")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var raw []byte
		if err := rows.Scan(&name, &raw); err != nil {
			return err
		}
		switch name {
		case "cfTunnel":
			var cfg CFTunnelConfig
			if err := json.Unmarshal(raw, &cfg); err != nil {
				return errors.New("invalid platform setting cfTunnel")
			}
			ps.cfTunnel = &cfg
		case "defaultTenant":
			var id string
			if err := json.Unmarshal(raw, &id); err == nil && id != "" {
				ps.defaultTenantID = id
			}
		}
	}
	return rows.Err()
}

func (ps *PlatformStore) sqlSavePlatformSetting(ctx context.Context, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := ps.dialect.Rebind(`
INSERT INTO platform_settings (name, record, revision) VALUES (?, ?, 1)
ON CONFLICT(name) DO UPDATE SET record = excluded.record, revision = platform_settings.revision + 1`)
	if _, err := tx.ExecContext(ctx, q, name, raw); err != nil {
		return err
	}
	return tx.Commit()
}

func (ps *PlatformStore) beginReadSnapshot(ctx context.Context) (*sql.Tx, error) {
	opts := &sql.TxOptions{ReadOnly: true}
	if ps.driver == "postgres" {
		opts.Isolation = sql.LevelRepeatableRead
	}
	return ps.readDB.BeginTx(ctx, opts)
}

func (ps *PlatformStore) sqlCreateTenant(ctx context.Context, rec TenantRecord) error {
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, rec.ID)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	q := ps.dialect.Rebind(`
INSERT INTO tenants (id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id, revision, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if _, err := tx.ExecContext(ctx, q,
		rec.ID, rec.Slug, rec.Name, rec.NetworkID, rec.Status,
		rec.MaxNodes, rec.MaxRelayMbps, int64(rec.NextNodeID), int64(rec.Revision),
		ps.dialect.EncodeTime(rec.CreatedAt), ps.dialect.EncodeTime(rec.UpdatedAt),
	); err != nil {
		if ps.dialect.IsUniqueViolation(err) {
			return ErrTenantExists
		}
		return err
	}
	if err := ps.initTenantSettingsTx(ctx, tx, rec.ID, emptySnapshot()); err != nil {
		return err
	}
	if err := ps.dialect.NotifyTenantChange(ctx, tx, rec.ID, "created"); err != nil {
		return err
	}
	return tx.Commit()
}

func scanTenantRow(scanner interface{ Scan(...any) error }) (TenantRecord, error) {
	var rec TenantRecord
	var nextID, rev int64
	var createdRaw, updatedRaw any
	err := scanner.Scan(
		&rec.ID, &rec.Slug, &rec.Name, &rec.NetworkID, &rec.Status,
		&rec.MaxNodes, &rec.MaxRelayMbps, &nextID, &rev, &createdRaw, &updatedRaw,
	)
	if err != nil {
		return TenantRecord{}, err
	}
	rec.NextNodeID = uint64(nextID)
	rec.Revision = uint64(rev)
	if rec.CreatedAt, err = scanTime(createdRaw); err != nil {
		return TenantRecord{}, err
	}
	if rec.UpdatedAt, err = scanTime(updatedRaw); err != nil {
		return TenantRecord{}, err
	}
	return rec, nil
}

func (ps *PlatformStore) sqlGetTenant(ctx context.Context, col, val string) (TenantRecord, error) {
	// col is strictly internal ("id", "slug", or "network_id").
	q := ps.dialect.Rebind(`
SELECT id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id, revision, created_at, updated_at
FROM tenants WHERE ` + col + ` = ?`)
	rec, err := scanTenantRow(ps.readDB.QueryRowContext(ctx, q, val))
	if errors.Is(err, sql.ErrNoRows) {
		return TenantRecord{}, ErrTenantNotFound
	}
	return rec, err
}

func (ps *PlatformStore) sqlListTenants(ctx context.Context) ([]TenantRecord, error) {
	rows, err := ps.readDB.QueryContext(ctx, `
SELECT id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id, revision, created_at, updated_at
FROM tenants ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TenantRecord
	for rows.Next() {
		rec, err := scanTenantRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (ps *PlatformStore) sqlUpdateTenant(ctx context.Context, id string, fn func(*TenantRecord) error) (TenantRecord, error) {
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, id)
	if err != nil {
		return TenantRecord{}, err
	}
	defer tx.Rollback()

	qSel := ps.dialect.Rebind(`
SELECT id, slug, name, network_id, status, max_nodes, max_relay_mbps, next_node_id, revision, created_at, updated_at
FROM tenants WHERE id = ?`)
	prev, err := scanTenantRow(tx.QueryRowContext(ctx, qSel, id))
	if errors.Is(err, sql.ErrNoRows) {
		return TenantRecord{}, ErrTenantNotFound
	}
	if err != nil {
		return TenantRecord{}, err
	}
	next := prev
	if err := fn(&next); err != nil {
		return TenantRecord{}, err
	}
	if err := validateUpdatedTenant(prev, &next); err != nil {
		return TenantRecord{}, err
	}
	next.Revision = prev.Revision + 1
	next.UpdatedAt = nextMonotonicTime(prev.UpdatedAt, time.Now())

	qUpd := ps.dialect.Rebind(`
UPDATE tenants
SET slug = ?, name = ?, status = ?, max_nodes = ?, max_relay_mbps = ?, revision = ?, updated_at = ?
WHERE id = ?`)
	if _, err := tx.ExecContext(ctx, qUpd,
		next.Slug, next.Name, next.Status, next.MaxNodes, next.MaxRelayMbps,
		int64(next.Revision), ps.dialect.EncodeTime(next.UpdatedAt), id,
	); err != nil {
		if ps.dialect.IsUniqueViolation(err) {
			return TenantRecord{}, ErrTenantExists
		}
		return TenantRecord{}, err
	}
	if err := ps.dialect.NotifyTenantChange(ctx, tx, id, "tenant"); err != nil {
		return TenantRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return TenantRecord{}, err
	}
	return next, nil
}

func (ps *PlatformStore) sqlDeleteTenant(ctx context.Context, id string) error {
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, id)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, ps.dialect.Rebind("SELECT count(*) FROM tenants WHERE id = ?"), id).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrTenantNotFound
	}
	var otherActive int
	if err := tx.QueryRowContext(ctx, ps.dialect.Rebind("SELECT count(*) FROM tenants WHERE id <> ? AND status = ?"), id, TenantStatusActive).Scan(&otherActive); err != nil {
		return err
	}
	if otherActive == 0 {
		return ErrCannotDeleteTenant
	}

	for _, table := range []string{
		"tenant_audit",
		"tenant_publications",
		"tenant_inventory",
		"tenant_drafts",
		"tenant_retired_keys",
		"tenant_pre_auth_keys",
		"tenant_nodes",
		"tenant_settings",
		"user_tenants",
	} {
		if _, err := tx.ExecContext(ctx, ps.dialect.Rebind("DELETE FROM "+table+" WHERE tenant_id = ?"), id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, ps.dialect.Rebind("DELETE FROM tenants WHERE id = ?"), id); err != nil {
		return err
	}
	if err := ps.dialect.NotifyTenantChange(ctx, tx, id, "deleted"); err != nil {
		return err
	}
	return tx.Commit()
}
