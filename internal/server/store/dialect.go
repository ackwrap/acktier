package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	pgNotifyChannel       = "acktier_tenant_evt"
	pgAdvisoryLockKeySeed = 1094929236 // "ACKT"
)

//go:embed migrations/sqlite/*.sql
var sqliteMigrationsFS embed.FS

//go:embed migrations/postgres/*.sql
var postgresMigrationsFS embed.FS

// Dialect encapsulates the thin SQL and transaction differences between
// SQLite and PostgreSQL so query logic is shared across both backends.
type Dialect interface {
	Name() string
	Rebind(query string) string
	BeginWriteTx(ctx context.Context, db *sql.DB, tenantID string) (*sql.Tx, error)
	IsUniqueViolation(err error) bool
	IsBusyOrRetryable(err error) bool
	EncodeTime(t time.Time) any
	NotifyTenantChange(ctx context.Context, tx *sql.Tx, tenantID, kind string) error
	MigrationSQL(version int) (string, error)
}

type sqliteDialect struct{}

func (sqliteDialect) Name() string { return "sqlite" }

func (sqliteDialect) Rebind(query string) string { return query }

func (sqliteDialect) BeginWriteTx(ctx context.Context, db *sql.DB, _ string) (*sql.Tx, error) {
	// writeDB is configured with _txlock=immediate and MaxOpenConns(1).
	return db.BeginTx(ctx, nil)
}

func (sqliteDialect) IsUniqueViolation(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	code := se.Code()
	return code == sqlite3.SQLITE_CONSTRAINT_UNIQUE ||
		code == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY ||
		(code&0xff == sqlite3.SQLITE_CONSTRAINT && strings.Contains(strings.ToUpper(se.Error()), "UNIQUE"))
}

func (sqliteDialect) IsBusyOrRetryable(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	low := se.Code() & 0xff
	return low == sqlite3.SQLITE_BUSY || low == sqlite3.SQLITE_LOCKED
}

func (sqliteDialect) EncodeTime(t time.Time) any {
	return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

func (sqliteDialect) NotifyTenantChange(_ context.Context, _ *sql.Tx, _, _ string) error {
	return nil
}

func (sqliteDialect) MigrationSQL(version int) (string, error) {
	name := fmt.Sprintf("migrations/sqlite/%03d_init.sql", version)
	raw, err := sqliteMigrationsFS.ReadFile(name)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

type postgresDialect struct{}

func (postgresDialect) Name() string { return "postgres" }

// Rebind converts positional '?' placeholders to PostgreSQL '$1', '$2', ...
// while leaving '?' inside single-quoted SQL string literals untouched.
func (postgresDialect) Rebind(query string) string {
	if !strings.ContainsRune(query, '?') {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	argNum := 1
	inSingleQuote := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			b.WriteByte(ch)
			if inSingleQuote && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteByte(query[i+1])
				i++
				continue
			}
			inSingleQuote = !inSingleQuote
			continue
		}
		if !inSingleQuote && ch == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(argNum))
			argNum++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// BeginWriteTx starts a READ COMMITTED transaction and acquires a per-tenant
// row lock on tenants(id) (or a per-tenant advisory xact lock if the row does
// not yet exist) so concurrent writes within one tenant serialize cleanly
// without blocking other tenants.
func (postgresDialect) BeginWriteTx(ctx context.Context, db *sql.DB, tenantID string) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	if tenantID != "" {
		var nextID int64
		err = tx.QueryRowContext(ctx, "SELECT next_node_id FROM tenants WHERE id = $1 FOR UPDATE", tenantID).Scan(&nextID)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, $2))", tenantID, pgAdvisoryLockKeySeed)
		}
		if err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	return tx, nil
}

func (postgresDialect) IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (postgresDialect) IsBusyOrRetryable(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "40001", "40P01", "55P03":
		return true
	default:
		return false
	}
}

func (postgresDialect) EncodeTime(t time.Time) any {
	return t.UTC().Truncate(time.Microsecond)
}

func (postgresDialect) NotifyTenantChange(ctx context.Context, tx *sql.Tx, tenantID, kind string) error {
	if tenantID == "" {
		return nil
	}
	payload := tenantID + ":" + kind
	_, err := tx.ExecContext(ctx, "SELECT pg_notify($1, $2)", pgNotifyChannel, payload)
	return err
}

func (postgresDialect) MigrationSQL(version int) (string, error) {
	name := fmt.Sprintf("migrations/postgres/%03d_init.sql", version)
	raw, err := postgresMigrationsFS.ReadFile(name)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func scanTime(v any) (time.Time, error) {
	switch tv := v.(type) {
	case time.Time:
		return tv.UTC().Truncate(time.Microsecond), nil
	case string:
		if tv == "" {
			return time.Time{}, nil
		}
		parsed, err := time.Parse(time.RFC3339Nano, tv)
		if err != nil {
			return time.Time{}, err
		}
		return parsed.UTC().Truncate(time.Microsecond), nil
	case []byte:
		return scanTime(string(tv))
	case nil:
		return time.Time{}, nil
	default:
		return time.Time{}, fmt.Errorf("unsupported timestamp scan type %T", v)
	}
}
