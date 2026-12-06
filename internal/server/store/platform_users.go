package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// UserRecord represents a platform console user (super_admin or tenant_admin).
type UserRecord struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	TenantIDs   []string  `json:"tenantIds,omitempty"`
	PasswordGen uint64    `json:"passwordGen"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// UpdateUserRequest updates mutable fields on a platform user.
type UpdateUserRequest struct {
	Role      *string   `json:"role,omitempty"`
	TenantIDs *[]string `json:"tenantIds,omitempty"`
	Disabled  *bool     `json:"disabled,omitempty"`
}

func validUserRole(role string) bool {
	return role == RoleSuperAdmin || role == RoleTenantAdmin
}

func normalizeUsername(username string) (clean, lower string, err error) {
	clean = strings.TrimSpace(username)
	if clean == "" || !utf8.ValidString(clean) || utf8.RuneCountInString(clean) > 64 {
		return "", "", errors.New("store: invalid username")
	}
	return clean, strings.ToLower(clean), nil
}

func normalizeTenantIDList(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func cloneUserRecord(u UserRecord) UserRecord {
	u.TenantIDs = slices.Clone(u.TenantIDs)
	return u
}

// CreateUser creates a new platform user with an Argon2id hashed password.
func (ps *PlatformStore) CreateUser(ctx context.Context, username, password, role string, tenantIDs []string) (UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanUser, lowerUser, err := normalizeUsername(username)
	if err != nil {
		return UserRecord{}, err
	}
	if !validUserRole(role) {
		return UserRecord{}, ErrInvalidRole
	}
	if !validPassword(password) {
		return UserRecord{}, ErrWeakPassword
	}
	cleanTenants := normalizeTenantIDList(tenantIDs)
	now := nextMonotonicTime(time.Time{}, time.Now())
	hash := hashPassword(password)
	hash.UpdatedAt = now
	hash.Revision = 1

	rec := UserRecord{
		ID:          "usr_" + randomHex(8),
		Username:    cleanUser,
		Role:        role,
		TenantIDs:   cleanTenants,
		PasswordGen: 1,
		Disabled:    false,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		for _, u := range ps.memUsers {
			if strings.EqualFold(u.Record.Username, lowerUser) {
				return UserRecord{}, ErrUserExists
			}
		}
		for _, tid := range cleanTenants {
			if _, ok := ps.memTenants[tid]; !ok {
				return UserRecord{}, ErrTenantNotFound
			}
		}
		ps.memUsers[rec.ID] = storedUser{Record: cloneUserRecord(rec), Password: hash}
		return cloneUserRecord(rec), nil
	}
	return ps.sqlCreateUser(ctx, rec, lowerUser, hash)
}

// GetUser returns a user by ID.
func (ps *PlatformStore) GetUser(ctx context.Context, id string) (UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return UserRecord{}, ErrUserNotFound
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		u, ok := ps.memUsers[id]
		ps.mu.RUnlock()
		if !ok {
			return UserRecord{}, ErrUserNotFound
		}
		return cloneUserRecord(u.Record), nil
	}
	su, err := ps.sqlGetUser(ctx, "id", id)
	if err != nil {
		return UserRecord{}, err
	}
	return su.Record, nil
}

// GetUserByUsername returns a user by case-insensitive username.
func (ps *PlatformStore) GetUserByUsername(ctx context.Context, username string) (UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lower := strings.ToLower(strings.TrimSpace(username))
	if lower == "" {
		return UserRecord{}, ErrUserNotFound
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		defer ps.mu.RUnlock()
		for _, u := range ps.memUsers {
			if strings.ToLower(u.Record.Username) == lower {
				return cloneUserRecord(u.Record), nil
			}
		}
		return UserRecord{}, ErrUserNotFound
	}
	su, err := ps.sqlGetUser(ctx, "username_lower", lower)
	if err != nil {
		return UserRecord{}, err
	}
	return su.Record, nil
}

// ListUsers returns all users ordered by creation time then ID.
func (ps *PlatformStore) ListUsers(ctx context.Context) ([]UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ps.driver == "memory" {
		ps.mu.RLock()
		out := make([]UserRecord, 0, len(ps.memUsers))
		for _, u := range ps.memUsers {
			out = append(out, cloneUserRecord(u.Record))
		}
		ps.mu.RUnlock()
		sortUsers(out)
		return out, nil
	}
	return ps.sqlListUsers(ctx)
}

func sortUsers(out []UserRecord) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
}

// AuthenticateUser verifies username and password, returning ErrUserDisabled if
// the credentials match a disabled account or ErrUserAuth otherwise.
func (ps *PlatformStore) AuthenticateUser(ctx context.Context, username, password string) (UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(password) == 0 || len(password) > maxAdminPasswordLen {
		return UserRecord{}, ErrUserAuth
	}
	lower := strings.ToLower(strings.TrimSpace(username))
	if lower == "" {
		return UserRecord{}, ErrUserAuth
	}
	var su storedUser
	if ps.driver == "memory" {
		ps.mu.RLock()
		found := false
		for _, u := range ps.memUsers {
			if strings.ToLower(u.Record.Username) == lower {
				su = storedUser{Record: cloneUserRecord(u.Record), Password: u.Password}
				found = true
				break
			}
		}
		ps.mu.RUnlock()
		if !found {
			return UserRecord{}, ErrUserAuth
		}
	} else {
		var err error
		su, err = ps.sqlGetUser(ctx, "username_lower", lower)
		if errors.Is(err, ErrUserNotFound) {
			return UserRecord{}, ErrUserAuth
		}
		if err != nil {
			return UserRecord{}, err
		}
	}
	if !su.Password.matches(password) {
		return UserRecord{}, ErrUserAuth
	}
	if su.Record.Disabled {
		return UserRecord{}, ErrUserDisabled
	}
	return su.Record, nil
}

// UpdateUser updates role, bound tenant IDs, and/or disabled state.
func (ps *PlatformStore) UpdateUser(ctx context.Context, id string, req UpdateUserRequest) (UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Role != nil && !validUserRole(*req.Role) {
		return UserRecord{}, ErrInvalidRole
	}
	var cleanTenants []string
	if req.TenantIDs != nil {
		cleanTenants = normalizeTenantIDList(*req.TenantIDs)
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		su, ok := ps.memUsers[id]
		if !ok {
			return UserRecord{}, ErrUserNotFound
		}
		if req.TenantIDs != nil {
			for _, tid := range cleanTenants {
				if _, exists := ps.memTenants[tid]; !exists {
					return UserRecord{}, ErrTenantNotFound
				}
			}
			su.Record.TenantIDs = cleanTenants
		}
		if req.Role != nil {
			su.Record.Role = *req.Role
		}
		if req.Disabled != nil {
			su.Record.Disabled = *req.Disabled
		}
		su.Record.UpdatedAt = nextMonotonicTime(su.Record.UpdatedAt, time.Now())
		ps.memUsers[id] = su
		return cloneUserRecord(su.Record), nil
	}
	return ps.sqlUpdateUser(ctx, id, req, cleanTenants)
}

// SetUserPassword replaces the user's password hash and increments PasswordGen
// so all existing sessions for that user are immediately invalidated.
func (ps *PlatformStore) SetUserPassword(ctx context.Context, id, newPassword string) (UserRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !validPassword(newPassword) {
		return UserRecord{}, ErrWeakPassword
	}
	hash := hashPassword(newPassword)
	if ps.driver == "memory" {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		su, ok := ps.memUsers[id]
		if !ok {
			return UserRecord{}, ErrUserNotFound
		}
		now := nextMonotonicTime(su.Record.UpdatedAt, time.Now())
		hash.UpdatedAt = now
		hash.Revision = su.Password.Revision + 1
		su.Password = hash
		su.Record.PasswordGen++
		su.Record.UpdatedAt = now
		ps.memUsers[id] = su
		return cloneUserRecord(su.Record), nil
	}
	return ps.sqlSetUserPassword(ctx, id, hash)
}

// DeleteUser removes a platform user and its tenant bindings.
func (ps *PlatformStore) DeleteUser(ctx context.Context, id string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		if _, ok := ps.memUsers[id]; !ok {
			return ErrUserNotFound
		}
		delete(ps.memUsers, id)
		return nil
	}
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, ps.dialect.Rebind("DELETE FROM user_tenants WHERE user_id = ?"), id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, ps.dialect.Rebind("DELETE FROM users WHERE id = ?"), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrUserNotFound
	}
	return tx.Commit()
}

// EnsureBootstrapSuperAdmin idempotently creates an initial super_admin user
// from an existing legacy admin PasswordHash if no super_admin exists yet.
func (ps *PlatformStore) EnsureBootstrapSuperAdmin(ctx context.Context, username string, existingHash *PasswordHash) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if existingHash == nil {
		return nil
	}
	if !existingHash.valid() {
		return errors.New("store: invalid bootstrap admin password hash")
	}
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	cleanUser, lowerUser, err := normalizeUsername(username)
	if err != nil {
		return err
	}
	now := nextMonotonicTime(time.Time{}, time.Now())
	hashCopy := *existingHash
	hashCopy.Salt = slices.Clone(existingHash.Salt)
	hashCopy.Hash = slices.Clone(existingHash.Hash)
	rec := UserRecord{
		ID:          "usr_" + randomHex(8),
		Username:    cleanUser,
		Role:        RoleSuperAdmin,
		PasswordGen: 1,
		Disabled:    false,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if ps.driver == "memory" {
		ps.mu.Lock()
		defer ps.mu.Unlock()
		for _, u := range ps.memUsers {
			if u.Record.Role == RoleSuperAdmin || strings.ToLower(u.Record.Username) == lowerUser {
				return nil
			}
		}
		ps.memUsers[rec.ID] = storedUser{Record: rec, Password: hashCopy}
		return nil
	}
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count int
	qCheck := ps.dialect.Rebind("SELECT count(*) FROM users WHERE role = ? OR username_lower = ?")
	if err := tx.QueryRowContext(ctx, qCheck, RoleSuperAdmin, lowerUser).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	rawHash, err := json.Marshal(hashCopy)
	if err != nil {
		return err
	}
	qIns := ps.dialect.Rebind(`
INSERT INTO users (id, username, username_lower, password_hash_json, role, password_gen, disabled, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)`)
	if _, err := tx.ExecContext(ctx, qIns,
		rec.ID, rec.Username, lowerUser, rawHash, rec.Role, false,
		ps.dialect.EncodeTime(rec.CreatedAt), ps.dialect.EncodeTime(rec.UpdatedAt),
	); err != nil {
		if ps.dialect.IsUniqueViolation(err) {
			return nil
		}
		return err
	}
	return tx.Commit()
}

func (ps *PlatformStore) sqlCreateUser(ctx context.Context, rec UserRecord, lowerUser string, hash PasswordHash) (UserRecord, error) {
	rawHash, err := json.Marshal(hash)
	if err != nil {
		return UserRecord{}, err
	}
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return UserRecord{}, err
	}
	defer tx.Rollback()

	for _, tid := range rec.TenantIDs {
		var exists int
		if err := tx.QueryRowContext(ctx, ps.dialect.Rebind("SELECT count(*) FROM tenants WHERE id = ?"), tid).Scan(&exists); err != nil {
			return UserRecord{}, err
		}
		if exists == 0 {
			return UserRecord{}, ErrTenantNotFound
		}
	}
	qIns := ps.dialect.Rebind(`
INSERT INTO users (id, username, username_lower, password_hash_json, role, password_gen, disabled, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if _, err := tx.ExecContext(ctx, qIns,
		rec.ID, rec.Username, lowerUser, rawHash, rec.Role, int64(rec.PasswordGen), rec.Disabled,
		ps.dialect.EncodeTime(rec.CreatedAt), ps.dialect.EncodeTime(rec.UpdatedAt),
	); err != nil {
		if ps.dialect.IsUniqueViolation(err) {
			return UserRecord{}, ErrUserExists
		}
		return UserRecord{}, err
	}
	if err := ps.sqlReplaceUserTenantsTx(ctx, tx, rec.ID, rec.Role, rec.TenantIDs); err != nil {
		return UserRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return UserRecord{}, err
	}
	return cloneUserRecord(rec), nil
}

func (ps *PlatformStore) sqlReplaceUserTenantsTx(ctx context.Context, tx *sql.Tx, userID, role string, tenantIDs []string) error {
	if _, err := tx.ExecContext(ctx, ps.dialect.Rebind("DELETE FROM user_tenants WHERE user_id = ?"), userID); err != nil {
		return err
	}
	if len(tenantIDs) == 0 {
		return nil
	}
	q := ps.dialect.Rebind("INSERT INTO user_tenants (user_id, tenant_id, role) VALUES (?, ?, ?)")
	for _, tid := range tenantIDs {
		if _, err := tx.ExecContext(ctx, q, userID, tid, role); err != nil {
			return err
		}
	}
	return nil
}

func scanUserRow(scanner interface{ Scan(...any) error }) (storedUser, error) {
	var su storedUser
	var rawHash []byte
	var gen int64
	var createdRaw, updatedRaw any
	err := scanner.Scan(
		&su.Record.ID, &su.Record.Username, &rawHash, &su.Record.Role,
		&gen, &su.Record.Disabled, &createdRaw, &updatedRaw,
	)
	if err != nil {
		return storedUser{}, err
	}
	if err := json.Unmarshal(rawHash, &su.Password); err != nil {
		return storedUser{}, errors.New("store: invalid stored user password hash")
	}
	su.Record.PasswordGen = uint64(gen)
	if su.Record.CreatedAt, err = scanTime(createdRaw); err != nil {
		return storedUser{}, err
	}
	if su.Record.UpdatedAt, err = scanTime(updatedRaw); err != nil {
		return storedUser{}, err
	}
	return su, nil
}

func (ps *PlatformStore) sqlGetUser(ctx context.Context, col, val string) (storedUser, error) {
	tx, err := ps.beginReadSnapshot(ctx)
	if err != nil {
		return storedUser{}, err
	}
	defer tx.Rollback()
	q := ps.dialect.Rebind(`
SELECT id, username, password_hash_json, role, password_gen, disabled, created_at, updated_at
FROM users WHERE ` + col + ` = ?`)
	su, err := scanUserRow(tx.QueryRowContext(ctx, q, val))
	if errors.Is(err, sql.ErrNoRows) {
		return storedUser{}, ErrUserNotFound
	}
	if err != nil {
		return storedUser{}, err
	}
	su.Record.TenantIDs, err = ps.sqlLoadUserTenants(ctx, tx, su.Record.ID)
	if err != nil {
		return storedUser{}, err
	}
	return su, nil
}

func (ps *PlatformStore) sqlLoadUserTenants(ctx context.Context, qer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, userID string) ([]string, error) {
	rows, err := qer.QueryContext(ctx, ps.dialect.Rebind("SELECT tenant_id FROM user_tenants WHERE user_id = ? ORDER BY tenant_id ASC"), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var tid string
		if err := rows.Scan(&tid); err != nil {
			return nil, err
		}
		ids = append(ids, tid)
	}
	return ids, rows.Err()
}

func (ps *PlatformStore) sqlListUsers(ctx context.Context) ([]UserRecord, error) {
	tx, err := ps.beginReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `
SELECT id, username, password_hash_json, role, password_gen, disabled, created_at, updated_at
FROM users ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []UserRecord
	byID := make(map[string]int)
	for rows.Next() {
		su, err := scanUserRow(rows)
		if err != nil {
			return nil, err
		}
		byID[su.Record.ID] = len(users)
		users = append(users, su.Record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	bindRows, err := tx.QueryContext(ctx, "SELECT user_id, tenant_id FROM user_tenants ORDER BY user_id ASC, tenant_id ASC")
	if err != nil {
		return nil, err
	}
	defer bindRows.Close()
	for bindRows.Next() {
		var uid, tid string
		if err := bindRows.Scan(&uid, &tid); err != nil {
			return nil, err
		}
		if idx, ok := byID[uid]; ok {
			users[idx].TenantIDs = append(users[idx].TenantIDs, tid)
		}
	}
	return users, bindRows.Err()
}

func (ps *PlatformStore) sqlUpdateUser(ctx context.Context, id string, req UpdateUserRequest, cleanTenants []string) (UserRecord, error) {
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return UserRecord{}, err
	}
	defer tx.Rollback()

	su, err := ps.readUserForUpdate(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		return UserRecord{}, err
	}
	if req.Role != nil {
		su.Record.Role = *req.Role
	}
	if req.Disabled != nil {
		su.Record.Disabled = *req.Disabled
	}
	if req.TenantIDs != nil {
		for _, tid := range cleanTenants {
			var exists int
			if err := tx.QueryRowContext(ctx, ps.dialect.Rebind("SELECT count(*) FROM tenants WHERE id = ?"), tid).Scan(&exists); err != nil {
				return UserRecord{}, err
			}
			if exists == 0 {
				return UserRecord{}, ErrTenantNotFound
			}
		}
		su.Record.TenantIDs = cleanTenants
	} else {
		su.Record.TenantIDs, err = ps.sqlLoadUserTenants(ctx, tx, id)
		if err != nil {
			return UserRecord{}, err
		}
	}
	su.Record.UpdatedAt = nextMonotonicTime(su.Record.UpdatedAt, time.Now())

	qUpd := ps.dialect.Rebind("UPDATE users SET role = ?, disabled = ?, updated_at = ? WHERE id = ?")
	if _, err := tx.ExecContext(ctx, qUpd, su.Record.Role, su.Record.Disabled, ps.dialect.EncodeTime(su.Record.UpdatedAt), id); err != nil {
		return UserRecord{}, err
	}
	if req.TenantIDs != nil || req.Role != nil {
		if err := ps.sqlReplaceUserTenantsTx(ctx, tx, id, su.Record.Role, su.Record.TenantIDs); err != nil {
			return UserRecord{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return UserRecord{}, err
	}
	return cloneUserRecord(su.Record), nil
}

func (ps *PlatformStore) sqlSetUserPassword(ctx context.Context, id string, hash PasswordHash) (UserRecord, error) {
	tx, err := ps.dialect.BeginWriteTx(ctx, ps.writeDB, "")
	if err != nil {
		return UserRecord{}, err
	}
	defer tx.Rollback()

	su, err := ps.readUserForUpdate(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		return UserRecord{}, err
	}
	su.Record.TenantIDs, err = ps.sqlLoadUserTenants(ctx, tx, id)
	if err != nil {
		return UserRecord{}, err
	}
	now := nextMonotonicTime(su.Record.UpdatedAt, time.Now())
	hash.UpdatedAt = now
	hash.Revision = su.Password.Revision + 1
	rawHash, err := json.Marshal(hash)
	if err != nil {
		return UserRecord{}, err
	}
	su.Record.PasswordGen++
	su.Record.UpdatedAt = now

	qUpd := ps.dialect.Rebind("UPDATE users SET password_hash_json = ?, password_gen = ?, updated_at = ? WHERE id = ?")
	if _, err := tx.ExecContext(ctx, qUpd, rawHash, int64(su.Record.PasswordGen), ps.dialect.EncodeTime(now), id); err != nil {
		return UserRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return UserRecord{}, err
	}
	return cloneUserRecord(su.Record), nil
}

func (ps *PlatformStore) readUserForUpdate(ctx context.Context, tx *sql.Tx, id string) (storedUser, error) {
	query := `SELECT id, username, password_hash_json, role, password_gen, disabled, created_at, updated_at
		FROM users WHERE id = ?`
	if ps.driver == "postgres" {
		query += " FOR UPDATE"
	}
	return scanUserRow(tx.QueryRowContext(ctx, ps.dialect.Rebind(query), id))
}
