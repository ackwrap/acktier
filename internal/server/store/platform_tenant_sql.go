package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ackwrap/acktier/pkg/types"
)

// sqlTenantBackend persists one tenant's FileStore snapshot to the multi-tenant SQL schema.
type sqlTenantBackend struct {
	ps       *PlatformStore
	tenantID string
}

func (b *sqlTenantBackend) load(st *FileStore) (bool, error) {
	ctx := context.Background()
	tx, err := b.ps.beginReadSnapshot(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	d := b.ps.dialect
	data := &st.data

	var nextID int64
	err = tx.QueryRowContext(ctx, d.Rebind("SELECT next_node_id FROM tenants WHERE id = ?"), b.tenantID).Scan(&nextID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrTenantNotFound
	}
	if err != nil {
		return false, err
	}
	data.NextNodeID = types.NodeID(nextID)

	var unsigned unsignedPolicyState
	unsignedLoaded := false
	settingRows, err := tx.QueryContext(ctx, d.Rebind("SELECT name, record FROM tenant_settings WHERE tenant_id = ?"), b.tenantID)
	if err != nil {
		return false, err
	}
	for settingRows.Next() {
		var name string
		var raw []byte
		if err := settingRows.Scan(&name, &raw); err != nil {
			_ = settingRows.Close()
			return false, err
		}
		switch name {
		case "snapshotVersion":
			if err := json.Unmarshal(raw, &data.backendVersion); err != nil || data.backendVersion == "" {
				_ = settingRows.Close()
				return false, errors.New("invalid tenant snapshot version")
			}
		case "owner":
			if err := json.Unmarshal(raw, &data.Owner); err != nil {
				_ = settingRows.Close()
				return false, errors.New("invalid tenant setting owner")
			}
		case "unsignedPolicy":
			if err := json.Unmarshal(raw, &unsigned); err != nil {
				_ = settingRows.Close()
				return false, errors.New("invalid tenant setting unsignedPolicy")
			}
			unsignedLoaded = true
		case "adminPassword":
			if err := json.Unmarshal(raw, &data.AdminPassword); err != nil {
				_ = settingRows.Close()
				return false, errors.New("invalid tenant setting adminPassword")
			}
		case "delegation":
			if err := json.Unmarshal(raw, &data.Delegation); err != nil {
				_ = settingRows.Close()
				return false, errors.New("invalid tenant setting delegation")
			}
		case "cfTunnel":
			if err := json.Unmarshal(raw, &data.CFTunnel); err != nil {
				_ = settingRows.Close()
				return false, errors.New("invalid tenant setting cfTunnel")
			}
		}
	}
	if err := settingRows.Err(); err != nil {
		_ = settingRows.Close()
		return false, err
	}
	_ = settingRows.Close()
	if unsignedLoaded {
		data.ACLPolicy, data.FilterRules, data.DNS = unsigned.ACLPolicy, unsigned.FilterRules, unsigned.DNS
	}

	if err := readTenantNodeRows(ctx, tx, d, b.tenantID, data); err != nil {
		return false, err
	}
	if data.PreAuthKeys, err = readTenantMap[storedAuthKey](ctx, tx, d, "tenant_pre_auth_keys", b.tenantID); err != nil {
		return false, err
	}
	if data.Drafts, err = readTenantMap[Draft](ctx, tx, d, "tenant_drafts", b.tenantID); err != nil {
		return false, err
	}
	if data.Inventory, err = readTenantMap[Inventory](ctx, tx, d, "tenant_inventory", b.tenantID); err != nil {
		return false, err
	}
	if err := readTenantRows(ctx, tx, d, "tenant_retired_keys",
		"SELECT id, NULL FROM tenant_retired_keys WHERE tenant_id = ?", b.tenantID,
		func(id string, _ []byte) error {
			data.RetiredKeys[id] = true
			return nil
		}); err != nil {
		return false, err
	}
	if err := readTenantRows(ctx, tx, d, "tenant_publications",
		"SELECT id, record FROM tenant_publications WHERE tenant_id = ? ORDER BY id ASC", b.tenantID,
		func(id string, raw []byte) error {
			var rec PublicationRecord
			if err := json.Unmarshal(raw, &rec); err != nil || id != versionID(rec.Version) {
				return errors.New("invalid publication record")
			}
			data.Publications = append(data.Publications, rec)
			return nil
		}); err != nil {
		return false, err
	}
	if err := readTenantRows(ctx, tx, d, "tenant_audit",
		"SELECT '', record FROM tenant_audit WHERE tenant_id = ? ORDER BY seq ASC", b.tenantID,
		func(_ string, raw []byte) error {
			var e AuditEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return errors.New("invalid audit record")
			}
			data.Audit = append(data.Audit, e)
			return nil
		}); err != nil {
		return false, err
	}
	if err := st.validatePersistentState(); err != nil {
		return false, err
	}
	return true, nil
}

func readTenantNodeRows(ctx context.Context, tx *sql.Tx, d Dialect, tenantID string, data *snapshot) error {
	rows, err := tx.QueryContext(ctx, d.Rebind("SELECT id, record FROM tenant_nodes WHERE tenant_id = ?"), tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		var node StoredNode
		if len(raw) == 0 || json.Unmarshal(raw, &node) != nil || uint64(id) != uint64(node.Node.ID) {
			return errors.New("read tenant_nodes: invalid stored node record")
		}
		data.Nodes[node.Node.ID] = node
	}
	return rows.Err()
}

func readTenantMap[T any](ctx context.Context, tx *sql.Tx, d Dialect, table, tenantID string) (map[string]T, error) {
	out := make(map[string]T)
	err := readTenantRows(ctx, tx, d, table, "SELECT id, record FROM "+table+" WHERE tenant_id = ?", tenantID,
		func(id string, raw []byte) error {
			var record T
			if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" || json.Unmarshal(raw, &record) != nil {
				return errors.New("invalid record")
			}
			out[id] = record
			return nil
		})
	return out, err
}

func readTenantRows(ctx context.Context, tx *sql.Tx, d Dialect, table, query, tenantID string, read func(string, []byte) error) error {
	rows, err := tx.QueryContext(ctx, d.Rebind(query), tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		if err := read(id, raw); err != nil {
			return fmt.Errorf("read %s: %w", table, err)
		}
	}
	return rows.Err()
}

func (b *sqlTenantBackend) save(data *snapshot, c stateChange) error {
	ctx := context.Background()
	d := b.ps.dialect
	tx, err := d.BeginWriteTx(ctx, b.ps.writeDB, b.tenantID)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := nextMonotonicTime(time.Time{}, time.Now())
	// Compare the snapshot used to decide the mutation, not just the value
	// seen after obtaining the SQL write lock. Upgrade older tenant snapshots
	// without a version marker on the first successful write.
	nextVersion := randomHex(16)
	nextRaw, _ := json.Marshal(nextVersion)
	var res sql.Result
	if data.backendVersion == "" {
		res, err = tx.ExecContext(ctx, d.Rebind(`INSERT INTO tenant_settings (tenant_id,name,record,revision)
			VALUES (?, 'snapshotVersion', ?, 1) ON CONFLICT(tenant_id,name) DO NOTHING`), b.tenantID, nextRaw)
	} else {
		prevRaw, _ := json.Marshal(data.backendVersion)
		res, err = tx.ExecContext(ctx, d.Rebind(`UPDATE tenant_settings SET record=?,revision=revision+1
			WHERE tenant_id=? AND name='snapshotVersion' AND record=?`), nextRaw, b.tenantID, prevRaw)
	}
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrTenantStateChanged
	}
	if c.addsActiveNode {
		var maxNodes int
		if err := tx.QueryRowContext(ctx, d.Rebind("SELECT max_nodes FROM tenants WHERE id = ?"), b.tenantID).Scan(&maxNodes); err != nil {
			return err
		}
		if err := data.checkNodeQuota(maxNodes); err != nil {
			return err
		}
	}
	if c.nextID && c.owner {
		q := d.Rebind("UPDATE tenants SET next_node_id = ?, network_id = ?, revision = revision + 1, updated_at = ? WHERE id = ?")
		if _, err := tx.ExecContext(ctx, q, int64(data.NextNodeID), ownerNetworkIDOf(data.Owner), d.EncodeTime(now), b.tenantID); err != nil {
			if d.IsUniqueViolation(err) {
				return ErrTenantExists
			}
			return err
		}
	} else if c.nextID {
		q := d.Rebind("UPDATE tenants SET next_node_id = ?, revision = revision + 1, updated_at = ? WHERE id = ?")
		if _, err := tx.ExecContext(ctx, q, int64(data.NextNodeID), d.EncodeTime(now), b.tenantID); err != nil {
			return err
		}
	} else if c.owner {
		q := d.Rebind("UPDATE tenants SET network_id = ?, revision = revision + 1, updated_at = ? WHERE id = ?")
		if _, err := tx.ExecContext(ctx, q, ownerNetworkIDOf(data.Owner), d.EncodeTime(now), b.tenantID); err != nil {
			if d.IsUniqueViolation(err) {
				return ErrTenantExists
			}
			return err
		}
	}

	for _, row := range []struct {
		write bool
		name  string
		value any
	}{
		{c.owner, "owner", data.Owner},
		{c.unsignedPolicy, "unsignedPolicy", unsignedPolicyOf(data)},
		{c.password, "adminPassword", data.AdminPassword},
		{c.delegation, "delegation", data.Delegation},
		{c.cfTunnel, "cfTunnel", data.CFTunnel},
	} {
		if !row.write {
			continue
		}
		raw, err := json.Marshal(row.value)
		if err != nil {
			return err
		}
		q := d.Rebind(`
INSERT INTO tenant_settings (tenant_id, name, record, revision) VALUES (?, ?, ?, 1)
ON CONFLICT(tenant_id, name) DO UPDATE SET record = excluded.record, revision = tenant_settings.revision + 1`)
		if _, err := tx.ExecContext(ctx, q, b.tenantID, row.name, raw); err != nil {
			return err
		}
	}

	if c.node != 0 {
		if node, ok := data.Nodes[c.node]; ok {
			if err := upsertTenantNode(ctx, tx, d, b.tenantID, node); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, d.Rebind("DELETE FROM tenant_nodes WHERE tenant_id = ? AND id = ?"), b.tenantID, int64(c.node)); err != nil {
				return err
			}
		}
	}
	for _, id := range c.completedInvites {
		if node, ok := data.Nodes[id]; ok {
			if err := upsertTenantNode(ctx, tx, d, b.tenantID, node); err != nil {
				return err
			}
		}
	}
	if c.key != "" {
		if pak, ok := data.PreAuthKeys[c.key]; ok {
			raw, err := json.Marshal(pak)
			if err != nil {
				return err
			}
			q := d.Rebind(`
INSERT INTO tenant_pre_auth_keys (tenant_id, id, key_hash, record) VALUES (?, ?, ?, ?)
ON CONFLICT(tenant_id, id) DO UPDATE SET key_hash = excluded.key_hash, record = excluded.record`)
			if _, err := tx.ExecContext(ctx, q, b.tenantID, c.key, pak.KeyHash, raw); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, d.Rebind("DELETE FROM tenant_pre_auth_keys WHERE tenant_id = ? AND id = ?"), b.tenantID, c.key); err != nil {
			return err
		}
	}
	if c.retiredKey != "" {
		q := d.Rebind("INSERT INTO tenant_retired_keys (tenant_id, id) VALUES (?, ?) ON CONFLICT(tenant_id, id) DO NOTHING")
		if _, err := tx.ExecContext(ctx, q, b.tenantID, c.retiredKey); err != nil {
			return err
		}
	}
	if c.draft != "" {
		if err := saveTenantRecord(ctx, tx, d, "tenant_drafts", b.tenantID, c.draft, data.Drafts); err != nil {
			return err
		}
	}
	if c.inventory != "" {
		if err := saveTenantRecord(ctx, tx, d, "tenant_inventory", b.tenantID, c.inventory, data.Inventory); err != nil {
			return err
		}
	}
	if c.publication != nil {
		raw, err := json.Marshal(c.publication)
		if err != nil {
			return err
		}
		q := d.Rebind(`
INSERT INTO tenant_publications (tenant_id, id, record) VALUES (?, ?, ?)
ON CONFLICT(tenant_id, id) DO UPDATE SET record = excluded.record`)
		if _, err := tx.ExecContext(ctx, q, b.tenantID, versionID(c.publication.Version), raw); err != nil {
			return err
		}
	}
	if c.prunedVersion != 0 {
		q := d.Rebind("DELETE FROM tenant_publications WHERE tenant_id = ? AND id <= ?")
		if _, err := tx.ExecContext(ctx, q, b.tenantID, versionID(c.prunedVersion)); err != nil {
			return err
		}
	}
	if len(c.audit) != 0 {
		insQ := d.Rebind("INSERT INTO tenant_audit (tenant_id, record) VALUES (?, ?)")
		for _, e := range c.audit {
			raw, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, insQ, b.tenantID, raw); err != nil {
				return err
			}
		}
		pruneQ := d.Rebind(`
DELETE FROM tenant_audit
WHERE tenant_id = ?
  AND seq <= COALESCE((
      SELECT seq FROM tenant_audit
      WHERE tenant_id = ?
      ORDER BY seq DESC
      LIMIT 1 OFFSET ?
  ), -1)`)
		if _, err := tx.ExecContext(ctx, pruneQ, b.tenantID, b.tenantID, maxAuditEntries); err != nil {
			return err
		}
	}

	kind := changeKind(c)
	if err := d.NotifyTenantChange(ctx, tx, b.tenantID, kind); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	data.backendVersion = nextVersion
	return nil
}

func (b *sqlTenantBackend) notify(kind string) { b.ps.notifySubscribers(b.tenantID, kind) }

func upsertTenantNode(ctx context.Context, tx *sql.Tx, d Dialect, tenantID string, record StoredNode) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	n := record.Node
	q := d.Rebind(`
INSERT INTO tenant_nodes (tenant_id, id, machine_key, node_key, name, name_lower, record)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(tenant_id, id) DO UPDATE SET
    machine_key = excluded.machine_key,
    node_key = excluded.node_key,
    name = excluded.name,
    name_lower = excluded.name_lower,
    record = excluded.record`)
	_, err = tx.ExecContext(ctx, q, tenantID, int64(n.ID), n.MachineKey.String(), n.NodeKey.String(), n.Name, strings.ToLower(n.Name), raw)
	return err
}

func saveTenantRecord[T any](ctx context.Context, tx *sql.Tx, d Dialect, table, tenantID, id string, records map[string]T) error {
	record, ok := records[id]
	if !ok {
		_, err := tx.ExecContext(ctx, d.Rebind("DELETE FROM "+table+" WHERE tenant_id = ? AND id = ?"), tenantID, id)
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	q := d.Rebind("INSERT INTO " + table + " (tenant_id, id, record) VALUES (?, ?, ?) ON CONFLICT(tenant_id, id) DO UPDATE SET record = excluded.record")
	_, err = tx.ExecContext(ctx, q, tenantID, id, raw)
	return err
}
