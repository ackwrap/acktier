-- AckTier multi-tenant schema v1 (PostgreSQL)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    network_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    max_nodes INT NOT NULL DEFAULT 0,
    max_relay_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    next_node_id BIGINT NOT NULL DEFAULT 1,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_network_id
    ON tenants(network_id) WHERE network_id <> '';

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    username_lower TEXT NOT NULL UNIQUE,
    password_hash_json BYTEA NOT NULL,
    role TEXT NOT NULL,
    password_gen BIGINT NOT NULL DEFAULT 1,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS user_tenants (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'tenant_admin',
    PRIMARY KEY (user_id, tenant_id)
);

CREATE TABLE IF NOT EXISTS platform_settings (
    name TEXT PRIMARY KEY,
    record BYTEA NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    record BYTEA NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS tenant_nodes (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id BIGINT NOT NULL,
    machine_key TEXT NOT NULL,
    node_key TEXT NOT NULL,
    name TEXT NOT NULL,
    name_lower TEXT NOT NULL,
    record BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, machine_key),
    UNIQUE (tenant_id, node_key),
    UNIQUE (tenant_id, name_lower)
);

CREATE TABLE IF NOT EXISTS tenant_pre_auth_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    record BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_pre_auth_keys_hash
    ON tenant_pre_auth_keys(tenant_id, key_hash);

CREATE TABLE IF NOT EXISTS tenant_retired_keys (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS tenant_drafts (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    record BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS tenant_inventory (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    record BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS tenant_publications (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    record BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS tenant_audit (
    seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    record BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tenant_audit_tenant_seq
    ON tenant_audit(tenant_id, seq DESC);
