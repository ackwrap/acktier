package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/internal/server/vault"
)

const defaultCenterDB = "./data/center/server.sqlite"

// Don't let the generated credentials file replace a database, its journals,
// or the operator's password source.
func distinctStatePaths(db, credentials, passwordFile string) error {
	protected := []string{passwordFile}
	if db != "" {
		protected = append(protected, db, db+"-journal", db+"-wal", db+"-shm")
	}
	normalize := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			return p
		}
		if physical, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
			return filepath.Join(physical, filepath.Base(abs))
		}
		return abs
	}
	path := normalize(credentials)
	info, _ := os.Stat(path)
	for _, p := range protected {
		if p == "" {
			continue
		}
		other := normalize(p)
		otherInfo, _ := os.Stat(other)
		if strings.EqualFold(path, other) || (info != nil && otherInfo != nil && os.SameFile(info, otherInfo)) {
			return fmt.Errorf("credentials file must be separate from state and password sources: %s", credentials)
		}
	}
	return nil
}

func resolveStorageConfig(dbDriver, dbDSN, dataPath string) (store.PlatformConfig, error) {
	driver := strings.ToLower(strings.TrimSpace(dbDriver))
	dsn := strings.TrimSpace(dbDSN)
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("ACKTIER_DATABASE_URL"))
	}
	data := strings.TrimSpace(dataPath)

	switch driver {
	case "", "auto":
		lowerDSN := strings.ToLower(dsn)
		if strings.HasPrefix(lowerDSN, "postgres://") || strings.HasPrefix(lowerDSN, "postgresql://") {
			return store.PlatformConfig{Driver: "postgres", DSN: dsn}, nil
		}
		if data == "" {
			return store.PlatformConfig{Driver: "memory"}, nil
		}
		return store.PlatformConfig{Driver: "sqlite", DSN: data}, nil
	case "postgres", "postgresql", "pg", "pgx":
		if dsn == "" {
			return store.PlatformConfig{}, errors.New("-db-dsn or ACKTIER_DATABASE_URL is required when -db-driver=postgres")
		}
		return store.PlatformConfig{Driver: "postgres", DSN: dsn}, nil
	case "sqlite", "sqlite3":
		if data == "" && dsn == "" {
			return store.PlatformConfig{Driver: "memory"}, nil
		}
		target := data
		if target == "" {
			target = dsn
		}
		return store.PlatformConfig{Driver: "sqlite", DSN: target}, nil
	case "memory", "mem":
		return store.PlatformConfig{Driver: "memory"}, nil
	default:
		return store.PlatformConfig{}, fmt.Errorf("unsupported -db-driver %q (expected auto, sqlite, or postgres)", dbDriver)
	}
}

func defaultMasterKeyPath(dataPath, driver string) string {
	if driver == "memory" {
		return ""
	}
	if strings.TrimSpace(dataPath) != "" {
		return filepath.Join(filepath.Dir(dataPath), "master.key")
	}
	return filepath.Join(filepath.Dir(defaultCenterDB), "master.key")
}

func openMasterKeyVault(masterKeyFile, dataPath, driver string, explicitFile bool) (*vault.Vault, string, error) {
	if !explicitFile {
		if envKey := strings.TrimSpace(os.Getenv("ACKTIER_MASTER_KEY")); envKey != "" {
			raw, err := vault.ParseKeyEnv(envKey)
			if err != nil {
				return nil, "", fmt.Errorf("parse ACKTIER_MASTER_KEY: %w", err)
			}
			defer clear(raw)
			v, err := vault.New(raw)
			if err != nil {
				return nil, "", err
			}
			return v, "env:ACKTIER_MASTER_KEY", nil
		}
	}
	target := strings.TrimSpace(masterKeyFile)
	if target == "" {
		target = defaultMasterKeyPath(dataPath, driver)
	}
	v, err := vault.LoadOrCreateFile(target)
	if err != nil {
		return nil, "", err
	}
	if target == "" {
		return v, "ephemeral", nil
	}
	return v, target, nil
}

func syncBootstrapSuperAdmin(ctx context.Context, ps *store.PlatformStore, username, password string, forceUpdate bool) error {
	if ps == nil || password == "" {
		return nil
	}
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	existing, err := ps.GetUserByUsername(ctx, username)
	if err == nil {
		if forceUpdate {
			_, err = ps.SetUserPassword(ctx, existing.ID, password)
			return err
		}
		return nil
	}
	if !errors.Is(err, store.ErrUserNotFound) {
		return err
	}
	_, err = ps.CreateUser(ctx, username, password, store.RoleSuperAdmin, nil)
	if errors.Is(err, store.ErrUserExists) {
		return nil
	}
	return err
}
