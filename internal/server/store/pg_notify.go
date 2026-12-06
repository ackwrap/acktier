package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (ps *PlatformStore) startPGNotifyLoop() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ps.mu.Lock()
	ps.listenStop = cancel
	ps.listenDone = done
	dsn := ps.dsn
	ps.mu.Unlock()

	go func() {
		defer close(done)
		backoff := 250 * time.Millisecond
		const maxBackoff = 10 * time.Second
		for {
			if ctx.Err() != nil {
				return
			}
			connected, err := ps.runPGListenOnce(ctx, dsn)
			if ctx.Err() != nil {
				return
			}
			if connected && err != nil {
				backoff = 250 * time.Millisecond
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}()
}

func (ps *PlatformStore) runPGListenOnce(ctx context.Context, dsn string) (bool, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return false, err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()

	if _, err := conn.Exec(ctx, "LISTEN "+pgNotifyChannel); err != nil {
		return false, err
	}
	// Changes committed before LISTEN or during a disconnect are not replayed.
	records, err := ps.ListTenants(ctx)
	if err != nil {
		return true, err
	}
	ids := make(map[string]struct{}, len(records))
	for _, rec := range records {
		ids[rec.ID] = struct{}{}
	}
	ps.cacheLoads.Lock()
	ps.mu.RLock()
	for id := range ps.tenants {
		ids[id] = struct{}{}
	}
	ps.mu.RUnlock()
	ps.cacheLoads.Unlock()
	for id := range ids {
		if err := ps.refreshCachedTenant(id, "resync"); err != nil {
			return true, err
		}
	}
	for {
		notification, err := conn.WaitForNotification(ctx)
		if err != nil {
			return true, err
		}
		if err := ps.handlePGNotification(notification.Payload); err != nil {
			return true, err
		}
	}
}

func parsePGNotifyPayload(payload string) (tenantID, kind string) {
	tenantID, kind, ok := strings.Cut(payload, ":")
	if !ok {
		return strings.TrimSpace(payload), "update"
	}
	return strings.TrimSpace(tenantID), strings.TrimSpace(kind)
}

func (ps *PlatformStore) handlePGNotification(payload string) error {
	tenantID, kind := parsePGNotifyPayload(payload)
	if tenantID == "" {
		return nil
	}
	return ps.refreshCachedTenant(tenantID, kind)
}

func (ps *PlatformStore) refreshCachedTenant(tenantID, kind string) error {
	ps.cacheLoads.Lock()
	ps.mu.RLock()
	st := ps.tenants[tenantID]
	ps.mu.RUnlock()
	ps.cacheLoads.Unlock()
	if st != nil {
		if err := st.Reload(); err != nil {
			if !errors.Is(err, ErrTenantNotFound) {
				return err
			}
			ps.mu.Lock()
			if ps.tenants[tenantID] == st {
				delete(ps.tenants, tenantID)
			}
			ps.mu.Unlock()
			kind = "deleted"
		}
	}
	ps.notifySubscribers(tenantID, kind)
	return nil
}
