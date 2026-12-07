package db

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	advisoryUnlockTimeout = 5 * time.Second
	sqlTryAdvisoryLock    = "SELECT pg_try_advisory_lock($1)"
	sqlAdvisoryUnlock     = "SELECT pg_advisory_unlock($1)"
)

type advisoryLockConn interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Release()
}

// AdvisoryLockKey computes a deterministic 64-bit PostgreSQL advisory lock key from name using FNV-1a.
func AdvisoryLockKey(name string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(name))
	return int64(h.Sum64()) //nolint:gosec // G115: two's-complement bit reinterpretation of 64-bit FNV-1a hash into PostgreSQL bigint.
}

// TryAdvisoryLock attempts to acquire a session-scoped PostgreSQL advisory lock for lockName on a single
// pooled connection. If acquired, fn runs while the lock is held and the lock is always released via
// pg_advisory_unlock (with a detached 5s timeout) before returning the connection to the pool.
func TryAdvisoryLock(
	ctx context.Context,
	pool *Pool,
	lockName string,
	fn func(context.Context) error,
) (bool, error) {
	if strings.TrimSpace(lockName) == "" {
		return false, errors.New("db: advisory lock name must not be empty")
	}
	if fn == nil {
		return false, errors.New("db: advisory lock callback must not be nil")
	}
	if pool == nil || pool.pool == nil {
		return false, errors.New("db: pool must not be nil")
	}

	conn, err := pool.pool.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("db: acquire connection for advisory lock %q: %w", lockName, err)
	}
	return tryAdvisoryLockOnConn(ctx, conn, lockName, pool.logger, fn)
}

func tryAdvisoryLockOnConn(
	ctx context.Context,
	conn advisoryLockConn,
	lockName string,
	logger *slog.Logger,
	fn func(context.Context) error,
) (bool, error) {
	defer conn.Release()

	key := AdvisoryLockKey(lockName)
	var acquired bool
	if err := conn.QueryRow(ctx, sqlTryAdvisoryLock, key).Scan(&acquired); err != nil {
		return false, fmt.Errorf("db: try advisory lock %q: %w", lockName, err)
	}
	if !acquired {
		return false, nil
	}

	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), advisoryUnlockTimeout)
		defer cancel()
		if _, unlockErr := conn.Exec(unlockCtx, sqlAdvisoryUnlock, key); unlockErr != nil && logger != nil {
			logger.WarnContext(unlockCtx, "db_advisory_unlock_failed",
				slog.String("lock_name", lockName),
				slog.String("error", unlockErr.Error()),
			)
		}
	}()

	return true, fn(ctx)
}
