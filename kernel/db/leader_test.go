package db

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type fakeBoolRow struct {
	val bool
	err error
}

type fakeAdvisoryConn struct {
	acquireResult  bool
	acquireErr     error
	events         []string
	lockKeySeen    int64
	unlockKeySeen  int64
	unlockCtxAlive bool
	unlockHasDL    bool
}

func (r fakeBoolRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if p, ok := dest[0].(*bool); ok {
		*p = r.val
	}
	return nil
}

func (c *fakeAdvisoryConn) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	c.events = append(c.events, "query:"+sql)
	if len(args) > 0 {
		if k, ok := args[0].(int64); ok {
			c.lockKeySeen = k
		}
	}
	return fakeBoolRow{val: c.acquireResult, err: c.acquireErr}
}

func (c *fakeAdvisoryConn) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	c.events = append(c.events, "exec:"+sql)
	c.unlockCtxAlive = ctx.Err() == nil
	_, c.unlockHasDL = ctx.Deadline()
	if len(args) > 0 {
		if k, ok := args[0].(int64); ok {
			c.unlockKeySeen = k
		}
	}
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func (c *fakeAdvisoryConn) Release() {
	c.events = append(c.events, "release")
}

func TestAdvisoryLockKeyDeterministicAndDistinct(t *testing.T) {
	t.Parallel()

	k1 := AdvisoryLockKey("metrics.queue_lag")
	k2 := AdvisoryLockKey("metrics.queue_lag")
	k3 := AdvisoryLockKey("metrics.other_poller")
	if k1 != k2 {
		t.Fatalf("AdvisoryLockKey not deterministic: %d != %d", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected distinct lock keys for different names, both = %d", k1)
	}
	// Verify FNV-1a 64-bit stability against known empty-string offset basis (0xcbf29ce484222325).
	const fnvOffsetBasis64 = -3750763034362895579
	if got := AdvisoryLockKey(""); got != fnvOffsetBasis64 {
		t.Fatalf("AdvisoryLockKey(\"\") = %d, want %d", got, fnvOffsetBasis64)
	}
}

func TestTryAdvisoryLockValidation(t *testing.T) {
	t.Parallel()

	if acq, err := TryAdvisoryLock(t.Context(), nil, "lock.a", func(context.Context) error { return nil }); acq || err == nil {
		t.Fatalf("nil pool = (%v, %v), want (false, error)", acq, err)
	}
	if acq, err := TryAdvisoryLock(t.Context(), &Pool{}, "  ", func(context.Context) error { return nil }); acq || err == nil {
		t.Fatalf("empty lockName = (%v, %v), want (false, error)", acq, err)
	}
	if acq, err := TryAdvisoryLock(t.Context(), &Pool{}, "lock.a", nil); acq || err == nil {
		t.Fatalf("nil fn = (%v, %v), want (false, error)", acq, err)
	}
}

func TestTryAdvisoryLockOnConnLifecycle(t *testing.T) {
	t.Parallel()

	t.Run("acquired_runs_fn_and_unlocks_before_release_even_when_ctx_canceled", func(t *testing.T) {
		t.Parallel()
		conn := &fakeAdvisoryConn{acquireResult: true}
		ctx, cancel := context.WithCancel(t.Context())
		ran := false

		acquired, err := tryAdvisoryLockOnConn(ctx, conn, "metrics.leader", nil, func(context.Context) error {
			ran = true
			conn.events = append(conn.events, "fn")
			cancel() // simulate shutdown cancellation mid-callback
			return nil
		})
		if err != nil || !acquired || !ran {
			t.Fatalf("got (acquired=%v, ran=%v, err=%v), want (true, true, nil)", acquired, ran, err)
		}
		wantKey := AdvisoryLockKey("metrics.leader")
		if conn.lockKeySeen != wantKey || conn.unlockKeySeen != wantKey {
			t.Fatalf("lock/unlock keys = (%d, %d), want %d", conn.lockKeySeen, conn.unlockKeySeen, wantKey)
		}
		if !conn.unlockCtxAlive || !conn.unlockHasDL {
			t.Fatalf("expected detached deadline context on unlock, got alive=%v hasDL=%v", conn.unlockCtxAlive, conn.unlockHasDL)
		}
		wantEvents := []string{"query:" + sqlTryAdvisoryLock, "fn", "exec:" + sqlAdvisoryUnlock, "release"}
		if !slices.Equal(conn.events, wantEvents) {
			t.Fatalf("event order = %v, want %v", conn.events, wantEvents)
		}
	})

	t.Run("not_acquired_skips_fn_and_unlock", func(t *testing.T) {
		t.Parallel()
		conn := &fakeAdvisoryConn{acquireResult: false}
		ran := false

		acquired, err := tryAdvisoryLockOnConn(t.Context(), conn, "metrics.leader", nil, func(context.Context) error {
			ran = true
			return nil
		})
		if err != nil || acquired || ran {
			t.Fatalf("got (acquired=%v, ran=%v, err=%v), want (false, false, nil)", acquired, ran, err)
		}
		wantEvents := []string{"query:" + sqlTryAdvisoryLock, "release"}
		if !slices.Equal(conn.events, wantEvents) {
			t.Fatalf("event order = %v, want %v", conn.events, wantEvents)
		}
	})

	t.Run("fn_error_still_unlocks_before_release", func(t *testing.T) {
		t.Parallel()
		conn := &fakeAdvisoryConn{acquireResult: true}
		boom := errors.New("poll failed")

		acquired, err := tryAdvisoryLockOnConn(t.Context(), conn, "metrics.leader", nil, func(context.Context) error {
			conn.events = append(conn.events, "fn")
			return boom
		})
		if !acquired || !errors.Is(err, boom) {
			t.Fatalf("got (acquired=%v, err=%v), want (true, boom)", acquired, err)
		}
		wantEvents := []string{"query:" + sqlTryAdvisoryLock, "fn", "exec:" + sqlAdvisoryUnlock, "release"}
		if !slices.Equal(conn.events, wantEvents) {
			t.Fatalf("event order = %v, want %v", conn.events, wantEvents)
		}
	})

	t.Run("fn_panic_still_unlocks_before_release", func(t *testing.T) {
		t.Parallel()
		conn := &fakeAdvisoryConn{acquireResult: true}
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_, _ = tryAdvisoryLockOnConn(t.Context(), conn, "metrics.leader", nil, func(context.Context) error {
				conn.events = append(conn.events, "fn")
				panic("poller crash")
			})
		}()
		if recovered != "poller crash" {
			t.Fatalf("recovered = %v, want poller crash", recovered)
		}
		wantEvents := []string{"query:" + sqlTryAdvisoryLock, "fn", "exec:" + sqlAdvisoryUnlock, "release"}
		if !slices.Equal(conn.events, wantEvents) {
			t.Fatalf("event order = %v, want %v", conn.events, wantEvents)
		}
	})

	t.Run("query_error_releases_without_unlock", func(t *testing.T) {
		t.Parallel()
		conn := &fakeAdvisoryConn{acquireErr: errors.New("conn broken")}
		acquired, err := tryAdvisoryLockOnConn(t.Context(), conn, "metrics.leader", nil, func(context.Context) error {
			t.Fatal("fn must not run when pg_try_advisory_lock errors")
			return nil
		})
		if acquired || err == nil {
			t.Fatalf("got (acquired=%v, err=%v), want (false, error)", acquired, err)
		}
		wantEvents := []string{"query:" + sqlTryAdvisoryLock, "release"}
		if !slices.Equal(conn.events, wantEvents) {
			t.Fatalf("event order = %v, want %v", conn.events, wantEvents)
		}
	})
}
