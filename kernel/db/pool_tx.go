package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"
	"uuid"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/db/raw"
)

const (
	baseRetryBackoff    = 10 * time.Millisecond
	maxRetryBackoff     = 250 * time.Millisecond
	maxRetryBackoffShft = 6

	attrTenantID            = "tenant.id"
	attrActorID             = "actor.id"
	attrSQLState            = "sql_state"
	attrOutcome             = "outcome"
	outcomeRetried          = "retried"
	outcomeExhausted        = "exhausted"
	gucGlobalTxOn           = "on"
	setLocalRoleSystemROSQL = "SET LOCAL ROLE role_system_ro"
	readActorScopeSQL       = "SELECT current_setting('app.actor_id', true)"
	setActorScopeSQL        = "SELECT set_config('app.actor_id', $1, true)"
)

type (
	inTxCtxKey   struct{}
	scopedTxSpec struct {
		spanName   string
		spanAttrs  []attribute.KeyValue
		preErr     error
		accessMode pgx.TxAccessMode
		opts       *TxOptions
		teamID     string
		globalTx   string
		actorID    string
		setupLabel string
		roleSQL    string
		roleLabel  string
	}
)

// WithTeamScope sets transaction-local RLS context on an existing global transaction, clears
// app.global_tx, app.actor_id, and the originating pool's ExtraResetGUCs for the nested scope, and
// restores every prior GUC value in a defer on return.
// On error the caller must still abort the outer transaction so no partial team write commits.
func WithTeamScope(ctx context.Context, tx GlobalTx, teamID uuid.UUID, fn func(context.Context, Tx) error) error {
	if teamID == uuid.Nil() {
		return ErrInvalidTeamID
	}
	pgxTx, scope, isFake := raw.UnwrapScopedReaderTx(tx)
	if isFake {
		return fn(ctx, raw.NewFakeTx())
	}
	snap := resolveScopeSnapshot(scope)
	return withTeamScope(ctx, pgxTx, snap, teamID, func(scCtx context.Context, inner pgx.Tx) error {
		return fn(scCtx, raw.NewTxWithScope(inner, snap))
	})
}

// WithTeamReadScope temporarily switches transaction-local RLS context on an active Tx or GlobalTx,
// clears app.global_tx, app.actor_id, and the originating pool's ExtraResetGUCs for the nested scope,
// passes a compile-time read-only Reader to fn, and restores every prior GUC value in a defer on return.
// On database error the caller must still abort the outer transaction.
func WithTeamReadScope(ctx context.Context, s ScopedReader, teamID uuid.UUID, fn func(context.Context, Reader) error) error {
	if teamID == uuid.Nil() {
		return ErrInvalidTeamID
	}
	pgxTx, scope, isFake := raw.UnwrapScopedReaderTx(s)
	if isFake {
		return fn(ctx, raw.NewFakeReader())
	}
	snap := resolveScopeSnapshot(scope)
	return withTeamScope(ctx, pgxTx, snap, teamID, func(scCtx context.Context, inner pgx.Tx) error {
		return fn(scCtx, raw.NewTeamReader(inner))
	})
}

// WithActorScope temporarily sets transaction-local app.actor_id on an active read-write transaction (Tx or GlobalTx),
// preserving app.team_id, app.global_tx, and any other GUCs, and restores the prior app.actor_id value in a defer on return.
func WithActorScope(ctx context.Context, tx WriteTx, actorID uuid.UUID, fn func(context.Context) error) (retErr error) {
	if actorID == uuid.Nil() {
		return ErrInvalidActorID
	}
	pgxTx, isFake := raw.UnwrapWriteTxOrFake(tx)
	if isFake {
		return fn(ctx)
	}

	var prev *string
	if err := pgxTx.QueryRow(ctx, readActorScopeSQL).Scan(&prev); err != nil {
		return fmt.Errorf("db: read actor scope: %w", err)
	}
	if _, err := pgxTx.Exec(ctx, setActorScopeSQL, actorID.String()); err != nil {
		return fmt.Errorf("db: set actor scope: %w", err)
	}
	defer func() {
		prevVal := ""
		if prev != nil {
			prevVal = *prev
		}
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultPoolRollbackTimeout)
		defer cancel()
		if _, err := pgxTx.Exec(restoreCtx, setActorScopeSQL, prevVal); err != nil {
			if errors.Is(err, pgx.ErrTxClosed) || (retErr != nil && isTxAbortedError(err)) {
				return
			}
			if retErr == nil {
				retErr = fmt.Errorf("db: restore actor scope: %w", err)
			} else {
				retErr = errors.Join(retErr, fmt.Errorf("db: restore actor scope: %w", err))
			}
		}
	}()
	return fn(ctx)
}

func withTeamScope(
	ctx context.Context,
	pgxTx pgx.Tx,
	snap *scopedGUCSnapshot,
	teamID uuid.UUID,
	fn func(context.Context, pgx.Tx) error,
) (retErr error) {
	prevVals := make([]*string, len(snap.allNames))
	scanArgs := make([]any, len(snap.allNames))
	for i := range prevVals {
		scanArgs[i] = &prevVals[i]
	}
	if err := pgxTx.QueryRow(ctx, snap.teamScopeReadSQL).Scan(scanArgs...); err != nil {
		return fmt.Errorf("db: read team scope: %w", err)
	}
	if _, err := pgxTx.Exec(ctx, snap.scopeResetSQL, teamID.String(), "", ""); err != nil {
		return fmt.Errorf("db: set team scope: %w", err)
	}
	defer func() {
		restoreArgs := make([]any, len(prevVals))
		for i, prev := range prevVals {
			if prev != nil {
				restoreArgs[i] = *prev
			} else {
				restoreArgs[i] = ""
			}
		}
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultPoolRollbackTimeout)
		defer cancel()
		if _, err := pgxTx.Exec(restoreCtx, snap.teamScopeRestoreSQL, restoreArgs...); err != nil {
			if errors.Is(err, pgx.ErrTxClosed) || (retErr != nil && isTxAbortedError(err)) {
				return
			}
			if retErr == nil {
				retErr = fmt.Errorf("db: restore team scope: %w", err)
			} else {
				retErr = errors.Join(retErr, fmt.Errorf("db: restore team scope: %w", err))
			}
		}
	}()
	return fn(ctx, pgxTx)
}

// WithinTeamTx executes fn inside a read-write transaction with transaction-local `app.team_id` set for FORCE RLS.
func (p *Pool) WithinTeamTx(
	ctx context.Context,
	teamID uuid.UUID,
	opts *TxOptions,
	fn func(ctx context.Context, tx Tx) error,
) error {
	var preErr error
	if teamID == uuid.Nil() {
		preErr = ErrInvalidTeamID
	}
	return p.withinScopedTx(ctx, scopedTxSpec{
		spanName:   "db.WithinTeamTx",
		spanAttrs:  []attribute.KeyValue{attribute.String(attrTenantID, teamID.String())},
		preErr:     preErr,
		accessMode: pgx.ReadWrite,
		opts:       opts,
		teamID:     teamID.String(),
		setupLabel: "set team_id config",
	}, func(txCtx context.Context, pgxTx pgx.Tx, snap *scopedGUCSnapshot) error {
		return fn(txCtx, raw.NewTxWithScope(pgxTx, snap))
	})
}

// WithinTeamRead executes fn inside a READ ONLY transaction with transaction-local `app.team_id` set for FORCE RLS.
func (p *Pool) WithinTeamRead(
	ctx context.Context,
	teamID uuid.UUID,
	fn func(ctx context.Context, r Reader) error,
) error {
	var preErr error
	if teamID == uuid.Nil() {
		preErr = ErrInvalidTeamID
	}
	return p.withinScopedTx(ctx, scopedTxSpec{
		spanName:   "db.WithinTeamRead",
		spanAttrs:  []attribute.KeyValue{attribute.String(attrTenantID, teamID.String())},
		preErr:     preErr,
		accessMode: pgx.ReadOnly,
		teamID:     teamID.String(),
		setupLabel: "set team_id config",
	}, func(txCtx context.Context, pgxTx pgx.Tx, _ *scopedGUCSnapshot) error {
		return fn(txCtx, raw.NewTeamReader(pgxTx))
	})
}

// WithinGlobalTx executes fn inside a read-write transaction for non-RLS global tables.
func (p *Pool) WithinGlobalTx(
	ctx context.Context,
	opts *TxOptions,
	fn func(ctx context.Context, tx GlobalTx) error,
) error {
	return p.withinScopedTx(ctx, scopedTxSpec{
		spanName:   "db.WithinGlobalTx",
		accessMode: pgx.ReadWrite,
		opts:       opts,
		globalTx:   gucGlobalTxOn,
		setupLabel: "set global_tx config",
	}, func(txCtx context.Context, pgxTx pgx.Tx, snap *scopedGUCSnapshot) error {
		return fn(txCtx, raw.NewGlobalTxWithScope(pgxTx, snap))
	})
}

// WithinGlobalRead executes fn inside a READ ONLY transaction with app.team_id cleared and app.global_tx='on'.
func (p *Pool) WithinGlobalRead(
	ctx context.Context,
	opts *TxOptions,
	fn func(ctx context.Context, r GlobalReader) error,
) error {
	return p.withinScopedTx(ctx, scopedTxSpec{
		spanName:   "db.WithinGlobalRead",
		accessMode: pgx.ReadOnly,
		opts:       opts,
		globalTx:   gucGlobalTxOn,
		setupLabel: "set global_read config",
	}, func(txCtx context.Context, pgxTx pgx.Tx, _ *scopedGUCSnapshot) error {
		return fn(txCtx, raw.NewGlobalReaderTx(pgxTx))
	})
}

// WithinActorRead executes fn inside a READ ONLY transaction with app.actor_id set to actorID for actor-scoped FORCE RLS.
func (p *Pool) WithinActorRead(
	ctx context.Context,
	actorID uuid.UUID,
	fn func(ctx context.Context, r GlobalReader) error,
) error {
	var preErr error
	if actorID == uuid.Nil() {
		preErr = ErrInvalidActorID
	}
	return p.withinScopedTx(ctx, scopedTxSpec{
		spanName:   "db.WithinActorRead",
		spanAttrs:  []attribute.KeyValue{attribute.String(attrActorID, actorID.String())},
		preErr:     preErr,
		accessMode: pgx.ReadOnly,
		actorID:    actorID.String(),
		setupLabel: "set actor_id config",
	}, func(txCtx context.Context, pgxTx pgx.Tx, _ *scopedGUCSnapshot) error {
		return fn(txCtx, raw.NewGlobalReaderTx(pgxTx))
	})
}

// WithinSystemRead executes fn inside a READ ONLY transaction after resetting scope GUCs
// and switching to role_system_ro via SET LOCAL ROLE (automatically reset at tx end).
func (p *Pool) WithinSystemRead(
	ctx context.Context,
	fn func(ctx context.Context, r GlobalReader) error,
) error {
	return p.withinScopedTx(ctx, scopedTxSpec{
		spanName:   "db.WithinSystemRead",
		accessMode: pgx.ReadOnly,
		setupLabel: "reset system read scope",
		roleSQL:    setLocalRoleSystemROSQL,
		roleLabel:  "set local role_system_ro",
	}, func(txCtx context.Context, pgxTx pgx.Tx, _ *scopedGUCSnapshot) error {
		return fn(txCtx, raw.NewSystemReader(pgxTx))
	})
}

func (p *Pool) withinScopedTx(
	ctx context.Context,
	spec scopedTxSpec,
	run func(txCtx context.Context, pgxTx pgx.Tx, snap *scopedGUCSnapshot) error,
) error {
	var startOpts []trace.SpanStartOption
	if len(spec.spanAttrs) > 0 {
		startOpts = []trace.SpanStartOption{trace.WithAttributes(spec.spanAttrs...)}
	}
	ctx, span := p.getTracer().Start(ctx, spec.spanName, startOpts...)
	defer span.End()

	if spec.preErr != nil {
		span.RecordError(spec.preErr)
		span.SetStatus(codes.Error, spec.preErr.Error())
		return spec.preErr
	}
	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := toPgxTxOptions(spec.opts, spec.accessMode)
	maxRetries := resolveMaxRetries(spec.opts)
	snap := p.effectiveGUCSnapshot()
	trackedCtx := withRLSRecordTracker(ctx)
	txCtx := markInTx(trackedCtx)

	err := p.withRetry(trackedCtx, maxRetries, func() error {
		return p.runTxAttempt(trackedCtx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, spec.teamID, spec.globalTx, spec.actorID); setupErr != nil {
				return fmt.Errorf("db: %s: %w", spec.setupLabel, setupErr)
			}
			if spec.roleSQL != "" {
				if _, roleErr := pgxTx.Exec(txCtx, spec.roleSQL); roleErr != nil {
					return fmt.Errorf("db: %s: %w", spec.roleLabel, roleErr)
				}
			}
			return run(txCtx, pgxTx, snap)
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

func isInTx(ctx context.Context) bool {
	v, _ := ctx.Value(inTxCtxKey{}).(bool)
	return v
}

func markInTx(ctx context.Context) context.Context {
	return context.WithValue(ctx, inTxCtxKey{}, true)
}

func isTxAbortedError(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == pgerrcode.InFailedSQLTransaction
}

func (p *Pool) runTxAttempt(
	ctx context.Context,
	pgxOpts pgx.TxOptions,
	body func(pgxTx pgx.Tx) error,
) (retErr error) {
	pgxTx, err := p.pool.BeginTx(ctx, pgxOpts)
	if err != nil {
		return err
	}

	committed := false
	defer func() {
		if committed {
			return
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.rollbackTimeout)
		defer cancel()
		if rbErr := pgxTx.Rollback(rbCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			if retErr == nil {
				retErr = fmt.Errorf("db: rollback failed: %w", rbErr)
			} else {
				retErr = errors.Join(retErr, fmt.Errorf("db: rollback failed: %w", rbErr))
			}
		}
	}()

	if err := body(pgxTx); err != nil {
		return err
	}
	if err := pgxTx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

func (p *Pool) withRetry(ctx context.Context, maxRetries int, attempt func() error) error {
	var err error
	for i := 0; i <= maxRetries; i++ {
		err = attempt()
		if err == nil {
			return nil
		}
		p.checkRLSViolation(ctx, err)
		sqlState, retryable := retryableSQLState(err)
		if !retryable || ctx.Err() != nil {
			return err
		}
		if i == maxRetries {
			p.recordTxRetry(ctx, sqlState, outcomeExhausted)
			if p.logger != nil {
				p.logger.WarnContext(ctx, "db_tx_retry_exhausted",
					slog.String("pool", p.effectivePoolName()),
					slog.String("sql_state", sqlState),
					slog.Int("max_retries", maxRetries),
					slog.String("error", err.Error()),
				)
			}
			return err
		}
		p.recordTxRetry(ctx, sqlState, outcomeRetried)
		timer := time.NewTimer(retryBackoff(i))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
	return err
}

func retryableSQLState(err error) (string, bool) {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return "", false
	}
	if pgErr.Code == pgerrcode.SerializationFailure || pgErr.Code == pgerrcode.DeadlockDetected {
		return pgErr.Code, true
	}
	return "", false
}

func retryBackoff(attempt int) time.Duration {
	shift := min(attempt, maxRetryBackoffShft)
	d := min(baseRetryBackoff<<shift, maxRetryBackoff)
	half := d / 2
	return half + rand.N(half) //nolint:gosec // G404: non-cryptographic jitter for retry backoff
}

func toPgxTxOptions(opts *TxOptions, access pgx.TxAccessMode) pgx.TxOptions {
	res := pgx.TxOptions{AccessMode: access}
	if opts == nil {
		return res
	}
	switch opts.IsoLevel {
	case IsoDefault:
	case IsoReadCommitted:
		res.IsoLevel = pgx.ReadCommitted
	case IsoRepeatableRead:
		res.IsoLevel = pgx.RepeatableRead
	case IsoSerializable:
		res.IsoLevel = pgx.Serializable
	}
	return res
}

func resolveMaxRetries(opts *TxOptions) int {
	if opts == nil {
		return DefaultMaxRetries
	}
	if opts.DisableRetry {
		return 0
	}
	if opts.MaxRetries > 0 {
		return opts.MaxRetries
	}
	return DefaultMaxRetries
}
