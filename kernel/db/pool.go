package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/config"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

const (
	baseRetryBackoff    = 10 * time.Millisecond
	maxRetryBackoff     = 250 * time.Millisecond
	maxRetryBackoffShft = 6

	defaultPoolMaxConns               = 40
	defaultPoolMinConns               = 2
	defaultPoolMaxConnLifetime        = 30 * time.Minute
	defaultPoolMaxConnLifetimeJitter  = 5 * time.Minute
	defaultPoolMaxConnIdleTime        = 10 * time.Minute
	defaultPoolHealthCheckPeriod      = 30 * time.Second
	defaultPoolConnectTimeout         = 5 * time.Second
	defaultPoolStatementTimeout       = 15 * time.Second
	defaultPoolLockTimeout            = 3 * time.Second
	defaultPoolIdleInTxSessionTimeout = 30 * time.Second
	defaultPoolRollbackTimeout        = 5 * time.Second

	dbScopeName                   = "github.com/felinics/memoh/v2/kernel/db"
	defaultPoolName               = "default"
	metricDBTxRetries             = "db.tx.retries"
	metricDBRLSViolations         = "db.rls.violations"
	metricUnitRetry               = "{retry}"
	metricUnitViolation           = "{violation}"
	attrTenantID                  = "tenant.id"
	attrActorID                   = "actor.id"
	attrSQLState                  = "sql_state"
	attrOutcome                   = "outcome"
	outcomeRetried                = "retried"
	outcomeExhausted              = "exhausted"
	pgParamIdleInTxSessionTimeout = "idle_in_transaction_session_timeout"
	gucTeamID                     = "app.team_id"
	gucGlobalTx                   = "app.global_tx"
	gucActorID                    = "app.actor_id"
	gucGlobalTxOn                 = "on"
	setLocalRoleSystemROSQL       = "SET LOCAL ROLE role_system_ro"
	readActorScopeSQL             = "SELECT current_setting('app.actor_id', true)"
	setActorScopeSQL              = "SELECT set_config('app.actor_id', $1, true)"
)

var (
	scopedGUCRegex           = regexp.MustCompile(`^app\.[a-z][a-z0-9_]{1,62}$`)
	defaultScopedGUCSnapshot = buildScopedGUCSnapshot(nil)
)

// PoolConfig configures a PostgreSQL runtime connection pool compatible with direct RDS connections and managed transaction pooling.
type PoolConfig struct {
	// DSN is the PostgreSQL connection string for runtime queries.
	DSN config.Secret `json:"dsn"`
	// MaxConns limits the maximum number of connections in the pool.
	MaxConns int32 `json:"max_conns"`
	// MinConns sets the minimum idle connections maintained by the pool.
	MinConns int32 `json:"min_conns"`
	// MaxConnLifetime bounds the maximum lifetime of a pooled connection.
	MaxConnLifetime time.Duration `json:"max_conn_lifetime"`
	// MaxConnLifetimeJitter adds random jitter to MaxConnLifetime to avoid thundering herds.
	MaxConnLifetimeJitter time.Duration `json:"max_conn_lifetime_jitter"`
	// MaxConnIdleTime closes connections that remain idle longer than this duration.
	MaxConnIdleTime time.Duration `json:"max_conn_idle_time"`
	// HealthCheckPeriod sets how frequently idle connections are health-checked.
	HealthCheckPeriod time.Duration `json:"health_check_period"`
	// ConnectTimeout bounds TCP/TLS connection establishment for new pool connections.
	ConnectTimeout time.Duration `json:"connect_timeout"`
	// StatementTimeout sets the PostgreSQL statement_timeout runtime parameter.
	StatementTimeout time.Duration `json:"statement_timeout"`
	// LockTimeout sets the PostgreSQL lock_timeout runtime parameter.
	LockTimeout time.Duration `json:"lock_timeout"`
	// IdleInTxSessionTimeout aborts sessions left idle inside an open transaction.
	IdleInTxSessionTimeout time.Duration `json:"idle_in_tx_session_timeout"`
	// RollbackTimeout bounds cleanup Rollback calls when a transaction aborts.
	RollbackTimeout time.Duration `json:"rollback_timeout"`
	// PoolName overrides the db.client.connection.pool.name telemetry attribute (defaults to User@Host:Port/Database).
	PoolName string `json:"pool_name,omitzero"`
	// DisablePoolStats skips registering periodic pgxpool.Stat() OTel callbacks (useful for short-lived migration pools).
	DisablePoolStats bool `json:"disable_pool_stats,omitzero"`
	// ExtraResetGUCs lists additional domain-specific transaction-local PostgreSQL GUCs matching ^app\.[a-z][a-z0-9_]{1,62}$
	// that are cleared on transaction entry and saved/restored across WithTeamScope transitions.
	ExtraResetGUCs []string `json:"extra_reset_gucs,omitzero"`
	// TLSAllowTLS12 relaxes minimum TLS version from TLS 1.3 to TLS 1.2 for legacy PostgreSQL servers when TLS is negotiated.
	TLSAllowTLS12 bool `json:"tls_allow_tls12,omitzero"`
	// MeterProvider optionally overrides the OTel MeterProvider used for pgxpool and db.* metrics.
	MeterProvider metric.MeterProvider `json:"-"`
	// TracerProvider optionally overrides the OTel TracerProvider used for pgx and transaction spans.
	TracerProvider trace.TracerProvider `json:"-"`
	// Logger optionally receives structured WARN logs on PostgreSQL 42501 RLS denials and transaction retry exhaustion.
	Logger *slog.Logger `json:"-"`
}

type (
	inTxCtxKey        struct{}
	scopedGUCSnapshot struct {
		customNames         []string
		allNames            []string
		scopeResetSQL       string
		teamScopeReadSQL    string
		teamScopeRestoreSQL string
	}
)

// Pool wraps a *pgxpool.Pool without exposing raw Exec/Query methods outside kernel/db/raw.
type Pool struct {
	raw.GlobalHandle
	pool            *pgxpool.Pool
	gucSnap         *scopedGUCSnapshot
	rollbackTimeout time.Duration
	poolName        string
	logger          *slog.Logger
	tracer          trace.Tracer
	txRetries       metric.Int64Counter
	rlsViolations   metric.Int64Counter
}

// DefaultPoolConfig returns production-hardened PostgreSQL pool defaults.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MaxConns:               defaultPoolMaxConns,
		MinConns:               defaultPoolMinConns,
		MaxConnLifetime:        defaultPoolMaxConnLifetime,
		MaxConnLifetimeJitter:  defaultPoolMaxConnLifetimeJitter,
		MaxConnIdleTime:        defaultPoolMaxConnIdleTime,
		HealthCheckPeriod:      defaultPoolHealthCheckPeriod,
		ConnectTimeout:         defaultPoolConnectTimeout,
		StatementTimeout:       defaultPoolStatementTimeout,
		LockTimeout:            defaultPoolLockTimeout,
		IdleInTxSessionTimeout: defaultPoolIdleInTxSessionTimeout,
		RollbackTimeout:        defaultPoolRollbackTimeout,
	}
}

// Open connects a pgxpool.Pool with all PoolConfig timeouts and OTel instrumentation wired.
func Open(ctx context.Context, cfg PoolConfig) (*Pool, error) {
	pCfg, err := buildPgxPoolConfig(cfg)
	if err != nil {
		return nil, err
	}
	gucSnap, err := buildPoolGUCSnapshot(cfg.ExtraResetGUCs)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pCfg)
	if err != nil {
		return nil, fmt.Errorf("db: create pool: %w", err)
	}

	poolLabel := resolvePoolName(cfg, pCfg.ConnConfig)
	tp, mp := resolveProviders(cfg)
	if !cfg.DisablePoolStats {
		if statsErr := otelpgx.RecordStats(
			pool,
			otelpgx.WithStatsAttributes(semconv.DBClientConnectionPoolName(poolLabel)),
			otelpgx.WithStatsMeterProvider(mp),
		); statsErr != nil {
			pool.Close()
			return nil, fmt.Errorf("db: record pool stats: %w", statsErr)
		}
	}

	txRetries, rlsViolations, metricsErr := newDBMetrics(mp)
	if metricsErr != nil {
		pool.Close()
		return nil, metricsErr
	}

	return &Pool{
		GlobalHandle:    raw.NewGlobalHandle(pool),
		pool:            pool,
		gucSnap:         gucSnap,
		rollbackTimeout: cfg.RollbackTimeout,
		poolName:        poolLabel,
		logger:          cfg.Logger,
		tracer:          tp.Tracer(dbScopeName),
		txRetries:       txRetries,
		rlsViolations:   rlsViolations,
	}, nil
}

// NewPool wraps an existing *pgxpool.Pool using the default rollback timeout and default kernel scoped GUC snapshot.
func NewPool(pool *pgxpool.Pool) *Pool {
	var connCfg *pgx.ConnConfig
	if pool != nil && pool.Config() != nil {
		connCfg = pool.Config().ConnConfig
	}
	poolLabel := resolvePoolName(PoolConfig{}, connCfg)
	txRetries, rlsViolations, err := newDBMetrics(otel.GetMeterProvider())
	if err != nil {
		otel.Handle(err)
	}
	return &Pool{
		GlobalHandle:    raw.NewGlobalHandle(pool),
		pool:            pool,
		gucSnap:         defaultScopedGUCSnapshot,
		rollbackTimeout: DefaultPoolConfig().RollbackTimeout,
		poolName:        poolLabel,
		tracer:          otel.GetTracerProvider().Tracer(dbScopeName),
		txRetries:       txRetries,
		rlsViolations:   rlsViolations,
	}
}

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

// Validate enforces connection pool bounds and timeout invariants.
func (c PoolConfig) Validate() error {
	var errs []error
	if c.DSN.IsEmpty() {
		errs = append(errs, errors.New("db: dsn is required"))
	}
	if c.MaxConns < 1 {
		errs = append(errs, errors.New("db: max_conns must be >= 1"))
	}
	if c.MinConns < 0 || c.MinConns > c.MaxConns {
		errs = append(errs, errors.New("db: min_conns must be between 0 and max_conns"))
	}
	errs = append(errs, c.validateTimeouts()...)
	for _, guc := range c.ExtraResetGUCs {
		if !scopedGUCRegex.MatchString(guc) {
			errs = append(errs, fmt.Errorf("%w: %q must match ^app\\.[a-z][a-z0-9_]{1,62}$", ErrInvalidScopedGUC, guc))
		}
	}
	return errors.Join(errs...)
}

func (c PoolConfig) validateTimeouts() []error {
	var errs []error
	if c.MaxConnLifetime <= 0 {
		errs = append(errs, errors.New("db: max_conn_lifetime must be positive"))
	}
	if c.MaxConnLifetimeJitter <= 0 {
		errs = append(errs, errors.New("db: max_conn_lifetime_jitter must be positive"))
	} else if c.MaxConnLifetime > 0 && c.MaxConnLifetimeJitter >= c.MaxConnLifetime {
		errs = append(errs, errors.New("db: max_conn_lifetime_jitter must be less than max_conn_lifetime"))
	}
	if c.MaxConnIdleTime <= 0 {
		errs = append(errs, errors.New("db: max_conn_idle_time must be positive"))
	}
	if c.HealthCheckPeriod <= 0 {
		errs = append(errs, errors.New("db: health_check_period must be positive"))
	}
	if c.ConnectTimeout <= 0 {
		errs = append(errs, errors.New("db: connect_timeout must be positive"))
	}
	if c.StatementTimeout < time.Millisecond {
		errs = append(errs, errors.New("db: statement_timeout must be >= 1ms"))
	}
	if c.LockTimeout < time.Millisecond {
		errs = append(errs, errors.New("db: lock_timeout must be >= 1ms"))
	}
	if c.IdleInTxSessionTimeout < time.Millisecond {
		errs = append(errs, errors.New("db: idle_in_tx_session_timeout must be >= 1ms"))
	}
	if c.RollbackTimeout <= 0 {
		errs = append(errs, errors.New("db: rollback_timeout must be positive"))
	}
	return errs
}

// RawPool returns the underlying *pgxpool.Pool for worker engines (River) and lifecycle shutdown.
func (p *Pool) RawPool() *pgxpool.Pool {
	return p.pool
}

// Ping verifies database reachability for /readyz checks.
func (p *Pool) Ping(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

// Close releases all connections in the pool.
func (p *Pool) Close() {
	if p != nil && p.pool != nil {
		p.pool.Close()
	}
}

// WithinTeamTx executes fn inside a read-write transaction with transaction-local `app.team_id` set for FORCE RLS.
func (p *Pool) WithinTeamTx(
	ctx context.Context,
	teamID uuid.UUID,
	opts *TxOptions,
	fn func(ctx context.Context, tx Tx) error,
) error {
	ctx, span := p.getTracer().Start(
		ctx,
		"db.WithinTeamTx",
		trace.WithAttributes(attribute.String(attrTenantID, teamID.String())),
	)
	defer span.End()

	if teamID == uuid.Nil() {
		span.RecordError(ErrInvalidTeamID)
		span.SetStatus(codes.Error, ErrInvalidTeamID.Error())
		return ErrInvalidTeamID
	}
	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := toPgxTxOptions(opts, pgx.ReadWrite)
	maxRetries := resolveMaxRetries(opts)
	snap := p.effectiveGUCSnapshot()
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, maxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, teamID.String(), "", ""); setupErr != nil {
				return fmt.Errorf("db: set team_id config: %w", setupErr)
			}
			return fn(txCtx, raw.NewTxWithScope(pgxTx, snap))
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// WithinTeamRead executes fn inside a READ ONLY transaction with transaction-local `app.team_id` set for FORCE RLS.
func (p *Pool) WithinTeamRead(
	ctx context.Context,
	teamID uuid.UUID,
	fn func(ctx context.Context, r Reader) error,
) error {
	ctx, span := p.getTracer().Start(
		ctx,
		"db.WithinTeamRead",
		trace.WithAttributes(attribute.String(attrTenantID, teamID.String())),
	)
	defer span.End()

	if teamID == uuid.Nil() {
		span.RecordError(ErrInvalidTeamID)
		span.SetStatus(codes.Error, ErrInvalidTeamID.Error())
		return ErrInvalidTeamID
	}
	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	snap := p.effectiveGUCSnapshot()
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, DefaultMaxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, teamID.String(), "", ""); setupErr != nil {
				return fmt.Errorf("db: set team_id config: %w", setupErr)
			}
			return fn(txCtx, raw.NewTeamReader(pgxTx))
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// WithinGlobalTx executes fn inside a read-write transaction for non-RLS global tables.
func (p *Pool) WithinGlobalTx(
	ctx context.Context,
	opts *TxOptions,
	fn func(ctx context.Context, tx GlobalTx) error,
) error {
	ctx, span := p.getTracer().Start(ctx, "db.WithinGlobalTx")
	defer span.End()

	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := toPgxTxOptions(opts, pgx.ReadWrite)
	maxRetries := resolveMaxRetries(opts)
	snap := p.effectiveGUCSnapshot()
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, maxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, "", gucGlobalTxOn, ""); setupErr != nil {
				return fmt.Errorf("db: set global_tx config: %w", setupErr)
			}
			return fn(txCtx, raw.NewGlobalTxWithScope(pgxTx, snap))
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// WithinGlobalRead executes fn inside a READ ONLY transaction with app.team_id cleared and app.global_tx='on'.
func (p *Pool) WithinGlobalRead(
	ctx context.Context,
	opts *TxOptions,
	fn func(ctx context.Context, r GlobalReader) error,
) error {
	ctx, span := p.getTracer().Start(ctx, "db.WithinGlobalRead")
	defer span.End()

	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := toPgxTxOptions(opts, pgx.ReadOnly)
	maxRetries := resolveMaxRetries(opts)
	snap := p.effectiveGUCSnapshot()
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, maxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, "", gucGlobalTxOn, ""); setupErr != nil {
				return fmt.Errorf("db: set global_read config: %w", setupErr)
			}
			return fn(txCtx, raw.NewGlobalReaderTx(pgxTx))
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// WithinActorRead executes fn inside a READ ONLY transaction with app.actor_id set to actorID for actor-scoped FORCE RLS.
func (p *Pool) WithinActorRead(
	ctx context.Context,
	actorID uuid.UUID,
	fn func(ctx context.Context, r GlobalReader) error,
) error {
	ctx, span := p.getTracer().Start(
		ctx,
		"db.WithinActorRead",
		trace.WithAttributes(attribute.String(attrActorID, actorID.String())),
	)
	defer span.End()

	if actorID == uuid.Nil() {
		span.RecordError(ErrInvalidActorID)
		span.SetStatus(codes.Error, ErrInvalidActorID.Error())
		return ErrInvalidActorID
	}
	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	snap := p.effectiveGUCSnapshot()
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, DefaultMaxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, "", "", actorID.String()); setupErr != nil {
				return fmt.Errorf("db: set actor_id config: %w", setupErr)
			}
			return fn(txCtx, raw.NewGlobalReaderTx(pgxTx))
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// WithinSystemRead executes fn inside a READ ONLY transaction after resetting scope GUCs
// and switching to role_system_ro via SET LOCAL ROLE (automatically reset at tx end).
func (p *Pool) WithinSystemRead(
	ctx context.Context,
	fn func(ctx context.Context, r GlobalReader) error,
) error {
	ctx, span := p.getTracer().Start(ctx, "db.WithinSystemRead")
	defer span.End()

	if isInTx(ctx) {
		span.RecordError(ErrNestedTx)
		span.SetStatus(codes.Error, ErrNestedTx.Error())
		return ErrNestedTx
	}

	pgxOpts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	snap := p.effectiveGUCSnapshot()
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, DefaultMaxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, setupErr := execScopeSetup(txCtx, pgxTx, snap, "", "", ""); setupErr != nil {
				return fmt.Errorf("db: reset system read scope: %w", setupErr)
			}
			if _, roleErr := pgxTx.Exec(txCtx, setLocalRoleSystemROSQL); roleErr != nil {
				return fmt.Errorf("db: set local role_system_ro: %w", roleErr)
			}
			return fn(txCtx, raw.NewSystemReader(pgxTx))
		})
	})
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

func buildPgxPoolConfig(cfg PoolConfig) (*pgxpool.Config, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pCfg, err := pgxpool.ParseConfig(cfg.DSN.ExposeSecret())
	if err != nil {
		return nil, fmt.Errorf("db: parse pool config: %w", err)
	}
	pCfg.MaxConns = cfg.MaxConns
	pCfg.MinConns = cfg.MinConns
	pCfg.MaxConnLifetime = cfg.MaxConnLifetime
	pCfg.MaxConnLifetimeJitter = cfg.MaxConnLifetimeJitter
	pCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	pCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	pCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	applyInternalTLSToConnConfig(pCfg.ConnConfig, cfg.TLSAllowTLS12)
	if pCfg.ConnConfig.RuntimeParams == nil {
		pCfg.ConnConfig.RuntimeParams = make(map[string]string, 3)
	}
	pCfg.ConnConfig.RuntimeParams[pgParamStatementTimeout] = strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10)
	pCfg.ConnConfig.RuntimeParams[pgParamLockTimeout] = strconv.FormatInt(cfg.LockTimeout.Milliseconds(), 10)
	pCfg.ConnConfig.RuntimeParams[pgParamIdleInTxSessionTimeout] = strconv.FormatInt(cfg.IdleInTxSessionTimeout.Milliseconds(), 10)
	// Transaction poolers can change the backend connection between transactions; avoid named server-side PREPARE.
	pCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	poolName := resolvePoolName(cfg, pCfg.ConnConfig)
	tp, mp := resolveProviders(cfg)
	// otelpgx defaults to trimmed SQL operation span names (e.g. "SELECT"); WithDisableSQLStatementInAttributes
	// suppresses db.query.text and query parameters so PII/secrets never leak into trace spans.
	pCfg.ConnConfig.Tracer = otelpgx.NewTracer(
		otelpgx.WithDisableSQLStatementInAttributes(),
		otelpgx.WithMetricOperationName(otelpgx.SQLOperationName),
		otelpgx.WithTracerProvider(tp),
		otelpgx.WithMeterProvider(mp),
		otelpgx.WithTracerAttributes(semconv.DBClientConnectionPoolName(poolName)),
		otelpgx.WithMeterAttributes(semconv.DBClientConnectionPoolName(poolName)),
	)
	return pCfg, nil
}

func resolveProviders(cfg PoolConfig) (trace.TracerProvider, metric.MeterProvider) {
	tp := cfg.TracerProvider
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	mp := cfg.MeterProvider
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return tp, mp
}

func resolvePoolName(cfg PoolConfig, connCfg *pgx.ConnConfig) string {
	if trimmed := strings.TrimSpace(cfg.PoolName); trimmed != "" {
		return trimmed
	}
	if connCfg != nil {
		return fmt.Sprintf("%s@%s:%d/%s", connCfg.User, connCfg.Host, connCfg.Port, connCfg.Database)
	}
	return defaultPoolName
}

func newDBMetrics(mp metric.MeterProvider) (metric.Int64Counter, metric.Int64Counter, error) {
	meter := mp.Meter(dbScopeName)
	retries, err := meter.Int64Counter(
		metricDBTxRetries,
		metric.WithUnit(metricUnitRetry),
		metric.WithDescription("Count of PostgreSQL transaction serialization/deadlock retries and exhausted attempts."),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("db: create tx retries counter: %w", err)
	}
	rlsViolations, err := meter.Int64Counter(
		metricDBRLSViolations,
		metric.WithUnit(metricUnitViolation),
		metric.WithDescription("Count of PostgreSQL RLS insufficient_privilege (42501) errors."),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("db: create rls violations counter: %w", err)
	}
	return retries, rlsViolations, nil
}

func isInTx(ctx context.Context) bool {
	v, _ := ctx.Value(inTxCtxKey{}).(bool)
	return v
}

func markInTx(ctx context.Context) context.Context {
	return context.WithValue(ctx, inTxCtxKey{}, true)
}

func (p *Pool) effectiveGUCSnapshot() *scopedGUCSnapshot {
	if p != nil && p.gucSnap != nil {
		return p.gucSnap
	}
	return defaultScopedGUCSnapshot
}

func resolveScopeSnapshot(scope any) *scopedGUCSnapshot {
	if snap, ok := scope.(*scopedGUCSnapshot); ok && snap != nil {
		return snap
	}
	return defaultScopedGUCSnapshot
}

func buildPoolGUCSnapshot(extraNames []string) (*scopedGUCSnapshot, error) {
	if len(extraNames) == 0 {
		return defaultScopedGUCSnapshot, nil
	}
	seen := make(map[string]struct{}, len(extraNames))
	custom := make([]string, 0, len(extraNames))
	for _, name := range extraNames {
		if !scopedGUCRegex.MatchString(name) {
			return nil, fmt.Errorf("%w: %q must match ^app\\.[a-z][a-z0-9_]{1,62}$", ErrInvalidScopedGUC, name)
		}
		if name == gucTeamID || name == gucGlobalTx || name == gucActorID {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		custom = append(custom, name)
	}
	if len(custom) == 0 {
		return defaultScopedGUCSnapshot, nil
	}
	slices.Sort(custom)
	return buildScopedGUCSnapshot(custom), nil
}

func buildScopedGUCSnapshot(customNames []string) *scopedGUCSnapshot {
	allNames := make([]string, 0, 3+len(customNames))
	allNames = append(allNames, gucTeamID, gucGlobalTx, gucActorID)
	allNames = append(allNames, customNames...)

	resetParts := make([]string, 0, len(allNames))
	resetParts = append(resetParts,
		fmt.Sprintf("set_config('%s', $1, true)", gucTeamID),
		fmt.Sprintf("set_config('%s', $2, true)", gucGlobalTx),
		fmt.Sprintf("set_config('%s', $3, true)", gucActorID),
	)
	for _, name := range customNames {
		resetParts = append(resetParts, fmt.Sprintf("set_config('%s', '', true)", name))
	}

	readParts := make([]string, len(allNames))
	restoreParts := make([]string, len(allNames))
	for i, name := range allNames {
		readParts[i] = fmt.Sprintf("current_setting('%s', true)", name)
		restoreParts[i] = fmt.Sprintf("set_config('%s', $%d, true)", name, i+1)
	}

	return &scopedGUCSnapshot{
		customNames:         slices.Clone(customNames),
		allNames:            allNames,
		scopeResetSQL:       "SELECT " + strings.Join(resetParts, ", "),
		teamScopeReadSQL:    "SELECT " + strings.Join(readParts, ", "),
		teamScopeRestoreSQL: "SELECT " + strings.Join(restoreParts, ", "),
	}
}

func execScopeSetup(ctx context.Context, pgxTx pgx.Tx, snap *scopedGUCSnapshot, teamID, globalTx, actorID string) (pgconn.CommandTag, error) {
	return pgxTx.Exec(ctx, snap.scopeResetSQL, teamID, globalTx, actorID)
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

func (p *Pool) getTracer() trace.Tracer {
	if p != nil && p.tracer != nil {
		return p.tracer
	}
	return otel.Tracer(dbScopeName)
}

func (p *Pool) effectivePoolName() string {
	if p != nil && p.poolName != "" {
		return p.poolName
	}
	return defaultPoolName
}

func (p *Pool) recordTxRetry(ctx context.Context, sqlState, outcome string) {
	if p == nil || p.txRetries == nil {
		return
	}
	p.txRetries.Add(
		ctx,
		1,
		metric.WithAttributes(
			semconv.DBClientConnectionPoolName(p.effectivePoolName()),
			attribute.String(attrSQLState, sqlState),
			attribute.String(attrOutcome, outcome),
		),
	)
}

func (p *Pool) checkRLSViolation(ctx context.Context, err error) {
	if p == nil {
		return
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == pgerrcode.InsufficientPrivilege {
		if p.rlsViolations != nil {
			p.rlsViolations.Add(
				ctx,
				1,
				metric.WithAttributes(semconv.DBClientConnectionPoolName(p.effectivePoolName())),
			)
		}
		if p.logger != nil {
			p.logger.WarnContext(ctx, "db_rls_violation",
				slog.String("pool", p.effectivePoolName()),
				slog.String("sql_state", pgErr.Code),
				slog.String("table", pgErr.TableName),
				slog.String("message", pgErr.Message),
			)
		}
	}
}

func applyInternalTLSToConnConfig(connCfg *pgx.ConnConfig, allowTLS12 bool) {
	if connCfg == nil {
		return
	}
	opts := kcrypto.TLSOptions{AllowTLS12: allowTLS12}
	if connCfg.TLSConfig != nil {
		connCfg.TLSConfig = kcrypto.ApplyInternalTLS(connCfg.TLSConfig, opts)
	}
	for _, fb := range connCfg.Fallbacks {
		if fb != nil && fb.TLSConfig != nil {
			fb.TLSConfig = kcrypto.ApplyInternalTLS(fb.TLSConfig, opts)
		}
	}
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
