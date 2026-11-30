package db

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"time"
	"uuid"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

const (
	baseRetryBackoff = 10 * time.Millisecond
	maxRetryBackoff  = 250 * time.Millisecond
)

// PoolConfig configures a PgBouncer-compatible PostgreSQL runtime connection pool.
type PoolConfig struct {
	DSN                    config.Secret `json:"dsn"`
	MaxConns               int32         `json:"max_conns"`
	MinConns               int32         `json:"min_conns"`
	MaxConnLifetime        time.Duration `json:"max_conn_lifetime"`
	MaxConnLifetimeJitter  time.Duration `json:"max_conn_lifetime_jitter"`
	MaxConnIdleTime        time.Duration `json:"max_conn_idle_time"`
	HealthCheckPeriod      time.Duration `json:"health_check_period"`
	ConnectTimeout         time.Duration `json:"connect_timeout"`
	StatementTimeout       time.Duration `json:"statement_timeout"`
	LockTimeout            time.Duration `json:"lock_timeout"`
	IdleInTxSessionTimeout time.Duration `json:"idle_in_tx_session_timeout"`
	RollbackTimeout        time.Duration `json:"rollback_timeout"`
}

// DefaultPoolConfig returns production-hardened PostgreSQL pool defaults.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MaxConns:               20,
		MinConns:               2,
		MaxConnLifetime:        30 * time.Minute,
		MaxConnLifetimeJitter:  5 * time.Minute,
		MaxConnIdleTime:        10 * time.Minute,
		HealthCheckPeriod:      30 * time.Second,
		ConnectTimeout:         5 * time.Second,
		StatementTimeout:       15 * time.Second,
		LockTimeout:            3 * time.Second,
		IdleInTxSessionTimeout: 30 * time.Second,
		RollbackTimeout:        5 * time.Second,
	}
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
	return errors.Join(errs...)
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
	if pCfg.ConnConfig.RuntimeParams == nil {
		pCfg.ConnConfig.RuntimeParams = make(map[string]string, 3)
	}
	pCfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(cfg.StatementTimeout.Milliseconds(), 10)
	pCfg.ConnConfig.RuntimeParams["lock_timeout"] = strconv.FormatInt(cfg.LockTimeout.Milliseconds(), 10)
	pCfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = strconv.FormatInt(cfg.IdleInTxSessionTimeout.Milliseconds(), 10)
	// QueryExecModeCacheDescribe ensures compatibility with PgBouncer transaction pooling.
	pCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	// otelpgx defaults to trimmed SQL operation span names (e.g. "SELECT"); WithDisableSQLStatementInAttributes
	// suppresses db.query.text and query parameters so PII/secrets never leak into trace spans.
	pCfg.ConnConfig.Tracer = otelpgx.NewTracer(
		otelpgx.WithDisableSQLStatementInAttributes(),
		otelpgx.WithMetricOperationName(otelpgx.SQLOperationName),
	)
	return pCfg, nil
}

type inTxCtxKey struct{}

func isInTx(ctx context.Context) bool {
	v, _ := ctx.Value(inTxCtxKey{}).(bool)
	return v
}

func markInTx(ctx context.Context) context.Context {
	return context.WithValue(ctx, inTxCtxKey{}, true)
}

// Pool wraps a *pgxpool.Pool without exposing raw Exec/Query methods outside kernel/db/raw.
type Pool struct {
	raw.GlobalHandle
	pool            *pgxpool.Pool
	rollbackTimeout time.Duration
}

// Open connects a PgBouncer-compatible pgxpool.Pool with all PoolConfig timeouts and OTel instrumentation wired.
func Open(ctx context.Context, cfg PoolConfig) (*Pool, error) {
	pCfg, err := buildPgxPoolConfig(cfg)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, pCfg)
	if err != nil {
		return nil, fmt.Errorf("db: create pool: %w", err)
	}
	poolLabel := fmt.Sprintf("%s@%s:%d/%s", pCfg.ConnConfig.User, pCfg.ConnConfig.Host, pCfg.ConnConfig.Port, pCfg.ConnConfig.Database)
	if err := otelpgx.RecordStats(
		pool,
		otelpgx.WithStatsAttributes(attribute.String("db.client.connection.pool.name", poolLabel)),
	); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: record pool stats: %w", err)
	}
	return &Pool{
		GlobalHandle:    raw.NewGlobalHandle(pool),
		pool:            pool,
		rollbackTimeout: cfg.RollbackTimeout,
	}, nil
}

// NewPool wraps an existing *pgxpool.Pool using the default rollback timeout.
func NewPool(pool *pgxpool.Pool) *Pool {
	return &Pool{
		GlobalHandle:    raw.NewGlobalHandle(pool),
		pool:            pool,
		rollbackTimeout: DefaultPoolConfig().RollbackTimeout,
	}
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
	ctx, span := otel.Tracer("kernel/db").Start(
		ctx,
		"db.WithinTeamTx",
		trace.WithAttributes(attribute.String("tenant.id", teamID.String())),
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
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, maxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, err := pgxTx.Exec(txCtx, "SELECT set_config('app.team_id', $1, true)", teamID.String()); err != nil {
				return fmt.Errorf("db: set team_id config: %w", err)
			}
			return fn(txCtx, raw.NewTx(pgxTx))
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
	fn func(ctx context.Context, r ReadTx) error,
) error {
	ctx, span := otel.Tracer("kernel/db").Start(
		ctx,
		"db.WithinTeamRead",
		trace.WithAttributes(attribute.String("tenant.id", teamID.String())),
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
	txCtx := markInTx(ctx)

	err := p.withRetry(ctx, DefaultMaxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			if _, err := pgxTx.Exec(txCtx, "SELECT set_config('app.team_id', $1, true)", teamID.String()); err != nil {
				return fmt.Errorf("db: set team_id config: %w", err)
			}
			return fn(txCtx, raw.NewReadTx(pgxTx))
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
	if isInTx(ctx) {
		return ErrNestedTx
	}

	pgxOpts := toPgxTxOptions(opts, pgx.ReadWrite)
	maxRetries := resolveMaxRetries(opts)
	txCtx := markInTx(ctx)

	return p.withRetry(ctx, maxRetries, func() error {
		return p.runTxAttempt(ctx, pgxOpts, func(pgxTx pgx.Tx) error {
			return fn(txCtx, raw.NewGlobalTx(pgxTx))
		})
	})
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
		if !isRetryablePgError(err) || i == maxRetries || ctx.Err() != nil {
			return err
		}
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

func isRetryablePgError(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return false
	}
	return pgErr.Code == "40001" || pgErr.Code == "40P01"
}

func retryBackoff(attempt int) time.Duration {
	shift := min(attempt, 6)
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
