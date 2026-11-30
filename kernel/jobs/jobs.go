// Package jobs wraps River transactional queues behind opaque db.Tx tokens and tracks registered consumers.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// WorkerConfig configures PgBouncer-compatible PollOnly River worker polling, timeouts, and queue concurrency.
type WorkerConfig struct {
	FetchPollInterval    time.Duration  `json:"fetch_poll_interval"`
	FetchCooldown        time.Duration  `json:"fetch_cooldown"`
	JobTimeout           time.Duration  `json:"job_timeout"`
	RescueStuckJobsAfter time.Duration  `json:"rescue_stuck_jobs_after"`
	DefaultQueueWorkers  int            `json:"default_queue_workers"`
	QueueWorkers         map[string]int `json:"queue_workers,omitzero"`
	DrainTimeout         time.Duration  `json:"drain_timeout"`
}

// DefaultWorkerConfig returns production-hardened River polling, rescue, and drain defaults.
func DefaultWorkerConfig() WorkerConfig {
	return WorkerConfig{
		FetchPollInterval:    250 * time.Millisecond,
		FetchCooldown:        100 * time.Millisecond,
		JobTimeout:           5 * time.Minute,
		RescueStuckJobsAfter: 10 * time.Minute,
		DefaultQueueWorkers:  16,
		DrainTimeout:         15 * time.Second,
	}
}

// Validate enforces positive polling/drain intervals and the A4 guardrail (RescueStuckJobsAfter > JobTimeout).
func (c WorkerConfig) Validate() error {
	var errs []error
	if c.FetchPollInterval <= 0 {
		errs = append(errs, errors.New("jobs: fetch_poll_interval must be positive"))
	}
	if c.FetchCooldown <= 0 {
		errs = append(errs, errors.New("jobs: fetch_cooldown must be positive"))
	}
	if c.JobTimeout <= 0 {
		errs = append(errs, errors.New("jobs: job_timeout must be positive"))
	}
	if c.RescueStuckJobsAfter <= 0 {
		errs = append(errs, errors.New("jobs: rescue_stuck_jobs_after must be positive"))
	} else if c.JobTimeout > 0 && c.RescueStuckJobsAfter <= c.JobTimeout {
		errs = append(errs, errors.New("jobs: rescue_stuck_jobs_after must be greater than job_timeout"))
	}
	if c.DefaultQueueWorkers < 1 {
		errs = append(errs, errors.New("jobs: default_queue_workers must be >= 1"))
	}
	for qName, workers := range c.QueueWorkers {
		if strings.TrimSpace(qName) == "" {
			errs = append(errs, errors.New("jobs: queue_workers key must not be empty"))
			continue
		}
		if workers < 1 {
			errs = append(errs, fmt.Errorf("jobs: queue_workers[%q] must be >= 1", qName))
		}
	}
	if c.DrainTimeout <= 0 {
		errs = append(errs, errors.New("jobs: drain_timeout must be positive"))
	}
	return errors.Join(errs...)
}

// JobArgs mirrors river.JobArgs without forcing domain services to import river.
type JobArgs interface {
	Kind() string
}

// TraceCarrier is an optional interface implemented by JobArgs that carry a W3C traceparent
// captured from the originating transaction so async worker spans link back to the producer trace.
type TraceCarrier interface {
	TraceParent() string
}

// InsertOpts configures transactional River job insertion.
type InsertOpts struct {
	Queue       string
	MaxAttempts int
	Priority    int
	ScheduledAt time.Time
}

// Enqueuer is the minimal port domain services use to enqueue River jobs atomically inside WithinTeamTx.
type Enqueuer interface {
	InsertTx(ctx context.Context, tx db.Tx, args JobArgs, opts *InsertOpts) error
}

// Registry collects River workers and records active queues/kinds for offline bootstrap_test.go validation.
type Registry struct {
	workers         *river.Workers
	queues          map[string]int
	kinds           []string
	traceExtractors map[string]func([]byte) string
}

// NewRegistry creates an empty worker Registry.
func NewRegistry() *Registry {
	return &Registry{
		workers:         river.NewWorkers(),
		queues:          map[string]int{river.QueueDefault: DefaultWorkerConfig().DefaultQueueWorkers},
		traceExtractors: make(map[string]func([]byte) string),
	}
}

// AddQueue registers a named queue with a bounded max worker concurrency.
func (r *Registry) AddQueue(name string, maxWorkers int) {
	if maxWorkers <= 0 {
		maxWorkers = DefaultWorkerConfig().DefaultQueueWorkers
	}
	r.queues[name] = maxWorkers
}

// AddWorker registers a typed River worker, records its Kind for contract verification,
// and wires optional TraceCarrier extraction for OpenTelemetry span links.
func AddWorker[T river.JobArgs](r *Registry, w river.Worker[T]) {
	var zero T
	kind := zero.Kind()
	r.kinds = append(r.kinds, kind)
	if r.traceExtractors == nil {
		r.traceExtractors = make(map[string]func([]byte) string)
	}
	if _, ok := any(zero).(TraceCarrier); ok {
		r.traceExtractors[kind] = func(encoded []byte) string {
			var decoded T
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				return ""
			}
			if tc, ok := any(decoded).(TraceCarrier); ok {
				return tc.TraceParent()
			}
			return ""
		}
	} else if _, ok := any(&zero).(TraceCarrier); ok {
		r.traceExtractors[kind] = func(encoded []byte) string {
			var decoded T
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				return ""
			}
			if tc, ok := any(&decoded).(TraceCarrier); ok {
				return tc.TraceParent()
			}
			return ""
		}
	}
	river.AddWorker(r.workers, w)
}

// Workers returns the underlying *river.Workers bundle.
func (r *Registry) Workers() *river.Workers {
	return r.workers
}

// Queues returns a copy of registered queue names and concurrency caps.
func (r *Registry) Queues() map[string]int {
	return maps.Clone(r.queues)
}

// Kinds returns a sorted list of registered job kinds.
func (r *Registry) Kinds() []string {
	out := slices.Clone(r.kinds)
	slices.Sort(out)
	return out
}

type otelWorkerMiddleware struct {
	river.MiddlewareDefaults
	traceExtractors map[string]func([]byte) string
	initOnce        sync.Once
	durationHist    metric.Float64Histogram
	errorCounter    metric.Int64Counter
}

var _ rivertype.WorkerMiddleware = (*otelWorkerMiddleware)(nil)

func newOTelWorkerMiddleware(reg *Registry) *otelWorkerMiddleware {
	var extractors map[string]func([]byte) string
	if reg != nil {
		extractors = maps.Clone(reg.traceExtractors)
	}
	return &otelWorkerMiddleware{traceExtractors: extractors}
}

func (m *otelWorkerMiddleware) ensureInstruments() {
	m.initOnce.Do(func() {
		meter := otel.Meter("kernel/jobs")
		m.durationHist, _ = meter.Float64Histogram(
			"messaging.process.duration",
			metric.WithUnit("s"),
			metric.WithDescription("Duration of River background job execution in seconds."),
		)
		m.errorCounter, _ = meter.Int64Counter(
			"messaging.process.errors",
			metric.WithDescription("Count of failed River background job executions."),
		)
	})
}

func extractRemoteSpanContext(ctx context.Context, traceParentHeader string) trace.SpanContext {
	// Start from a span-free derived context so an invalid traceparent never falls back to a local span on ctx.
	cleanCtx := trace.ContextWithSpanContext(ctx, trace.SpanContext{})
	extracted := propagation.TraceContext{}.Extract(
		cleanCtx,
		propagation.MapCarrier{"traceparent": traceParentHeader},
	)
	return trace.SpanContextFromContext(extracted)
}

func (m *otelWorkerMiddleware) Work(ctx context.Context, job *rivertype.JobRow, doInner func(context.Context) error) error {
	attrs := []attribute.KeyValue{
		attribute.String("messaging.system", "river"),
		attribute.String("messaging.destination.name", job.Queue),
		attribute.String("messaging.operation.name", "process"),
		attribute.String("messaging.river.job.kind", job.Kind),
	}
	spanOpts := []trace.SpanStartOption{
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(attrs...),
	}

	var remoteSC trace.SpanContext
	if fn := m.traceExtractors[job.Kind]; fn != nil && len(job.EncodedArgs) > 0 {
		if tpHeader := strings.TrimSpace(fn(job.EncodedArgs)); tpHeader != "" {
			remoteSC = extractRemoteSpanContext(ctx, tpHeader)
		}
	}

	spanCtx, span := telemetry.StartLinkedRootSpan(
		ctx,
		otel.Tracer("kernel/jobs"),
		"river.work/"+job.Kind,
		remoteSC,
		spanOpts...,
	)
	defer span.End()

	start := time.Now()
	err := doInner(spanCtx)
	durSeconds := time.Since(start).Seconds()

	m.ensureInstruments()
	metricOpt := metric.WithAttributes(attrs...)
	if m.durationHist != nil {
		m.durationHist.Record(spanCtx, durSeconds, metricOpt)
	}

	if err != nil {
		if m.errorCounter != nil {
			m.errorCounter.Add(spanCtx, 1, metricOpt)
		}
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

func buildRiverConfig(reg *Registry, cfg WorkerConfig) (*river.Config, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	qCfg := make(map[string]river.QueueConfig, len(reg.queues))
	for name, maxW := range reg.queues {
		workers := maxW
		if name == river.QueueDefault || workers <= 0 {
			workers = cfg.DefaultQueueWorkers
		}
		qCfg[name] = river.QueueConfig{MaxWorkers: workers}
	}
	for name, overrideW := range cfg.QueueWorkers {
		if _, ok := qCfg[name]; !ok {
			return nil, fmt.Errorf("jobs: queue_workers configures unregistered queue %q", name)
		}
		qCfg[name] = river.QueueConfig{MaxWorkers: overrideW}
	}

	return &river.Config{
		Queues:               qCfg,
		Workers:              reg.Workers(),
		Middleware:           []rivertype.Middleware{newOTelWorkerMiddleware(reg)},
		PollOnly:             true, // Mandatory for PgBouncer Transaction Pooling compatibility.
		FetchPollInterval:    cfg.FetchPollInterval,
		FetchCooldown:        cfg.FetchCooldown,
		JobTimeout:           cfg.JobTimeout,
		RescueStuckJobsAfter: cfg.RescueStuckJobsAfter,
		SoftStopTimeout:      cfg.DrainTimeout,
	}, nil
}

const riverRoleGrantsSQL = `
DO $$
DECLARE
    tbl RECORD;
    seq RECORD;
    rw_role TEXT;
BEGIN
    FOR tbl IN
        SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename LIKE 'river_%'
    LOOP
        FOREACH rw_role IN ARRAY ARRAY['role_app_tenant', 'role_worker']
        LOOP
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = rw_role) THEN
                EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO %I', tbl.tablename, rw_role);
            END IF;
        END LOOP;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'role_admin_ro') THEN
            EXECUTE format('GRANT SELECT ON TABLE public.%I TO role_admin_ro', tbl.tablename);
        END IF;
    END LOOP;

    FOR seq IN
        SELECT sequencename FROM pg_sequences WHERE schemaname = 'public' AND sequencename LIKE 'river_%'
    LOOP
        FOREACH rw_role IN ARRAY ARRAY['role_app_tenant', 'role_worker']
        LOOP
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = rw_role) THEN
                EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE public.%I TO %I', seq.sequencename, rw_role);
            END IF;
        END LOOP;
    END LOOP;
END
$$;`

// MigrateSchema applies River's internal schema migrations using migratorPool
// and grants least-privilege River table/sequence access to non-superuser runtime roles.
func MigrateSchema(ctx context.Context, migratorPool *pgxpool.Pool) error {
	migrator, err := rivermigrate.New(riverpgxv5.New(migratorPool), nil)
	if err != nil {
		return fmt.Errorf("jobs: create river migrator: %w", err)
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return fmt.Errorf("jobs: migrate river schema: %w", err)
	}
	if _, err := migratorPool.Exec(ctx, riverRoleGrantsSQL); err != nil {
		return fmt.Errorf("jobs: grant river runtime privileges: %w", err)
	}
	return nil
}

// Client wraps a *river.Client[pgx.Tx] bound to the primary OLTP database pool.
type Client struct {
	river        *river.Client[pgx.Tx]
	drainTimeout time.Duration
}

// NewInsertOnlyClient creates a lightweight insert-only River client for API processes.
func NewInsertOnlyClient(pool *db.Pool) (*Client, error) {
	rc, err := river.NewClient(riverpgxv5.New(pool.RawPool()), &river.Config{})
	if err != nil {
		return nil, fmt.Errorf("jobs: new insert-only river client: %w", err)
	}
	return &Client{river: rc, drainTimeout: DefaultWorkerConfig().DrainTimeout}, nil
}

// NewEnqueuer creates a lightweight insert-only River job Enqueuer bound to pool.
func NewEnqueuer(pool *db.Pool) (*Client, error) {
	return NewInsertOnlyClient(pool)
}

// NewWorkerClient creates a PollOnly (PgBouncer-compatible) River worker client with all WorkerConfig fields
// and OpenTelemetry consumer tracing/metrics middleware wired.
func NewWorkerClient(pool *db.Pool, reg *Registry, cfg WorkerConfig) (*Client, error) {
	riverCfg, err := buildRiverConfig(reg, cfg)
	if err != nil {
		return nil, err
	}
	rc, err := river.NewClient(riverpgxv5.New(pool.RawPool()), riverCfg)
	if err != nil {
		return nil, fmt.Errorf("jobs: new worker river client: %w", err)
	}
	return &Client{
		river:        rc,
		drainTimeout: cfg.DrainTimeout,
	}, nil
}

// Start begins background River polling.
func (c *Client) Start(ctx context.Context) error {
	return c.river.Start(ctx)
}

// Stop drains in-flight jobs within the configured DrainTimeout using context.WithoutCancel
// so SIGTERM does not abort graceful drain prematurely.
func (c *Client) Stop(ctx context.Context) error {
	budget := c.drainTimeout
	if budget <= 0 {
		budget = DefaultWorkerConfig().DrainTimeout
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	return c.river.Stop(drainCtx)
}

// InsertTx enqueues a River job inside the caller's opaque db.Tx.
func (c *Client) InsertTx(ctx context.Context, tx db.Tx, args JobArgs, opts *InsertOpts) error {
	var rOpts *river.InsertOpts
	if opts != nil {
		rOpts = &river.InsertOpts{
			Queue:       opts.Queue,
			MaxAttempts: opts.MaxAttempts,
			Priority:    opts.Priority,
			ScheduledAt: opts.ScheduledAt,
		}
	}
	pgxTx := raw.UnwrapTx(tx)
	if _, err := c.river.InsertTx(ctx, pgxTx, args, rOpts); err != nil {
		return fmt.Errorf("jobs: InsertTx (%s): %w", args.Kind(), err)
	}
	return nil
}
