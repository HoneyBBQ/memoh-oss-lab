package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"

	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	// DefaultQueueLagPollInterval is the background sampling cadence for River queue lag metrics.
	DefaultQueueLagPollInterval = 15 * time.Second

	jobsMeterScope                   = "github.com/felinics/memoh/v2/kernel/jobs"
	metricRiverQueueAvailableJobs    = "messaging.river.queue.available_jobs"
	metricRiverQueueOldestAgeSeconds = "messaging.river.queue.oldest_age_seconds"
	metricRiverQueueJobs             = "messaging.river.queue.jobs"
	attrQueueState                   = "state"
	stateAvailable                   = "available"
	stateRunning                     = "running"
	stateRetryable                   = "retryable"
	stateScheduled                   = "scheduled"
	stateDiscarded                   = "discarded"
	defaultQueueLagQueryTimeout      = 2 * time.Second
)

// QueueLagOption customizes QueueLagCollector construction.
type QueueLagOption func(*QueueLagCollector)

// QueueLagSample captures ready-job backlog, oldest ready age, and per-state job counts for a single River queue.
type QueueLagSample struct {
	// Queue is the River queue name.
	Queue string
	// AvailableJobs is the count of ready jobs eligible to run immediately.
	AvailableJobs int64
	// OldestAgeSeconds is the age in seconds of the oldest ready job in the queue.
	OldestAgeSeconds float64
	// StateAvailableJobs is the count of jobs in the River 'available' state.
	StateAvailableJobs int64
	// RunningJobs is the count of jobs in the River 'running' state.
	RunningJobs int64
	// RetryableJobs is the count of jobs in the River 'retryable' state.
	RetryableJobs int64
	// ScheduledJobs is the count of jobs in the River 'scheduled' state.
	ScheduledJobs int64
	// DiscardedJobs is the count of jobs in the River 'discarded' state.
	DiscardedJobs int64
}

// QueueLagCollector periodically samples public.river_job into an atomic snapshot read lock-free by OTel ObservableGauges.
type QueueLagCollector struct {
	reader        db.GlobalReader
	knownQueues   []string
	interval      time.Duration
	logger        *slog.Logger
	meterProvider metric.MeterProvider
	snapshot      atomic.Pointer[[]QueueLagSample]
	registerOnce  sync.Once
	registration  metric.Registration
}

// WithQueueLagMeterProvider overrides the OTel MeterProvider used by QueueLagCollector.
func WithQueueLagMeterProvider(mp metric.MeterProvider) QueueLagOption {
	return func(c *QueueLagCollector) {
		if mp != nil {
			c.meterProvider = mp
		}
	}
}

// NewQueueLagCollector creates a River queue lag collector for queues registered in reg.
func NewQueueLagCollector(
	reader db.GlobalReader,
	reg *Registry,
	interval time.Duration,
	logger *slog.Logger,
	opts ...QueueLagOption,
) *QueueLagCollector {
	if interval <= 0 {
		interval = DefaultQueueLagPollInterval
	}
	var known []string
	if reg != nil {
		for q := range reg.Queues() {
			known = append(known, q)
		}
		slices.Sort(known)
	}
	c := &QueueLagCollector{
		reader:      reader,
		knownQueues: known,
		interval:    interval,
		logger:      logger,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	initial := mergeQueueLagSamples(known, nil)
	c.snapshot.Store(&initial)
	return c
}

// RegisterMetrics registers messaging.river.queue.available_jobs, messaging.river.queue.oldest_age_seconds,
// and messaging.river.queue.jobs on the configured or global OTel MeterProvider. Safe to call multiple times; registers once.
func (c *QueueLagCollector) RegisterMetrics(meter metric.Meter) error {
	if c == nil {
		return nil
	}
	var regErr error
	c.registerOnce.Do(func() {
		if meter == nil {
			if c.meterProvider != nil {
				meter = c.meterProvider.Meter(jobsMeterScope)
			} else {
				meter = otel.Meter(jobsMeterScope)
			}
		}
		availGauge, err := meter.Int64ObservableGauge(
			metricRiverQueueAvailableJobs,
			metric.WithUnit(metricUnitJob),
			metric.WithDescription("Number of ready available jobs waiting in each River queue."),
		)
		if err != nil {
			regErr = fmt.Errorf("jobs: create available_jobs gauge: %w", err)
			return
		}
		ageGauge, err := meter.Float64ObservableGauge(
			metricRiverQueueOldestAgeSeconds,
			metric.WithUnit(metricUnitSeconds),
			metric.WithDescription("Age in seconds of the oldest ready available job in each River queue."),
		)
		if err != nil {
			regErr = fmt.Errorf("jobs: create oldest_age_seconds gauge: %w", err)
			return
		}
		stateGauge, err := meter.Int64ObservableGauge(
			metricRiverQueueJobs,
			metric.WithUnit(metricUnitJob),
			metric.WithDescription("Number of River jobs in each queue broken down by state."),
		)
		if err != nil {
			regErr = fmt.Errorf("jobs: create queue jobs state gauge: %w", err)
			return
		}
		reg, err := meter.RegisterCallback(
			func(_ context.Context, obs metric.Observer) error {
				c.observeSnapshot(obs, availGauge, ageGauge, stateGauge)
				return nil
			},
			availGauge,
			ageGauge,
			stateGauge,
		)
		if err != nil {
			regErr = fmt.Errorf("jobs: register queue lag callback: %w", err)
			return
		}
		c.registration = reg
	})
	return regErr
}

// Unregister detaches the OTel metric callback on shutdown if registered.
func (c *QueueLagCollector) Unregister() error {
	if c == nil || c.registration == nil {
		return nil
	}
	return c.registration.Unregister()
}

// Snapshot returns the most recently sampled queue lag slice.
func (c *QueueLagCollector) Snapshot() []QueueLagSample {
	if c == nil {
		return nil
	}
	ptr := c.snapshot.Load()
	if ptr == nil {
		return nil
	}
	return slices.Clone(*ptr)
}

// SampleOnce queries public.river_job with a tracing-suppressed 2s timeout and updates the atomic snapshot.
func (c *QueueLagCollector) SampleOnce(ctx context.Context) error {
	if c == nil || c.reader == nil {
		return nil
	}
	qCtx, cancel := context.WithTimeout(telemetry.SuppressTracing(ctx), defaultQueueLagQueryTimeout)
	defer cancel()

	samples, err := queryRiverQueueLag(qCtx, c.reader)
	if err != nil {
		return err
	}
	merged := mergeQueueLagSamples(c.knownQueues, samples)
	c.snapshot.Store(&merged)
	return nil
}

// Run registers OTel gauges and polls public.river_job periodically until ctx is canceled.
func (c *QueueLagCollector) Run(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if err := c.RegisterMetrics(nil); err != nil {
		return err
	}
	defer func() { _ = c.Unregister() }()

	if c.reader == nil {
		<-ctx.Done()
		return nil
	}
	if err := c.SampleOnce(ctx); err != nil && ctx.Err() == nil && c.logger != nil {
		c.logger.WarnContext(ctx, "river_queue_lag_sample_failed", slog.String("error", err.Error()))
	}

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := c.SampleOnce(ctx); err != nil && ctx.Err() == nil && c.logger != nil {
				c.logger.WarnContext(ctx, "river_queue_lag_sample_failed", slog.String("error", err.Error()))
			}
		}
	}
}

func queryRiverQueueLag(ctx context.Context, r db.GlobalReader) ([]QueueLagSample, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	const q = `
SELECT
	queue,
	COUNT(*) FILTER (WHERE state = 'available' AND scheduled_at <= now())::bigint AS available_jobs,
	COALESCE(MAX(EXTRACT(EPOCH FROM (now() - scheduled_at))) FILTER (WHERE state = 'available' AND scheduled_at <= now()), 0)::double precision AS oldest_age_seconds,
	COUNT(*) FILTER (WHERE state = 'available')::bigint AS state_available,
	COUNT(*) FILTER (WHERE state = 'running')::bigint AS state_running,
	COUNT(*) FILTER (WHERE state = 'retryable')::bigint AS state_retryable,
	COUNT(*) FILTER (WHERE state = 'scheduled')::bigint AS state_scheduled,
	COUNT(*) FILTER (WHERE state = 'discarded')::bigint AS state_discarded
FROM public.river_job
WHERE state IN ('available', 'running', 'retryable', 'scheduled', 'discarded')
GROUP BY queue`
	rows, err := dbtx.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("jobs: query river queue lag: %w", err)
	}
	defer rows.Close()

	var out []QueueLagSample
	for rows.Next() {
		var item QueueLagSample
		if scanErr := rows.Scan(
			&item.Queue,
			&item.AvailableJobs,
			&item.OldestAgeSeconds,
			&item.StateAvailableJobs,
			&item.RunningJobs,
			&item.RetryableJobs,
			&item.ScheduledJobs,
			&item.DiscardedJobs,
		); scanErr != nil {
			return nil, fmt.Errorf("jobs: scan river queue lag row: %w", scanErr)
		}
		if item.OldestAgeSeconds < 0 {
			item.OldestAgeSeconds = 0
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("jobs: iterate river queue lag rows: %w", err)
	}
	return out, nil
}

func (c *QueueLagCollector) observeSnapshot(
	obs metric.Observer,
	availGauge metric.Int64ObservableGauge,
	ageGauge metric.Float64ObservableGauge,
	stateGauge metric.Int64ObservableGauge,
) {
	snap := c.Snapshot()
	for _, s := range snap {
		qAttr := semconv.MessagingDestinationName(s.Queue)
		obs.ObserveInt64(availGauge, s.AvailableJobs, metric.WithAttributes(qAttr))
		obs.ObserveFloat64(ageGauge, s.OldestAgeSeconds, metric.WithAttributes(qAttr))
		availCount := max(s.StateAvailableJobs, s.AvailableJobs)
		obs.ObserveInt64(stateGauge, availCount, metric.WithAttributes(qAttr, attribute.String(attrQueueState, stateAvailable)))
		obs.ObserveInt64(stateGauge, s.RunningJobs, metric.WithAttributes(qAttr, attribute.String(attrQueueState, stateRunning)))
		obs.ObserveInt64(stateGauge, s.RetryableJobs, metric.WithAttributes(qAttr, attribute.String(attrQueueState, stateRetryable)))
		obs.ObserveInt64(stateGauge, s.ScheduledJobs, metric.WithAttributes(qAttr, attribute.String(attrQueueState, stateScheduled)))
		obs.ObserveInt64(stateGauge, s.DiscardedJobs, metric.WithAttributes(qAttr, attribute.String(attrQueueState, stateDiscarded)))
	}
}

func mergeQueueLagSamples(knownQueues []string, live []QueueLagSample) []QueueLagSample {
	byQueue := make(map[string]QueueLagSample, len(knownQueues)+len(live))
	for _, q := range knownQueues {
		byQueue[q] = QueueLagSample{Queue: q}
	}
	for _, s := range live {
		if s.OldestAgeSeconds < 0 {
			s.OldestAgeSeconds = 0
		}
		byQueue[s.Queue] = s
	}
	keys := make([]string, 0, len(byQueue))
	for q := range byQueue {
		keys = append(keys, q)
	}
	slices.Sort(keys)
	out := make([]QueueLagSample, 0, len(keys))
	for _, q := range keys {
		out = append(out, byQueue[q])
	}
	return out
}
