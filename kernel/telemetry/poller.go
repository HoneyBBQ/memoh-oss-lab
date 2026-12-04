package telemetry

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

const (
	defaultPollerInterval     = 15 * time.Second
	defaultPollerQueryTimeout = 2 * time.Second
)

// PolledSnapshot periodically samples a state snapshot in the background under a
// tracing-suppressed, timeout-bounded context and exposes lock-free reads for
// OpenTelemetry ObservableGauge callbacks.
type PolledSnapshot[T any] struct {
	interval     time.Duration
	queryTimeout time.Duration
	logger       *slog.Logger
	fn           func(context.Context) (T, error)
	snapshot     atomic.Pointer[T]
}

// NewPolledSnapshot constructs a PolledSnapshot that polls fn at interval using queryTimeout per sample.
// Non-positive interval or queryTimeout falls back to production defaults (15s and 2s respectively).
func NewPolledSnapshot[T any](
	interval, queryTimeout time.Duration,
	logger *slog.Logger,
	fn func(context.Context) (T, error),
) *PolledSnapshot[T] {
	if interval <= 0 {
		interval = defaultPollerInterval
	}
	if queryTimeout <= 0 {
		queryTimeout = defaultPollerQueryTimeout
	}
	return &PolledSnapshot[T]{
		interval:     interval,
		queryTimeout: queryTimeout,
		logger:       logger,
		fn:           fn,
	}
}

// SampleOnce executes fn under a SuppressTracing + queryTimeout context and stores the snapshot atomically.
func (p *PolledSnapshot[T]) SampleOnce(ctx context.Context) error {
	if p == nil || p.fn == nil {
		return nil
	}
	qCtx, cancel := context.WithTimeout(SuppressTracing(ctx), p.queryTimeout)
	defer cancel()

	val, err := p.fn(qCtx)
	if err != nil {
		return err
	}
	p.snapshot.Store(&val)
	return nil
}

// Load returns the most recently sampled snapshot value without blocking.
// ok is false until at least one SampleOnce call succeeds.
func (p *PolledSnapshot[T]) Load() (T, bool) {
	var zero T
	if p == nil {
		return zero, false
	}
	ptr := p.snapshot.Load()
	if ptr == nil {
		return zero, false
	}
	return *ptr, true
}

// Run performs an initial SampleOnce and then polls periodically until ctx is canceled,
// logging transient sampling failures via logger.WarnContext without aborting.
func (p *PolledSnapshot[T]) Run(ctx context.Context, name string) error {
	if p == nil || ctx == nil {
		return nil
	}
	defer RecoverGoroutine(ctx, p.logger, "poller."+name)

	p.sampleAndLog(ctx, name)

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			p.sampleAndLog(ctx, name)
		}
	}
}

func (p *PolledSnapshot[T]) sampleAndLog(ctx context.Context, name string) {
	if err := p.SampleOnce(ctx); err != nil && ctx.Err() == nil && p.logger != nil {
		p.logger.WarnContext(
			ctx,
			"polled_snapshot_sample_failed",
			slog.String("collector", name),
			slog.String("error", err.Error()),
		)
	}
}
