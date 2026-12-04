// Package jobs wires the isolated notifications_critical, notifications_default, and periodic maintenance cleanup
// workers strictly through the kernel/jobs facade (zero direct river imports).
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	kerneljobs "github.com/felinics/memoh/v2/kernel/jobs"
)

const (
	defaultMaxWorkers            = 8
	defaultCriticalWorkerTimeout = 15 * time.Second
	defaultWorkerTimeout         = 30 * time.Second
	defaultCleanupInterval       = time.Hour
	defaultCleanupTimeout        = 30 * time.Second
	defaultCleanupBatchLimit     = 2000
	defaultCleanupMaxBatches     = 10
)

// EmailJobProcessor is the narrow email service contract executed by notifications background workers.
type EmailJobProcessor interface {
	ProcessCriticalEmailJobAt(ctx context.Context, args ports.CriticalEmailJobArgs, enqueuedAt time.Time) error
	ProcessDefaultEmailJobAt(ctx context.Context, args ports.DefaultEmailJobArgs, enqueuedAt time.Time) error
	RecordCriticalDeliveryFailed(ctx context.Context, args ports.CriticalEmailJobArgs, lastErr error) error
	RecordDefaultDeliveryFailed(ctx context.Context, args ports.DefaultEmailJobArgs, lastErr error) error
	PurgeOperationalStateBatch(ctx context.Context, now time.Time, batchLimit int) (int64, error)
}

// Options configures notifications worker queue concurrency, attempt timeouts, and bounded periodic cleanup.
type Options struct {
	CriticalMaxWorkers    int
	DefaultMaxWorkers     int
	CriticalWorkerTimeout time.Duration
	DefaultWorkerTimeout  time.Duration
	CleanupInterval       time.Duration
	CleanupTimeout        time.Duration
	CleanupBatchLimit     int
	CleanupMaxBatches     int
	Now                   func() time.Time
}

// Register mounts notifications_critical, notifications_default, and Type 2 maintenance periodic cleanup onto reg.
func Register(reg *kerneljobs.Registry, proc EmailJobProcessor, opts Options) {
	if reg == nil || proc == nil {
		return
	}
	cfg := normalizeOptions(opts)

	reg.DefineQueue(public.CriticalQueue, cfg.CriticalMaxWorkers)
	reg.DefineQueue(public.DefaultQueue, cfg.DefaultMaxWorkers)

	kerneljobs.RegisterTask(reg, kerneljobs.TaskSpec[ports.CriticalEmailJobArgs]{
		Timeout:  cfg.CriticalWorkerTimeout,
		Recovery: kerneljobs.Recovery{Kind: kerneljobs.RecoveryOnDiscard},
		Handle: func(ctx context.Context, job kerneljobs.Job[ports.CriticalEmailJobArgs]) error {
			return classifyDeliveryError(proc.ProcessCriticalEmailJobAt(ctx, job.Args, job.CreatedAt))
		},
		OnDiscard: func(ctx context.Context, job kerneljobs.Job[ports.CriticalEmailJobArgs], lastErr error) error {
			return proc.RecordCriticalDeliveryFailed(ctx, job.Args, lastErr)
		},
	})

	kerneljobs.RegisterTask(reg, kerneljobs.TaskSpec[ports.DefaultEmailJobArgs]{
		Timeout:  cfg.DefaultWorkerTimeout,
		Recovery: kerneljobs.Recovery{Kind: kerneljobs.RecoveryOnDiscard},
		Handle: func(ctx context.Context, job kerneljobs.Job[ports.DefaultEmailJobArgs]) error {
			return classifyDeliveryError(proc.ProcessDefaultEmailJobAt(ctx, job.Args, job.CreatedAt))
		},
		OnDiscard: func(ctx context.Context, job kerneljobs.Job[ports.DefaultEmailJobArgs], lastErr error) error {
			return proc.RecordDefaultDeliveryFailed(ctx, job.Args, lastErr)
		},
	})

	kerneljobs.RegisterPeriodicCleanup(reg, BuildCleanupSpec(proc, cfg))
}

// BuildCleanupSpec constructs the Type 2 maintenance CleanupSpec for notifications operational state purging.
func BuildCleanupSpec(proc EmailJobProcessor, opts Options) kerneljobs.CleanupSpec {
	cfg := normalizeOptions(opts)
	return kerneljobs.CleanupSpec{
		ID:          ports.PeriodicCleanupID,
		Interval:    cfg.CleanupInterval,
		Timeout:     cfg.CleanupTimeout,
		BatchLimit:  cfg.CleanupBatchLimit,
		MaxBatches:  cfg.CleanupMaxBatches,
		Now:         cfg.Now,
		DeleteBatch: proc.PurgeOperationalStateBatch,
	}
}

func classifyDeliveryError(err error) error {
	if err == nil || kerneljobs.IsCancel(err) || kerneljobs.IsSnooze(err) {
		return err
	}
	if ae, ok := errors.AsType[*apperr.Error](err); ok && ae.Kind == apperr.KindRateLimited && ae.RetryAfter > 0 {
		return kerneljobs.Snooze(ae.RetryAfter)
	}
	return err
}

func normalizeOptions(opts Options) Options {
	if opts.CriticalMaxWorkers <= 0 {
		opts.CriticalMaxWorkers = defaultMaxWorkers
	}
	if opts.DefaultMaxWorkers <= 0 {
		opts.DefaultMaxWorkers = defaultMaxWorkers
	}
	if opts.CriticalWorkerTimeout <= 0 {
		opts.CriticalWorkerTimeout = defaultCriticalWorkerTimeout
	}
	if opts.DefaultWorkerTimeout <= 0 {
		opts.DefaultWorkerTimeout = defaultWorkerTimeout
	}
	if opts.CleanupInterval <= 0 {
		opts.CleanupInterval = defaultCleanupInterval
	}
	if opts.CleanupTimeout <= 0 {
		opts.CleanupTimeout = defaultCleanupTimeout
	}
	if opts.CleanupBatchLimit <= 0 {
		opts.CleanupBatchLimit = defaultCleanupBatchLimit
	}
	if opts.CleanupMaxBatches <= 0 {
		opts.CleanupMaxBatches = defaultCleanupMaxBatches
	}
	return opts
}
