package jobs_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	notifjobs "github.com/felinics/memoh/v2/domains/notifications/internal/jobs"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	kerneljobs "github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
)

type fakeProcessor struct {
	critAttempts     int
	critErr          error
	critErrFn        func(attempt int) error
	critDiscarded    []string
	defaultAttempts  int
	defaultErr       error
	defaultErrFn     func(attempt int) error
	defaultDiscarded []string
	remainingExpired int64
}

func (p *fakeProcessor) ProcessCriticalEmailJobAt(_ context.Context, _ ports.CriticalEmailJobArgs, _ time.Time) error {
	p.critAttempts++
	if p.critErrFn != nil {
		return p.critErrFn(p.critAttempts)
	}
	return p.critErr
}

func (p *fakeProcessor) ProcessDefaultEmailJobAt(_ context.Context, _ ports.DefaultEmailJobArgs, _ time.Time) error {
	p.defaultAttempts++
	if p.defaultErrFn != nil {
		return p.defaultErrFn(p.defaultAttempts)
	}
	return p.defaultErr
}

func (p *fakeProcessor) RecordCriticalDeliveryFailed(_ context.Context, args ports.CriticalEmailJobArgs, _ error) error {
	p.critDiscarded = append(p.critDiscarded, args.DedupKey)
	return nil
}

func (p *fakeProcessor) RecordDefaultDeliveryFailed(_ context.Context, args ports.DefaultEmailJobArgs, _ error) error {
	p.defaultDiscarded = append(p.defaultDiscarded, args.DedupKey)
	return nil
}

func (p *fakeProcessor) PurgeOperationalStateBatch(_ context.Context, _ time.Time, batchLimit int) (int64, error) {
	if p.remainingExpired <= 0 || batchLimit <= 0 {
		return 0, nil
	}
	n := min(p.remainingExpired, int64(batchLimit))
	p.remainingExpired -= n
	return n, nil
}

func TestRegisterValidatesAndExecutesDrainWithOnDiscard(t *testing.T) {
	t.Parallel()

	proc := &fakeProcessor{
		critErr:    errors.New("transient smtp error"),
		defaultErr: kerneljobs.Cancel(errors.New("deterministic decode error")),
	}
	reg := kerneljobs.NewRegistry()
	notifjobs.Register(reg, proc, notifjobs.Options{})

	if err := reg.Validate(10 * time.Minute); err != nil {
		t.Fatalf("Registry.Validate failed: %v", err)
	}
	queues := reg.Queues()
	for _, q := range []string{public.CriticalQueue, public.DefaultQueue, kerneljobs.QueueMaintenance} {
		if queues[q] <= 0 {
			t.Fatalf("expected queue %q registered, got %+v", q, queues)
		}
	}
	if !slices.Contains(reg.PeriodicIDs(), ports.PeriodicCleanupID) {
		t.Fatalf("expected periodic cleanup ID %q, got %v", ports.PeriodicCleanupID, reg.PeriodicIDs())
	}

	fakeEnq := jobstest.NewFakeEnqueuer(reg)
	if err := fakeEnq.Insert(t.Context(), ports.CriticalEmailJobArgs{DedupKey: "crit:1"}, nil); err != nil {
		t.Fatalf("Insert critical: %v", err)
	}
	if err := fakeEnq.Insert(t.Context(), ports.DefaultEmailJobArgs{DedupKey: "def:1"}, nil); err != nil {
		t.Fatalf("Insert default: %v", err)
	}

	steps, err := jobstest.Drain(t.Context(), reg, fakeEnq, 20)
	if !errors.Is(err, proc.critErr) || !kerneljobs.IsCancel(err) {
		t.Fatalf("expected joined critical + cancel errors from Drain, got %v", err)
	}
	if steps != 4 {
		t.Fatalf("steps = %d, want 4 (3 critical attempts + 1 cancelled default attempt)", steps)
	}
	if proc.critAttempts != 3 || !slices.Equal(proc.critDiscarded, []string{"crit:1"}) {
		t.Fatalf("critical attempts=%d discarded=%v, want 3 and [crit:1]", proc.critAttempts, proc.critDiscarded)
	}
	if proc.defaultAttempts != 1 || !slices.Equal(proc.defaultDiscarded, []string{"def:1"}) {
		t.Fatalf("default attempts=%d discarded=%v, want 1 and [def:1]", proc.defaultAttempts, proc.defaultDiscarded)
	}
}

func TestPeriodicCleanupContract(t *testing.T) {
	t.Parallel()

	proc := &fakeProcessor{}
	jobstest.AssertCleanupContract(t, jobstest.CleanupContract{
		BuildSpec: func(batchLimit, maxBatches int) kerneljobs.CleanupSpec {
			return notifjobs.BuildCleanupSpec(proc, notifjobs.Options{
				CleanupInterval:   time.Hour,
				CleanupTimeout:    30 * time.Second,
				CleanupBatchLimit: batchLimit,
				CleanupMaxBatches: maxBatches,
			})
		},
		SeedExpired: func(_ *testing.T, count int) {
			proc.remainingExpired = int64(count)
		},
		CountRemaining: func(_ *testing.T) int64 {
			return proc.remainingExpired
		},
		BatchLimit: 3,
		MaxBatches: 2,
	})
}

func TestRateLimitedProviderErrorSnoozesWithoutBurningAttempts(t *testing.T) {
	t.Parallel()

	// 1. Joined KindRateLimited with positive RetryAfter (matching email/delivery.go errors.Join) translates into Snooze.
	rateLimitedJoined := errors.Join(
		apperr.New(apperr.KindRateLimited, "provider.rate_limited", "HTTP 429 rate limited").WithRetryAfter(12*time.Second),
		nil,
	)
	proc := &fakeProcessor{
		critErr:    rateLimitedJoined,
		defaultErr: rateLimitedJoined,
	}
	reg := kerneljobs.NewRegistry()
	notifjobs.Register(reg, proc, notifjobs.Options{})

	critErr := reg.Execute(t.Context(), ports.CriticalEmailJobArgs{DedupKey: "crit:rl"}, kerneljobs.ExecMeta{
		Attempt:     ports.CriticalEmailMaxAttempts,
		MaxAttempts: ports.CriticalEmailMaxAttempts,
	})
	if !kerneljobs.IsSnooze(critErr) || len(proc.critDiscarded) != 0 {
		t.Fatalf("critical rate-limited err = %v discarded=%v, want jobs.Snooze with 0 discards", critErr, proc.critDiscarded)
	}
	defErr := reg.Execute(t.Context(), ports.DefaultEmailJobArgs{DedupKey: "def:rl"}, kerneljobs.ExecMeta{
		Attempt:     ports.DefaultEmailMaxAttempts,
		MaxAttempts: ports.DefaultEmailMaxAttempts,
	})
	if !kerneljobs.IsSnooze(defErr) || len(proc.defaultDiscarded) != 0 {
		t.Fatalf("default rate-limited err = %v discarded=%v, want jobs.Snooze with 0 discards", defErr, proc.defaultDiscarded)
	}

	// 2. Snoozing more times than MaxAttempts completes cleanly via Drain without burning attempts or discarding.
	drainProc := &fakeProcessor{
		critErrFn: func(call int) error {
			if call <= 5 {
				return rateLimitedJoined
			}
			return nil
		},
		defaultErrFn: func(call int) error {
			if call <= 5 {
				return rateLimitedJoined
			}
			return nil
		},
	}
	drainReg := kerneljobs.NewRegistry()
	notifjobs.Register(drainReg, drainProc, notifjobs.Options{})
	enq := jobstest.NewFakeEnqueuer(drainReg)
	if err := enq.Insert(t.Context(), ports.CriticalEmailJobArgs{DedupKey: "crit:drain-rl"}, nil); err != nil {
		t.Fatalf("Insert critical: %v", err)
	}
	if err := enq.Insert(t.Context(), ports.DefaultEmailJobArgs{DedupKey: "def:drain-rl"}, nil); err != nil {
		t.Fatalf("Insert default: %v", err)
	}
	steps, err := jobstest.Drain(t.Context(), drainReg, enq, 20)
	if err != nil {
		t.Fatalf("Drain after rate-limit snoozes failed: %v", err)
	}
	if steps != 12 || drainProc.critAttempts != 6 || drainProc.defaultAttempts != 6 ||
		len(drainProc.critDiscarded) != 0 || len(drainProc.defaultDiscarded) != 0 {
		t.Fatalf("unexpected snooze drain outcome: steps=%d crit=%d def=%d critDisc=%v defDisc=%v",
			steps, drainProc.critAttempts, drainProc.defaultAttempts, drainProc.critDiscarded, drainProc.defaultDiscarded)
	}

	// 3. KindRateLimited without positive RetryAfter does NOT snooze; Cancel wrapping rate-limited stays cancelled.
	noRetryProc := &fakeProcessor{
		critErr:    apperr.New(apperr.KindRateLimited, "provider.rate_limited", "HTTP 429 without Retry-After"),
		defaultErr: kerneljobs.Cancel(rateLimitedJoined),
	}
	noRetryReg := kerneljobs.NewRegistry()
	notifjobs.Register(noRetryReg, noRetryProc, notifjobs.Options{})

	gotNoRetry := noRetryReg.Execute(t.Context(), ports.CriticalEmailJobArgs{DedupKey: "crit:no-retry-after"}, kerneljobs.ExecMeta{
		Attempt:     1,
		MaxAttempts: ports.CriticalEmailMaxAttempts,
	})
	if kerneljobs.IsSnooze(gotNoRetry) || gotNoRetry == nil {
		t.Fatalf("expected non-snoozed retryable error when RetryAfter==0, got %v", gotNoRetry)
	}
	gotCancelled := noRetryReg.Execute(t.Context(), ports.DefaultEmailJobArgs{DedupKey: "def:cancel-rl"}, kerneljobs.ExecMeta{
		Attempt:     1,
		MaxAttempts: ports.DefaultEmailMaxAttempts,
	})
	if !kerneljobs.IsCancel(gotCancelled) || kerneljobs.IsSnooze(gotCancelled) {
		t.Fatalf("expected Cancel to take precedence over Snooze, got %v", gotCancelled)
	}
}
