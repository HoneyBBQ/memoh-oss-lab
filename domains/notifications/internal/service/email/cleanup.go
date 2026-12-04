package email

import (
	"context"
	"math"
	"time"
)

// PurgeOperationalStateBatch deletes up to batchLimit expired rows across cooldowns, aged SENT dedup entries,
// and aged delivery logs in bounded batched statements suitable for kernel/jobs.RegisterPeriodicCleanup.
func (s *Service) PurgeOperationalStateBatch(ctx context.Context, now time.Time, batchLimit int) (int64, error) {
	if s.store == nil || s.globalExec == nil || batchLimit <= 0 {
		return 0, nil
	}
	if now.IsZero() {
		now = s.now()
	}

	remaining := min(batchLimit, math.MaxInt32)
	var total int64

	steps := []func(context.Context, int32) (int64, error){
		func(c context.Context, lim int32) (int64, error) {
			return s.store.PurgeExpiredCooldowns(c, s.globalExec, now, lim)
		},
		func(c context.Context, lim int32) (int64, error) {
			return s.store.PurgeAgedDeliveryDedup(c, s.globalExec, now.Add(-s.opts.DedupRetention), lim)
		},
		func(c context.Context, lim int32) (int64, error) {
			return s.store.PurgeAgedDeliveries(c, s.globalExec, now.Add(-s.opts.DeliveryRetention), lim)
		},
	}

	for _, step := range steps {
		if remaining <= 0 {
			break
		}
		deleted, err := step(ctx, int32(remaining))
		if err != nil {
			return total, err
		}
		total += deleted
		remaining -= int(deleted)
	}
	return total, nil
}
