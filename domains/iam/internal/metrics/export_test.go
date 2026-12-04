package metrics

import "context"

// SetLeaderLocker overrides the per-tick advisory lock acquirer in unit tests.
func (r *Recorder) SetLeaderLocker(fn func(ctx context.Context, lockName string, fn func(context.Context) error) (bool, error)) {
	r.leaderLock = fn
}
