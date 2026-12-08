package shared

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	// SettingsInvalidateChannel is the unprefixed Redis Pub/Sub topic used to broadcast IAM settings updates across replicas.
	SettingsInvalidateChannel = "iam:settings:invalidate"

	defaultAdmissionCacheTTL       = 10 * time.Second
	defaultAdmissionErrorBackoff   = 2 * time.Second
	defaultAdmissionRefreshTimeout = 5 * time.Second
)

type cachedAdmissionSnapshot struct {
	override  *public.AdmissionMode
	revision  int64
	fetchedAt time.Time
}

// AdmissionResolver resolves the active customer admission mode by layering persisted
// public.iam_settings overrides on top of the startup configured default, with lock-free
// in-memory caching, DB-revision monotonic coherence, short-TTL fallback polling, and
// optional Redis Pub/Sub invalidation.
type AdmissionResolver struct {
	configured public.AdmissionMode
	repo       ports.SettingsRepository
	reader     db.GlobalReader
	crossRead  db.CrossTenantReader
	redis      *redis.Client
	clock      Clock
	logger     *slog.Logger
	cacheTTL   time.Duration

	snap       atomic.Pointer[cachedAdmissionSnapshot]
	refreshMu  sync.Mutex // serializes non-transactional DB reloads only; never acquired by transactional callers
	snapMu     sync.Mutex // guards in-memory appliedRev / lastErrAt / snap updates (zero I/O inside lock)
	appliedRev int64
	lastErrAt  time.Time
}

// AdmissionResolverDeps configures an AdmissionResolver instance.
type AdmissionResolverDeps struct {
	Configured public.AdmissionMode
	Repo       ports.SettingsRepository
	Reader     db.GlobalReader
	CrossRead  db.CrossTenantReader
	Redis      *redis.Client
	Clock      Clock
	Logger     *slog.Logger
	CacheTTL   time.Duration
}

// NewAdmissionResolver constructs an AdmissionResolver with normalized configured defaults.
func NewAdmissionResolver(d AdmissionResolverDeps) *AdmissionResolver {
	configured := d.Configured
	if !configured.Valid() {
		configured = public.AdmissionOpen
	}
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	ttl := d.CacheTTL
	if ttl <= 0 {
		ttl = defaultAdmissionCacheTTL
	}
	return &AdmissionResolver{
		configured: configured,
		repo:       d.Repo,
		reader:     d.Reader,
		crossRead:  d.CrossRead,
		redis:      d.Redis,
		clock:      d.Clock,
		logger:     logger,
		cacheTTL:   ttl,
	}
}

// ConfiguredMode returns the normalized startup deployment default admission mode.
func (r *AdmissionResolver) ConfiguredMode() public.AdmissionMode {
	if r == nil || !r.configured.Valid() {
		return public.AdmissionOpen
	}
	return r.configured
}

// ResolveSettings merges a persisted IAMSettings row (if any) with the configured default.
func (r *AdmissionResolver) ResolveSettings(row ports.IAMSettings, found bool) public.AdmissionSettings {
	configured := r.ConfiguredMode()
	out := public.AdmissionSettings{
		EffectiveMode:  configured,
		ConfiguredMode: configured,
	}
	if !found {
		return out
	}
	if row.AdmissionMode != nil && row.AdmissionMode.Valid() {
		mode := *row.AdmissionMode
		out.EffectiveMode = mode
		out.OverrideMode = &mode
		out.Overridden = true
	}
	if row.UpdatedByStaffID != nil {
		out.UpdatedByStaffID = new(*row.UpdatedByStaffID)
	}
	out.UpdatedAt = row.UpdatedAt.UTC()
	return out
}

// EffectiveMode returns the currently active admission mode using the in-memory atomic cache,
// performing a coalesced, caller-cancel-immune non-transactional refresh when uninitialized or expired.
func (r *AdmissionResolver) EffectiveMode(ctx context.Context) public.AdmissionMode {
	if r == nil {
		return public.AdmissionOpen
	}
	if !r.hasStore() {
		return r.modeFromSnapshot(r.snap.Load())
	}
	now := r.clock.Now()
	if snap := r.snap.Load(); snap != nil && now.Sub(snap.fetchedAt) < r.cacheTTL {
		return r.modeFromSnapshot(snap)
	}
	if err := r.refreshNonTxIfStale(ctx); err != nil && ctx.Err() == nil {
		r.logger.LogAttrs(ctx, slog.LevelWarn, "iam_admission_settings_refresh_failed", safeAdmissionErrorAttrs(err)...)
	}
	return r.modeFromSnapshot(r.snap.Load())
}

// EffectiveModeWithReader returns the currently active admission mode using the in-memory atomic cache,
// performing any cold or expired reload strictly through callerReader (an active db.GlobalTx or db.Tx)
// without touching refreshMu or opening a second pool connection. Any DB error on callerReader is
// returned to the caller so an aborted PostgreSQL transaction (SQLSTATE 25P02) is never silently ignored.
func (r *AdmissionResolver) EffectiveModeWithReader(ctx context.Context, callerReader db.GlobalReader) (public.AdmissionMode, error) {
	if r == nil {
		return public.AdmissionOpen, nil
	}
	if r.repo == nil || callerReader == nil {
		return r.EffectiveMode(ctx), nil
	}
	now := r.clock.Now()
	if snap := r.snap.Load(); snap != nil && now.Sub(snap.fetchedAt) < r.cacheTTL {
		return r.modeFromSnapshot(snap), nil
	}
	row, found, err := r.repo.GetIAMSettings(ctx, callerReader)
	if err != nil {
		return "", err
	}
	r.commitRow(row, found)
	return r.modeFromSnapshot(r.snap.Load()), nil
}

// Refresh forces a serialized reload of public.iam_settings into the in-memory cache.
func (r *AdmissionResolver) Refresh(ctx context.Context) error {
	if r == nil || !r.hasStore() {
		return nil
	}
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	row, found, err := r.loadFromStore(ctx)
	if err != nil {
		r.recordError(ctx, err)
		return err
	}
	r.commitRow(row, found)
	return nil
}

// ApplyCommitted updates the local in-memory snapshot immediately after a committed DB upsert,
// rejecting lower revisions so reordered post-commit callbacks or slow polls can never revert newer writes.
func (r *AdmissionResolver) ApplyCommitted(override *public.AdmissionMode, revision int64) {
	if r == nil {
		return
	}
	r.snapMu.Lock()
	defer r.snapMu.Unlock()
	if revision > 0 && revision < r.appliedRev {
		return
	}
	var cp *public.AdmissionMode
	if override != nil && override.Valid() {
		m := *override
		cp = &m
	}
	nextRev := max(r.appliedRev, revision)
	r.snap.Store(&cachedAdmissionSnapshot{
		override:  cp,
		revision:  nextRev,
		fetchedAt: r.clock.Now(),
	})
	r.appliedRev = nextRev
	r.lastErrAt = time.Time{}
}

// PublishInvalidate broadcasts a best-effort Redis Pub/Sub invalidation signal to peer replicas.
func (r *AdmissionResolver) PublishInvalidate(ctx context.Context) {
	if r == nil || r.redis == nil {
		return
	}
	pubCtx := context.WithoutCancel(ctx)
	if err := r.redis.Publish(pubCtx, SettingsInvalidateChannel, "refresh"); err != nil {
		r.logger.LogAttrs(pubCtx, slog.LevelWarn, "iam_settings_invalidation_publish_failed", safeAdmissionErrorAttrs(err)...)
	}
}

// RunBackground runs initial settings loading, Redis Pub/Sub invalidation subscription (when wired),
// and periodic PostgreSQL fallback polling until ctx is canceled.
func (r *AdmissionResolver) RunBackground(ctx context.Context) error {
	if r == nil || !r.hasStore() {
		return nil
	}
	if err := r.Refresh(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		r.logger.LogAttrs(ctx, slog.LevelWarn, "iam_settings_startup_refresh_failed", safeAdmissionErrorAttrs(err)...)
	}

	subCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	if r.redis != nil {
		wg.Go(func() {
			defer telemetry.RecoverGoroutine(subCtx, r.logger, "iam.settings_invalidate_subscriber")
			r.runInvalidateSubscriber(subCtx)
		})
	}
	defer func() {
		cancel()
		wg.Wait()
	}()

	ticker := time.NewTicker(r.cacheTTL)
	defer ticker.Stop()
	for {
		select {
		case <-subCtx.Done():
			return nil
		case <-ticker.C:
			if err := r.Refresh(subCtx); err != nil && subCtx.Err() == nil {
				r.logger.LogAttrs(subCtx, slog.LevelWarn, "iam_settings_poll_refresh_failed", safeAdmissionErrorAttrs(err)...)
			}
		}
	}
}

func (r *AdmissionResolver) refreshNonTxIfStale(ctx context.Context) error {
	snap := r.snap.Load()
	if snap != nil {
		if !r.refreshMu.TryLock() {
			return nil
		}
	} else {
		r.refreshMu.Lock()
	}
	defer r.refreshMu.Unlock()

	now := r.clock.Now()
	if cur := r.snap.Load(); cur != nil && now.Sub(cur.fetchedAt) < r.cacheTTL {
		return nil
	}
	if r.inErrorBackoff(now) {
		return nil
	}

	// Detach from caller cancellation with a bounded timeout so an unauthenticated client
	// disconnecting mid-request cannot abort or poison the shared cache refresh.
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultAdmissionRefreshTimeout)
	defer cancel()

	row, found, err := r.loadFromStore(loadCtx)
	if err != nil {
		r.recordError(loadCtx, err)
		return err
	}
	r.commitRow(row, found)
	return nil
}

func (r *AdmissionResolver) inErrorBackoff(now time.Time) bool {
	r.snapMu.Lock()
	defer r.snapMu.Unlock()
	return !r.lastErrAt.IsZero() && now.Sub(r.lastErrAt) < defaultAdmissionErrorBackoff
}

func (r *AdmissionResolver) recordError(ctx context.Context, err error) {
	if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled {
		return
	}
	r.snapMu.Lock()
	r.lastErrAt = r.clock.Now()
	r.snapMu.Unlock()
}

func (r *AdmissionResolver) commitRow(row ports.IAMSettings, found bool) {
	r.snapMu.Lock()
	defer r.snapMu.Unlock()

	var (
		override *public.AdmissionMode
		rev      int64
	)
	if found {
		rev = row.Revision
		if rev < r.appliedRev {
			return
		}
		if row.AdmissionMode != nil && row.AdmissionMode.Valid() {
			m := *row.AdmissionMode
			override = &m
		}
	} else if r.appliedRev > 0 {
		// Never revert an already-persisted singleton row back to "missing" on a stale read.
		return
	}
	r.snap.Store(&cachedAdmissionSnapshot{
		override:  override,
		revision:  rev,
		fetchedAt: r.clock.Now(),
	})
	r.appliedRev = rev
	r.lastErrAt = time.Time{}
}

func (r *AdmissionResolver) runInvalidateSubscriber(subCtx context.Context) {
	err := r.redis.SubscribeLoop(
		subCtx,
		SettingsInvalidateChannel,
		func(msgCtx context.Context, _ string) {
			if rErr := r.Refresh(msgCtx); rErr != nil && subCtx.Err() == nil {
				r.logger.LogAttrs(msgCtx, slog.LevelWarn, "iam_settings_invalidation_refresh_failed", safeAdmissionErrorAttrs(rErr)...)
			}
		},
		func(recCtx context.Context) {
			if rErr := r.Refresh(recCtx); rErr != nil && subCtx.Err() == nil {
				r.logger.LogAttrs(recCtx, slog.LevelWarn, "iam_settings_reconnect_refresh_failed", safeAdmissionErrorAttrs(rErr)...)
			}
		},
	)
	if err != nil && subCtx.Err() == nil {
		r.logger.LogAttrs(subCtx, slog.LevelWarn, "iam_settings_subscribe_stopped", safeAdmissionErrorAttrs(err)...)
	}
}

func (r *AdmissionResolver) loadFromStore(ctx context.Context) (ports.IAMSettings, bool, error) {
	if r.reader != nil {
		return r.repo.GetIAMSettings(ctx, r.reader)
	}
	if r.crossRead != nil {
		var (
			row   ports.IAMSettings
			found bool
		)
		err := r.crossRead.WithinCrossTenantRead(ctx, func(rCtx context.Context, gr db.GlobalReader) error {
			var qErr error
			row, found, qErr = r.repo.GetIAMSettings(rCtx, gr)
			return qErr
		})
		return row, found, err
	}
	return ports.IAMSettings{}, false, nil
}

func (r *AdmissionResolver) hasStore() bool {
	return r.repo != nil && (r.reader != nil || r.crossRead != nil)
}

func (r *AdmissionResolver) modeFromSnapshot(snap *cachedAdmissionSnapshot) public.AdmissionMode {
	if snap != nil && snap.override != nil && snap.override.Valid() {
		return *snap.override
	}
	return r.ConfiguredMode()
}

func safeAdmissionErrorAttrs(err error) []slog.Attr {
	if ae, ok := errors.AsType[*apperr.Error](err); ok {
		return []slog.Attr{
			slog.String("error_kind", ae.Kind.String()),
			slog.String("error_code", ae.Code),
		}
	}
	return []slog.Attr{
		slog.String("error_kind", "internal"),
		slog.Bool("context_canceled", errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)),
	}
}
