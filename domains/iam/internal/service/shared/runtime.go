package shared

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/public"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
)

const (
	rateLimitKeyPrefix          = "iam:"
	rateLimitIPSuffix           = ":ip"
	rateLimitEmailSuffix        = ":email"
	publicRateLimitWindow       = 10 * time.Minute
	rateLimitOutcomeUnavailable = "unavailable"
	rateLimitOutcomeLimited     = "limited"
)

// Clock supplies injectable UTC timestamps across IAM services.
type Clock struct {
	nowFn func() time.Time
}

// RateGuard enforces Redis-backed fixed/sliding-window rate limits with OTel instrumentation.
type RateGuard struct {
	limiter  redis.RateLimiter
	metrics  *metrics.Recorder
	settings RateLimitSettings
}

// CriticalMailer enqueues critical transactional emails either atomically inside a PG tx or deferred post-commit.
type CriticalMailer struct {
	critical notif.CriticalDispatcher
	jobs     jobs.Enqueuer
}

// NewClock builds a Clock defaulting to time.Now().UTC().
func NewClock(nowFn func() time.Time) Clock {
	return Clock{nowFn: nowFn}
}

// Now returns the current UTC instant.
func (c Clock) Now() time.Time {
	if c.nowFn != nil {
		return c.nowFn().UTC()
	}
	return time.Now().UTC()
}

// NewRateGuard constructs a RateGuard.
func NewRateGuard(limiter redis.RateLimiter, rec *metrics.Recorder, settings RateLimitSettings) *RateGuard {
	return &RateGuard{limiter: limiter, metrics: rec, settings: settings}
}

// Configured reports whether a backing RateLimiter is wired.
func (g *RateGuard) Configured() bool {
	return g != nil && g.limiter != nil
}

// LimitPublicRequest enforces per-IP and optional per-email rate limits for unauthenticated endpoints.
func (g *RateGuard) LimitPublicRequest(ctx context.Context, operation, ip, email string) error {
	prefix := rateLimitKeyPrefix + operation
	if err := g.AllowBucket(ctx, prefix+rateLimitIPSuffix, domain.RateIPKey(ip), g.settings.PublicIPOrDefault()); err != nil {
		return err
	}
	if email != "" {
		return g.AllowBucket(ctx, prefix+rateLimitEmailSuffix, email, g.settings.PublicEmailOrDefault())
	}
	return nil
}

// LimitPublicRequestWith enforces per-IP and optional per-email rate limits with an explicit limit and window.
func (g *RateGuard) LimitPublicRequestWith(ctx context.Context, operation, ip, email string, limit int64, window time.Duration) error {
	prefix := rateLimitKeyPrefix + operation
	if err := g.AllowRate(ctx, prefix+rateLimitIPSuffix, domain.RateIPKey(ip), limit, window); err != nil {
		return err
	}
	if email != "" {
		return g.AllowRate(ctx, prefix+rateLimitEmailSuffix, email, limit, window)
	}
	return nil
}

// AllowBucket enforces limit within the default 10-minute public window.
func (g *RateGuard) AllowBucket(ctx context.Context, prefix, subject string, limit int64) error {
	return g.AllowRate(ctx, prefix, subject, limit, publicRateLimitWindow)
}

// AllowRate checks limit within window, recording metric decisions on outage or rejection.
func (g *RateGuard) AllowRate(ctx context.Context, prefix, subject string, limit int64, window time.Duration) error {
	if g == nil || g.limiter == nil {
		return NotConfigured("public rate limiter")
	}
	result, err := g.limiter.Allow(ctx, prefix+":"+crypto.SHA256Hex(subject), limit, window)
	if err != nil {
		g.metrics.RecordRateLimit(ctx, prefix, rateLimitOutcomeUnavailable)
		return apperr.Wrap(err, apperr.KindDependency, public.CodeRateLimiterUnavailable, "rate limiter unavailable").WithRetryable(true)
	}
	if !result.Allowed {
		g.metrics.RecordRateLimit(ctx, prefix, rateLimitOutcomeLimited)
		return apperr.New(apperr.KindRateLimited, public.CodeRateLimited, "too many requests").WithRetryAfter(result.RetryAfter)
	}
	return nil
}

// PublicIPLimit returns the configured per-IP rate limit.
func (g *RateGuard) PublicIPLimit() int64 { return g.settings.PublicIPOrDefault() }

// PublicEmailLimit returns the configured per-email rate limit.
func (g *RateGuard) PublicEmailLimit() int64 { return g.settings.PublicEmailOrDefault() }

// AuthActionLimit returns the configured authenticated auth-action rate limit.
func (g *RateGuard) AuthActionLimit() int64 { return g.settings.AuthActionOrDefault() }

// InviteLimit returns the configured team invitation rate limit.
func (g *RateGuard) InviteLimit() int64 { return g.settings.InviteOrDefault() }

// NewCriticalMailer constructs a CriticalMailer.
func NewCriticalMailer(critical notif.CriticalDispatcher, enq jobs.Enqueuer) *CriticalMailer {
	return &CriticalMailer{critical: critical, jobs: enq}
}

// Configured reports whether a CriticalDispatcher is available.
func (m *CriticalMailer) Configured() bool {
	return m != nil && m.critical != nil
}

// EnqueueInTx enqueues msg atomically inside tx when jobs is wired, otherwise stages it in deferred.
func (m *CriticalMailer) EnqueueInTx(ctx context.Context, tx db.GlobalTx, msg notif.CriticalMessage, deferred *[]notif.CriticalMessage) error {
	if m == nil || m.critical == nil {
		return NotConfigured("critical notification enqueuer")
	}
	if m.jobs != nil {
		item, err := m.critical.PrepareCritical(ctx, msg)
		if err != nil {
			return err
		}
		return m.jobs.InsertTx(ctx, tx, item.Args, item.Opts)
	}
	*deferred = append(*deferred, msg)
	return nil
}

// FlushDeferred dispatches messages staged outside a job-enqueuer transaction.
func (m *CriticalMailer) FlushDeferred(ctx context.Context, deferred []notif.CriticalMessage) error {
	if len(deferred) == 0 {
		return nil
	}
	if m == nil || m.critical == nil {
		return NotConfigured("critical notification enqueuer")
	}
	var errs []error
	for _, msg := range deferred {
		if err := m.critical.EnqueueCritical(ctx, msg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ResolveAdmissionMode evaluates the live registration mode flag over the configured default.
func ResolveAdmissionMode(ctx context.Context, eval flags.Evaluator, configured public.AdmissionMode) public.AdmissionMode {
	mode := configured
	if !mode.Valid() {
		mode = public.AdmissionOpen
	}
	if strEval, ok := eval.(flags.StringEvaluator); ok {
		override := public.AdmissionMode(strings.ToUpper(strings.TrimSpace(strEval.String(ctx, public.FlagRegistrationMode, string(mode)))))
		if override.Valid() {
			return override
		}
	}
	return mode
}

// HasCode reports whether err wraps an *apperr.Error with the given code.
func HasCode(err error, code string) bool {
	value, ok := errors.AsType[*apperr.Error](err)
	return ok && value.Code == code
}

// NewCrossTenantReader selects the preferred cross-tenant read handle,
// prioritizing least-privilege SystemReader (role_system_ro) over AdminReader (role_admin_ro).
func NewCrossTenantReader(sysReader db.SystemReadRunner, adminReader db.GlobalReader) db.CrossTenantReader {
	switch {
	case sysReader != nil:
		return db.SystemCrossTenantReader(sysReader)
	case adminReader != nil:
		return db.DirectCrossTenantReader(adminReader)
	default:
		return nil
	}
}

// DedupeIDs returns ids with duplicate and zero values removed while preserving first-seen order.
func DedupeIDs[ID comparable](ids []ID, isZero func(ID) bool) []ID {
	if len(ids) == 0 {
		return nil
	}
	deduped := make([]ID, 0, len(ids))
	seen := make(map[ID]struct{}, len(ids))
	for _, id := range ids {
		if isZero != nil && isZero(id) {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		deduped = append(deduped, id)
	}
	return deduped
}

// NotConfigured returns an internal configuration error for a missing port.
func NotConfigured(port string) error {
	return apperr.New(apperr.KindInternal, public.CodeStoreFailed, port+" is not configured")
}
