// Package metrics owns OpenTelemetry instruments and leader-elected background state polling for IAM.
package metrics

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// Exported metric labels and outcome vocabulary shared by IAM services.
const (
	LeaderLockName = "memoh.metrics.iam"

	LabelUnknown        = "unknown"
	OutcomeSuccess      = "success"
	OutcomeFailure      = "failure"
	OutcomeDenied       = "denied"
	OutcomeError        = "error"
	OutcomeOther        = "other"
	OutcomeMFARequired  = "mfa_required"
	OutcomeLinkRequired = "link_required"
	OutcomeRateLimited  = "rate_limited"
	OutcomePending      = "pending"
	OutcomeSlowDown     = "slow_down"
	OutcomeExpired      = "expired"
	OutcomeOK           = "ok"

	AuthnMethodEmailOTP      = "email_otp"
	AuthnMethodPassword      = "password"
	AuthnMethodPasskey       = "passkey"
	AuthnMethodWorkforceOIDC = "workforce_oidc"
	AuthnMethodBreakGlass    = "break_glass"
	AuthnMethodTOTPMFA       = "totp_mfa"
	AuthnMethodRecoveryCode  = "recovery_code"
	AuthnMethodDeviceFlow    = "device_flow"
	AuthnMethodStepUp        = "step_up"
	AuthnMethodOAuthPrefix   = "oauth_"

	AccessOutcomeAllowed       = "allowed"
	AccessOutcomeInvalidToken  = "invalid_token"
	AccessOutcomeUnrecognized  = "unrecognized"
	AccessOutcomeTeamMismatch  = "team_mismatch"
	AccessOutcomePermDenied    = "permission_denied"
	AccessOutcomeTeamSuspended = "team_suspended"
	AccessOutcomeError         = "error"

	AccessCacheNegativeHit = "negative_hit"
	AccessCacheDBLookup    = "db_lookup"
	AccessCacheSkipped     = "skipped"

	iamMeterName                = "github.com/felinics/memoh/v2/domains/iam"
	metricAuthEvents            = "iam.auth.events"
	metricRateLimits            = "iam.rate_limits"
	metricTeamLifecycle         = "iam.team.lifecycle"
	metricAuthnAttempts         = "iam.authn.attempts"
	metricAccessResolveOutcomes = "iam.access_resolve.outcomes"
	metricAccessResolveDuration = "iam.access_resolve.duration"
	//nolint:gosec // G101: OpenTelemetry metric name, not a credential.
	metricWebAuthnCredRegistrations = "iam.webauthn.credential.registrations"
	metricWaitlistEntries           = "iam.waitlist.entries"
	metricWaitlistOldestAge         = "iam.waitlist.oldest_waiting_age_seconds"
	metricTeamsCount                = "iam.teams.count"
	metricAttrAction                = "action"
	metricAttrOutcome               = "outcome"
	metricAttrBucket                = "bucket"
	metricAttrMethod                = "method"
	//nolint:gosec // G101: OpenTelemetry attribute key, not a credential.
	metricAttrCredentialKind     = "credential_kind"
	metricAttrCache              = "cache"
	metricAttrStatus             = "status"
	metricAttrCOSEAlg            = "cose_alg"
	maxMetricLabelLen            = 64
	defaultStatePollInterval     = 15 * time.Second
	defaultStatePollQueryTimeout = 2 * time.Second
)

// Sampler reads live waitlist and team counts for observable OTel gauges.
type Sampler func(context.Context) (ports.StateMetricsSnapshot, error)

type leaderLocker func(ctx context.Context, lockName string, fn func(context.Context) error) (bool, error)

// Recorder wraps all IAM OTel counters, histograms, and the leader-elected state gauge poller.
type Recorder struct {
	authEvents                metric.Int64Counter
	rateLimits                metric.Int64Counter
	teamLifecycle             metric.Int64Counter
	authnAttempts             metric.Int64Counter
	accessResolveOutcomes     metric.Int64Counter
	accessResolveDuration     metric.Float64Histogram
	webauthnCredRegistrations metric.Int64Counter

	sampler      Sampler
	leaderLock   leaderLocker
	poller       *telemetry.PolledSnapshot[ports.StateMetricsSnapshot]
	activeLeader atomic.Bool
	logger       *slog.Logger

	regMu    sync.Mutex
	stateReg metric.Registration
}

// New constructs an IAM OTel metrics Recorder with optional leader-elected state gauge polling.
func New(mp metric.MeterProvider, logger *slog.Logger, pool *db.Pool, sampler Sampler) *Recorder {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	meter := mp.Meter(iamMeterName)
	r := &Recorder{
		sampler: sampler,
		logger:  logger,
	}
	if pool != nil {
		r.leaderLock = func(ctx context.Context, lockName string, fn func(context.Context) error) (bool, error) {
			return db.TryAdvisoryLock(ctx, pool, lockName, fn)
		}
	}
	r.initInstruments(meter, logger)

	if sampler != nil {
		r.poller = telemetry.NewPolledSnapshot(defaultStatePollInterval, defaultStatePollQueryTimeout, logger, r.sampleStateMetrics)
		r.stateReg = r.registerStateGauges(meter, logger)
	}
	return r
}

// SampleOnce immediately runs one state metrics sample (useful in tests and readiness checks).
func (r *Recorder) SampleOnce(ctx context.Context) error {
	if r == nil || r.poller == nil {
		return nil
	}
	return r.poller.SampleOnce(ctx)
}

// RunStatePoller executes periodic IAM state gauge polling using per-tick bounded PostgreSQL
// advisory locks so only the active leader queries state tables and emits gauges without pinning
// a pooled database connection across intervals.
func (r *Recorder) RunStatePoller(ctx context.Context) error {
	if r == nil || r.poller == nil {
		return nil
	}
	return r.poller.Run(ctx, "iam_state_metrics")
}

// Close idempotently unregisters the OTel state gauge callback.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.regMu.Lock()
	reg := r.stateReg
	r.stateReg = nil
	r.regMu.Unlock()
	if reg == nil {
		return nil
	}
	return reg.Unregister()
}

// RecordAuthEvent increments iam.auth.events.
func (r *Recorder) RecordAuthEvent(ctx context.Context, action, outcome string) {
	if r == nil || r.authEvents == nil {
		return
	}
	r.authEvents.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrAction, normalizeBoundedLabel(action)),
		attribute.String(metricAttrOutcome, normalizeOutcomeLabel(outcome)),
	))
}

// RecordRateLimit increments iam.rate_limits.
func (r *Recorder) RecordRateLimit(ctx context.Context, bucket, outcome string) {
	if r == nil || r.rateLimits == nil {
		return
	}
	r.rateLimits.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrBucket, normalizeBoundedLabel(bucket)),
		attribute.String(metricAttrOutcome, normalizeBoundedLabel(outcome)),
	))
}

// RecordTeamLifecycle increments iam.team.lifecycle.
func (r *Recorder) RecordTeamLifecycle(ctx context.Context, action, outcome string) {
	if r == nil || r.teamLifecycle == nil {
		return
	}
	r.teamLifecycle.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrAction, normalizeBoundedLabel(action)),
		attribute.String(metricAttrOutcome, normalizeBoundedLabel(outcome)),
	))
}

// RecordAuthnAttempt increments iam.authn.attempts.
func (r *Recorder) RecordAuthnAttempt(ctx context.Context, method, outcome string) {
	if r == nil || r.authnAttempts == nil {
		return
	}
	r.authnAttempts.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrMethod, normalizeBoundedLabel(method)),
		attribute.String(metricAttrOutcome, normalizeBoundedLabel(outcome)),
	))
}

// RecordAuthnResult classifies a login outcome/error and increments iam.authn.attempts.
func (r *Recorder) RecordAuthnResult(ctx context.Context, method string, loginOutcome public.LoginOutcome, err error) {
	if r == nil {
		return
	}
	var outcome string
	switch {
	case err != nil:
		if hasErrCode(err, public.CodeRateLimited) {
			outcome = OutcomeRateLimited
		} else {
			outcome = OutcomeFailure
		}
	case loginOutcome == public.LoginMFARequired:
		outcome = OutcomeMFARequired
	case loginOutcome == public.LoginWaitlistRequired, loginOutcome == public.LoginInviteRequired:
		outcome = OutcomeDenied
	default:
		outcome = OutcomeSuccess
	}
	r.RecordAuthnAttempt(ctx, method, outcome)
}

// RecordDevicePollAttempt classifies a device flow poll outcome and increments iam.authn.attempts.
func (r *Recorder) RecordDevicePollAttempt(ctx context.Context, action domain.PollAction, err error) {
	if r == nil {
		return
	}
	var outcome string
	switch {
	case action == domain.PollActionPending:
		outcome = OutcomePending
	case action == domain.PollActionSlowDown:
		outcome = OutcomeSlowDown
	case hasErrCode(err, public.CodeDeviceAccessDenied):
		outcome = OutcomeDenied
	case hasErrCode(err, public.CodeDeviceExpiredToken):
		outcome = OutcomeExpired
	default:
		outcome = OutcomeFailure
	}
	r.RecordAuthnAttempt(ctx, AuthnMethodDeviceFlow, outcome)
}

// RecordAccessResolve records outcome counts and duration for internal ResolveAccess calls.
func (r *Recorder) RecordAccessResolve(ctx context.Context, kind, outcome, cache string, dur time.Duration) {
	if r == nil {
		return
	}
	k := normalizeBoundedLabel(kind)
	o := normalizeBoundedLabel(outcome)
	if r.accessResolveOutcomes != nil {
		r.accessResolveOutcomes.Add(ctx, 1, metric.WithAttributes(
			attribute.String(metricAttrCredentialKind, k),
			attribute.String(metricAttrOutcome, o),
			attribute.String(metricAttrCache, normalizeBoundedLabel(cache)),
		))
	}
	if r.accessResolveDuration != nil {
		histOutcome := OutcomeError
		if outcome == AccessOutcomeAllowed || outcome == AccessOutcomeInvalidToken ||
			outcome == AccessOutcomeUnrecognized || outcome == AccessOutcomeTeamMismatch ||
			outcome == AccessOutcomePermDenied || outcome == AccessOutcomeTeamSuspended {
			histOutcome = OutcomeOK
		}
		r.accessResolveDuration.Record(ctx, dur.Seconds(), metric.WithAttributes(
			attribute.String(metricAttrCredentialKind, k),
			attribute.String(metricAttrOutcome, histOutcome),
		))
	}
}

// RecordWebAuthnRegistration increments iam.webauthn.credential.registrations by COSE algorithm label.
func (r *Recorder) RecordWebAuthnRegistration(ctx context.Context, coseAlg string) {
	if r == nil || r.webauthnCredRegistrations == nil {
		return
	}
	r.webauthnCredRegistrations.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrCOSEAlg, normalizeBoundedLabel(coseAlg)),
	))
}

func (r *Recorder) initInstruments(meter metric.Meter, logger *slog.Logger) {
	var err error
	r.authEvents, err = meter.Int64Counter(
		metricAuthEvents,
		metric.WithUnit("{event}"),
		metric.WithDescription("Count of IAM authentication and security events by action and outcome."),
	)
	logMetricErr(logger, metricAuthEvents, err)

	r.rateLimits, err = meter.Int64Counter(
		metricRateLimits,
		metric.WithUnit("{decision}"),
		metric.WithDescription("Count of IAM rate-limiter rejections and backend outages by bucket prefix."),
	)
	logMetricErr(logger, metricRateLimits, err)

	r.teamLifecycle, err = meter.Int64Counter(
		metricTeamLifecycle,
		metric.WithUnit("{event}"),
		metric.WithDescription("Count of IAM team and account lifecycle transitions by action and outcome."),
	)
	logMetricErr(logger, metricTeamLifecycle, err)

	r.authnAttempts, err = meter.Int64Counter(
		metricAuthnAttempts,
		metric.WithUnit("{attempt}"),
		metric.WithDescription("Count of IAM authentication attempts by method and outcome."),
	)
	logMetricErr(logger, metricAuthnAttempts, err)

	r.accessResolveOutcomes, err = meter.Int64Counter(
		metricAccessResolveOutcomes,
		metric.WithUnit("{request}"),
		metric.WithDescription("Count of internal ResolveAccess decisions by credential kind, outcome, and cache path."),
	)
	logMetricErr(logger, metricAccessResolveOutcomes, err)

	r.accessResolveDuration, err = meter.Float64Histogram(
		metricAccessResolveDuration,
		metric.WithUnit("s"),
		metric.WithDescription("Duration of internal ResolveAccess evaluations by credential kind and outcome."),
	)
	logMetricErr(logger, metricAccessResolveDuration, err)

	r.webauthnCredRegistrations, err = meter.Int64Counter(
		metricWebAuthnCredRegistrations,
		metric.WithUnit("{credential}"),
		metric.WithDescription("Count of registered WebAuthn passkey credentials by COSE algorithm."),
	)
	logMetricErr(logger, metricWebAuthnCredRegistrations, err)
}

func (r *Recorder) sampleStateMetrics(ctx context.Context) (ports.StateMetricsSnapshot, error) {
	if r.sampler == nil {
		return ports.StateMetricsSnapshot{}, nil
	}
	if r.leaderLock == nil {
		snap, err := r.sampler(ctx)
		if err == nil {
			r.activeLeader.Store(true)
		}
		return snap, err
	}
	var snap ports.StateMetricsSnapshot
	acquired, err := r.leaderLock(ctx, LeaderLockName, func(lockCtx context.Context) error {
		var readErr error
		snap, readErr = r.sampler(lockCtx)
		return readErr
	})
	if err != nil {
		r.activeLeader.Store(false)
		return ports.StateMetricsSnapshot{}, err
	}
	r.activeLeader.Store(acquired)
	return snap, nil
}

func (r *Recorder) registerStateGauges(meter metric.Meter, logger *slog.Logger) metric.Registration {
	if r.poller == nil {
		return nil
	}
	waitlistGauge, err := meter.Int64ObservableGauge(
		metricWaitlistEntries,
		metric.WithUnit("{entry}"),
		metric.WithDescription("Current number of IAM waitlist entries by status."),
	)
	logMetricErr(logger, metricWaitlistEntries, err)

	oldestAgeGauge, ageErr := meter.Float64ObservableGauge(
		metricWaitlistOldestAge,
		metric.WithUnit("s"),
		metric.WithDescription("Age in seconds of the oldest waiting IAM waitlist entry."),
	)
	logMetricErr(logger, metricWaitlistOldestAge, ageErr)

	teamsGauge, teamsErr := meter.Int64ObservableGauge(
		metricTeamsCount,
		metric.WithUnit("{team}"),
		metric.WithDescription("Current number of IAM teams by lifecycle status."),
	)
	logMetricErr(logger, metricTeamsCount, teamsErr)

	if waitlistGauge == nil || oldestAgeGauge == nil || teamsGauge == nil {
		return nil
	}
	reg, regErr := meter.RegisterCallback(func(_ context.Context, obs metric.Observer) error {
		if !r.activeLeader.Load() {
			return nil
		}
		snap, ok := r.poller.Load()
		if !ok {
			return nil
		}
		observeStateSnapshot(obs, waitlistGauge, oldestAgeGauge, teamsGauge, snap)
		return nil
	}, waitlistGauge, oldestAgeGauge, teamsGauge)
	logMetricErr(logger, "iam.state_gauges.callback", regErr)
	if regErr != nil {
		return nil
	}
	return reg
}

func observeStateSnapshot(
	obs metric.Observer,
	waitlistGauge metric.Int64ObservableGauge,
	oldestAgeGauge metric.Float64ObservableGauge,
	teamsGauge metric.Int64ObservableGauge,
	snap ports.StateMetricsSnapshot,
) {
	for _, st := range []public.WaitlistStatus{
		public.WaitlistWaiting,
		public.WaitlistApproved,
		public.WaitlistConverted,
		public.WaitlistRejected,
	} {
		obs.ObserveInt64(waitlistGauge, snap.WaitlistByStatus[st], metric.WithAttributes(
			attribute.String(metricAttrStatus, string(st)),
		))
	}
	obs.ObserveFloat64(oldestAgeGauge, snap.OldestWaitingAgeSeconds)
	for _, st := range []public.TeamStatus{
		public.TeamActive,
		public.TeamSuspended,
		public.TeamPendingDeletion,
	} {
		obs.ObserveInt64(teamsGauge, snap.TeamsByStatus[st], metric.WithAttributes(
			attribute.String(metricAttrStatus, string(st)),
		))
	}
}

func logMetricErr(logger *slog.Logger, instrument string, err error) {
	if err != nil && logger != nil {
		logger.Warn("iam_metric_init_failed", slog.String("instrument", instrument), slog.String("error", err.Error()))
	}
}

func normalizeBoundedLabel(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || len(trimmed) > maxMetricLabelLen {
		return LabelUnknown
	}
	return trimmed
}

func normalizeOutcomeLabel(outcome string) string {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case OutcomeSuccess:
		return OutcomeSuccess
	case OutcomeFailure:
		return OutcomeFailure
	case OutcomeDenied:
		return OutcomeDenied
	default:
		return OutcomeOther
	}
}

func hasErrCode(err error, code string) bool {
	typed, ok := errors.AsType[*apperr.Error](err)
	return ok && typed.Code == code
}
