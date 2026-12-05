package metrics_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

func TestRecorderInstrumentsSampleOnceAndIdempotentClose(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)

	rec := metrics.New(prov.MeterProvider, nil, nil, func(context.Context) (ports.StateMetricsSnapshot, error) {
		return ports.StateMetricsSnapshot{
			WaitlistByStatus: map[public.WaitlistStatus]int64{
				public.WaitlistWaiting: 3,
			},
			OldestWaitingAgeSeconds: 120,
			TeamsByStatus: map[public.TeamStatus]int64{
				public.TeamActive:    5,
				public.TeamSuspended: 1,
			},
		}, nil
	})

	ctx := t.Context()
	rec.RecordAuthEvent(ctx, "iam.session.authenticated", metrics.OutcomeSuccess)
	rec.RecordRateLimit(ctx, "iam:otp.send:ip", metrics.OutcomeRateLimited)
	rec.RecordTeamLifecycle(ctx, "create", metrics.OutcomeSuccess)
	rec.RecordAuthnResult(ctx, metrics.AuthnMethodEmailOTP, public.LoginAuthenticated, nil)
	rec.RecordDevicePollAttempt(ctx, domain.PollActionPending, nil)
	rec.RecordAccessResolve(ctx, "session", metrics.AccessOutcomeAllowed, "miss", 5*time.Millisecond)
	rec.RecordWebAuthnRegistration(ctx, "ML-DSA-87")

	if err := rec.SampleOnce(ctx); err != nil {
		t.Fatalf("SampleOnce failed: %v", err)
	}

	for _, want := range []string{
		"iam.auth.events",
		"iam.rate_limits",
		"iam.team.lifecycle",
		"iam.authn.attempts",
		"iam.access_resolve.outcomes",
		"iam.access_resolve.duration",
		"iam.webauthn.credential.registrations",
		"iam.waitlist.entries",
		"iam.waitlist.oldest_waiting_age_seconds",
		"iam.teams.count",
	} {
		if !prov.HasMetric(t, want) {
			t.Fatalf("expected OTel metric %q in collected metrics", want)
		}
	}
	if got := prov.CounterInt64(t, "iam.webauthn.credential.registrations", attribute.String("cose_alg", "ML-DSA-87")); got != 1 {
		t.Fatalf("iam.webauthn.credential.registrations{cose_alg=ML-DSA-87} = %d, want 1", got)
	}

	// Close must be safe and idempotent.
	if err := rec.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}

func TestRecorderSuppressesStateGaugesWhenNotLeader(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)

	var sampleCalls atomic.Int32
	rec := metrics.New(prov.MeterProvider, nil, nil, func(context.Context) (ports.StateMetricsSnapshot, error) {
		sampleCalls.Add(1)
		return ports.StateMetricsSnapshot{
			WaitlistByStatus:        map[public.WaitlistStatus]int64{public.WaitlistWaiting: 4},
			OldestWaitingAgeSeconds: 60,
			TeamsByStatus:           map[public.TeamStatus]int64{public.TeamActive: 9},
		}, nil
	})
	t.Cleanup(func() { _ = rec.Close() })

	var (
		isLeader atomic.Bool
		lockErr  atomic.Pointer[error]
	)
	rec.SetLeaderLocker(func(ctx context.Context, lockName string, fn func(context.Context) error) (bool, error) {
		if lockName != metrics.LeaderLockName {
			t.Errorf("unexpected advisory lock name %q, want %q", lockName, metrics.LeaderLockName)
		}
		if errPtr := lockErr.Load(); errPtr != nil && *errPtr != nil {
			return false, *errPtr
		}
		if !isLeader.Load() {
			return false, nil
		}
		return true, fn(ctx)
	})

	// 1. Follower replica does NOT sample and emits ZERO state gauge observations.
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("follower SampleOnce failed: %v", err)
	}
	if sampleCalls.Load() != 0 {
		t.Fatalf("follower unexpectedly ran state sampler (%d calls)", sampleCalls.Load())
	}
	if prov.HasMetric(t, "iam.waitlist.entries") || prov.HasMetric(t, "iam.teams.count") {
		t.Fatal("follower unexpectedly emitted state gauges")
	}

	// 2. Elected leader samples once and emits all 3 state gauges.
	isLeader.Store(true)
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("leader SampleOnce failed: %v", err)
	}
	if sampleCalls.Load() != 1 {
		t.Fatalf("leader sampler calls = %d, want 1", sampleCalls.Load())
	}
	if !prov.HasMetric(t, "iam.waitlist.entries") || !prov.HasMetric(t, "iam.waitlist.oldest_waiting_age_seconds") || !prov.HasMetric(t, "iam.teams.count") {
		t.Fatal("leader missing expected state gauges")
	}

	// 3. Losing leadership immediately suppresses OTel callback emission even with a cached snapshot.
	isLeader.Store(false)
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("demoted SampleOnce failed: %v", err)
	}
	if sampleCalls.Load() != 1 {
		t.Fatalf("demoted replica ran sampler (%d calls, want 1)", sampleCalls.Load())
	}
	if prov.HasMetric(t, "iam.waitlist.entries") || prov.HasMetric(t, "iam.waitlist.oldest_waiting_age_seconds") || prov.HasMetric(t, "iam.teams.count") {
		t.Fatal("demoted replica must suppress cached state gauges")
	}

	// 4. Regaining leadership resumes emission; transient lock failure suppresses again.
	isLeader.Store(true)
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("re-elected SampleOnce failed: %v", err)
	}
	if !prov.HasMetric(t, "iam.teams.count") {
		t.Fatal("re-elected leader did not resume emitting state gauges")
	}

	boom := errors.New("db pool unavailable")
	lockErr.Store(&boom)
	if err := rec.SampleOnce(t.Context()); !errors.Is(err, boom) {
		t.Fatalf("expected lock error %v, got %v", boom, err)
	}
	if prov.HasMetric(t, "iam.teams.count") {
		t.Fatal("expected lock error to suppress state gauges")
	}
}
