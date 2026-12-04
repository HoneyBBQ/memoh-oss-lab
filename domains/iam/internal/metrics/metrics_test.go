package metrics_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/felinics/memoh/v2/domains/iam/internal/domain"
	"github.com/felinics/memoh/v2/domains/iam/internal/metrics"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
)

func TestRecorderInstrumentsSampleOnceAndIdempotentClose(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	rec := metrics.New(mp, nil, nil, func(context.Context) (ports.StateMetricsSnapshot, error) {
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

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	seen := make(map[string]bool)
	var sawCOSEAlg string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
			if m.Name == "iam.webauthn.credential.registrations" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						if val, exists := dp.Attributes.Value("cose_alg"); exists {
							sawCOSEAlg = val.AsString()
						}
					}
				}
			}
		}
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
		if !seen[want] {
			t.Fatalf("expected OTel metric %q in collected metrics: %v", want, seen)
		}
	}
	if sawCOSEAlg != "ML-DSA-87" {
		t.Fatalf("iam.webauthn.credential.registrations cose_alg = %q, want %q", sawCOSEAlg, "ML-DSA-87")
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

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	var sampleCalls atomic.Int32
	rec := metrics.New(mp, nil, nil, func(context.Context) (ports.StateMetricsSnapshot, error) {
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

	collectStateMetricNames := func() map[string]bool {
		t.Helper()
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &rm); err != nil {
			t.Fatalf("Collect failed: %v", err)
		}
		out := make(map[string]bool)
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				out[m.Name] = true
			}
		}
		return out
	}

	// 1. Follower replica does NOT sample and emits ZERO state gauge observations.
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("follower SampleOnce failed: %v", err)
	}
	if sampleCalls.Load() != 0 {
		t.Fatalf("follower unexpectedly ran state sampler (%d calls)", sampleCalls.Load())
	}
	if seen := collectStateMetricNames(); seen["iam.waitlist.entries"] || seen["iam.teams.count"] {
		t.Fatalf("follower unexpectedly emitted state gauges: %v", seen)
	}

	// 2. Elected leader samples once and emits all 3 state gauges.
	isLeader.Store(true)
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("leader SampleOnce failed: %v", err)
	}
	if sampleCalls.Load() != 1 {
		t.Fatalf("leader sampler calls = %d, want 1", sampleCalls.Load())
	}
	if seen := collectStateMetricNames(); !seen["iam.waitlist.entries"] || !seen["iam.waitlist.oldest_waiting_age_seconds"] || !seen["iam.teams.count"] {
		t.Fatalf("leader missing expected state gauges: %v", seen)
	}

	// 3. Losing leadership immediately suppresses OTel callback emission even with a cached snapshot.
	isLeader.Store(false)
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("demoted SampleOnce failed: %v", err)
	}
	if sampleCalls.Load() != 1 {
		t.Fatalf("demoted replica ran sampler (%d calls, want 1)", sampleCalls.Load())
	}
	if seen := collectStateMetricNames(); seen["iam.waitlist.entries"] || seen["iam.waitlist.oldest_waiting_age_seconds"] || seen["iam.teams.count"] {
		t.Fatalf("demoted replica must suppress cached state gauges, got %v", seen)
	}

	// 4. Regaining leadership resumes emission; transient lock failure suppresses again.
	isLeader.Store(true)
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("re-elected SampleOnce failed: %v", err)
	}
	if seen := collectStateMetricNames(); !seen["iam.teams.count"] {
		t.Fatalf("re-elected leader did not resume emitting state gauges: %v", seen)
	}

	boom := errors.New("db pool unavailable")
	lockErr.Store(&boom)
	if err := rec.SampleOnce(t.Context()); !errors.Is(err, boom) {
		t.Fatalf("expected lock error %v, got %v", boom, err)
	}
	if seen := collectStateMetricNames(); seen["iam.teams.count"] {
		t.Fatalf("expected lock error to suppress state gauges, got %v", seen)
	}
}
