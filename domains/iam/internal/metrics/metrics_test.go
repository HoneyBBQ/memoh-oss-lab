package metrics_test

import (
	"context"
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
