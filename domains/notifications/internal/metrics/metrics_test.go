package metrics_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/felinics/memoh/v2/domains/notifications/internal/metrics"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

type fakeStateReader struct {
	snap ports.StateMetricsSnapshot
}

func (f fakeStateReader) SampleStateMetrics(context.Context, db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	return f.snap, nil
}

func TestRecorderInstrumentsStateGaugesAndIdempotentClose(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)
	sysRunner := &dbtest.FakeSystemReadRunner{}

	snap := ports.StateMetricsSnapshot{
		SuppressionsByReason: map[public.SuppressionReason]int64{
			public.SuppressionHardBounce:    3,
			public.SuppressionSpamComplaint: 1,
			public.SuppressionUnsubscribe:   5,
		},
		AnnouncementsBySeverity: map[public.Severity]int64{
			public.SeverityInfo:     1,
			public.SeverityWarning:  2,
			public.SeverityCritical: 0,
		},
	}

	rec := metrics.New(metrics.Options{
		MeterProvider: prov.MeterProvider,
		StateReader:   fakeStateReader{snap: snap},
		SystemReader:  sysRunner,
	})

	ctx := t.Context()
	rec.RecordEmail(ctx, public.StreamCriticalAuth, ports.MetricCategoryCritical, ports.DeliveryOutcomeExpired)
	rec.RecordEmail(ctx, public.StreamTransactional, string(public.CategoryServiceMandatory), ports.DeliveryOutcomeSent)
	rec.RecordSuppression(ctx, ports.SuppressionActionCreated, string(public.SuppressionSpamComplaint))
	rec.RecordSuppressionProbe(ctx, true)
	rec.RecordSuppressionProbe(ctx, false)
	rec.RecordProviderSendDuration(ctx, "smtp", nil, 150*time.Millisecond)
	rec.RecordProviderSendDuration(ctx, "smtp", errors.New("boom"), 250*time.Millisecond)
	rec.RecordEmailE2EDuration(ctx, public.StreamTransactional, 2*time.Second)

	if err := rec.SampleMetricsOnce(ctx); err != nil {
		t.Fatalf("SampleMetricsOnce failed: %v", err)
	}
	if sysRunner.ReadCalls != 1 {
		t.Fatalf("expected SystemReader to be preferred (calls=%d, want 1)", sysRunner.ReadCalls)
	}

	if val := prov.CounterInt64(t, "notifications.emails",
		attribute.String("stream", "transactional"),
		attribute.String("category", "SERVICE_MANDATORY"),
		attribute.String("outcome", "sent"),
	); val != 1 {
		t.Fatalf("notifications.emails transactional/sent = %d, want 1", val)
	}
	if val := prov.CounterInt64(t, "notifications.suppressions",
		attribute.String("action", "created"),
		attribute.String("reason", "spam_complaint"),
	); val != 1 {
		t.Fatalf("notifications.suppressions = %d, want 1", val)
	}
	if val := prov.CounterInt64(t, "notifications.suppression.probes",
		attribute.String("outcome", "allowed"),
	); val != 1 {
		t.Fatalf("probe allowed = %d, want 1", val)
	}
	if cnt := prov.HistogramCount(t, "notifications.provider.send.duration",
		attribute.String("provider", "smtp"),
		attribute.String("outcome", "error"),
	); cnt != 1 {
		t.Fatalf("provider error histogram = %d, want 1", cnt)
	}
	if cnt := prov.HistogramCount(t, "notifications.email.e2e.duration",
		attribute.String("stream", "transactional"),
	); cnt != 1 {
		t.Fatalf("e2e histogram = %d, want 1", cnt)
	}
	if val := prov.GaugeInt64(t, "notifications.suppressions.active",
		attribute.String("reason", "UNSUBSCRIBE"),
	); val != 5 {
		t.Fatalf("suppressions active UNSUBSCRIBE = %d, want 5", val)
	}
	if val := prov.GaugeInt64(t, "notifications.announcements.active",
		attribute.String("severity", "WARNING"),
	); val != 2 {
		t.Fatalf("announcements active WARNING = %d, want 2", val)
	}

	// Idempotent Close unregisters state gauges cleanly.
	if err := rec.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if prov.HasMetric(t, "notifications.suppressions.active") {
		t.Fatal("expected notifications.suppressions.active unregistered after Close")
	}
	if prov.HasMetric(t, "notifications.announcements.active") {
		t.Fatal("expected notifications.announcements.active unregistered after Close")
	}
}
