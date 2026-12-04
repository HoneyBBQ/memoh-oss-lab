package metrics_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/felinics/memoh/v2/domains/notifications/internal/metrics"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

type fakeStateReader struct {
	snap ports.StateMetricsSnapshot
}

type fakeSystemReadRunner struct {
	reader db.GlobalReader
	calls  int
}

func (f fakeStateReader) SampleStateMetrics(context.Context, db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	return f.snap, nil
}

func (f *fakeSystemReadRunner) WithinSystemRead(ctx context.Context, fn func(context.Context, db.GlobalReader) error) error {
	f.calls++
	return fn(ctx, f.reader)
}

func collectMetrics(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	out := make(map[string]metricdata.Metrics)
	for _, sm := range rm.ScopeMetrics {
		if sm.Scope.Name != "github.com/felinics/memoh/v2/domains/notifications" {
			continue
		}
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

func attrsMatch(attrs []attribute.KeyValue, want map[string]string) bool {
	got := make(map[string]string, len(attrs))
	for _, kv := range attrs {
		got[string(kv.Key)] = kv.Value.String()
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func findSum(t *testing.T, m metricdata.Metrics, want map[string]string) (int64, bool) {
	t.Helper()
	sum, ok := m.Data.(metricdata.Sum[int64])
	if !ok {
		t.Fatalf("metric %s expected Sum[int64], got %T", m.Name, m.Data)
	}
	for _, dp := range sum.DataPoints {
		if attrsMatch(dp.Attributes.ToSlice(), want) {
			return dp.Value, true
		}
	}
	return 0, false
}

func findGauge(t *testing.T, m metricdata.Metrics, want map[string]string) (int64, bool) {
	t.Helper()
	g, ok := m.Data.(metricdata.Gauge[int64])
	if !ok {
		t.Fatalf("metric %s expected Gauge[int64], got %T", m.Name, m.Data)
	}
	for _, dp := range g.DataPoints {
		if attrsMatch(dp.Attributes.ToSlice(), want) {
			return dp.Value, true
		}
	}
	return 0, false
}

func findHist(t *testing.T, m metricdata.Metrics, want map[string]string) (uint64, bool) {
	t.Helper()
	h, ok := m.Data.(metricdata.Histogram[float64])
	if !ok {
		t.Fatalf("metric %s expected Histogram[float64], got %T", m.Name, m.Data)
	}
	for _, dp := range h.DataPoints {
		if attrsMatch(dp.Attributes.ToSlice(), want) {
			return dp.Count, true
		}
	}
	return 0, false
}

func TestRecorderInstrumentsStateGaugesAndIdempotentClose(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	globalRead, ok := dbtest.FakeGlobalExec().(db.GlobalReader)
	if !ok {
		t.Fatal("FakeGlobalExec does not implement GlobalReader")
	}
	sysRunner := &fakeSystemReadRunner{reader: globalRead}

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
		MeterProvider: mp,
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
	if sysRunner.calls != 1 {
		t.Fatalf("expected SystemReader to be preferred (calls=%d, want 1)", sysRunner.calls)
	}

	got := collectMetrics(t, reader)
	if val, found := findSum(t, got["notifications.emails"], map[string]string{
		"stream": "transactional", "category": "SERVICE_MANDATORY", "outcome": "sent",
	}); !found || val != 1 {
		t.Fatalf("notifications.emails transactional/sent = (%d, %v), want 1", val, found)
	}
	if val, found := findSum(t, got["notifications.suppressions"], map[string]string{
		"action": "created", "reason": "spam_complaint",
	}); !found || val != 1 {
		t.Fatalf("notifications.suppressions = (%d, %v), want 1", val, found)
	}
	if val, found := findSum(t, got["notifications.suppression.probes"], map[string]string{"outcome": "allowed"}); !found || val != 1 {
		t.Fatalf("probe allowed = (%d, %v), want 1", val, found)
	}
	if cnt, found := findHist(t, got["notifications.provider.send.duration"], map[string]string{"provider": "smtp", "outcome": "error"}); !found || cnt != 1 {
		t.Fatalf("provider error histogram = (%d, %v), want 1", cnt, found)
	}
	if cnt, found := findHist(t, got["notifications.email.e2e.duration"], map[string]string{"stream": "transactional"}); !found || cnt != 1 {
		t.Fatalf("e2e histogram = (%d, %v), want 1", cnt, found)
	}
	if val, found := findGauge(t, got["notifications.suppressions.active"], map[string]string{"reason": "UNSUBSCRIBE"}); !found || val != 5 {
		t.Fatalf("suppressions active UNSUBSCRIBE = (%d, %v), want 5", val, found)
	}
	if val, found := findGauge(t, got["notifications.announcements.active"], map[string]string{"severity": "WARNING"}); !found || val != 2 {
		t.Fatalf("announcements active WARNING = (%d, %v), want 2", val, found)
	}

	// Idempotent Close unregisters state gauges cleanly.
	if err := rec.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	after := collectMetrics(t, reader)
	if _, exists := after["notifications.suppressions.active"]; exists {
		t.Fatal("expected notifications.suppressions.active unregistered after Close")
	}
	if _, exists := after["notifications.announcements.active"]; exists {
		t.Fatal("expected notifications.announcements.active unregistered after Close")
	}
}
