package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel/attribute"

	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/telemetry"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

type queueLagSuppressedStub struct {
	sawSuppressed bool
}

func (s *queueLagSuppressedStub) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

func (s *queueLagSuppressedStub) Query(ctx context.Context, _ string, _ ...any) (pgx.Rows, error) {
	s.sawSuppressed = telemetry.IsTracingSuppressed(ctx)
	return nil, context.Canceled
}

func (s *queueLagSuppressedStub) QueryRow(context.Context, string, ...any) pgx.Row { return nil }

func TestQueueLagCollectorObservableGaugesAndZeroBackfill(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.DefineQueue("notifications_critical", 4)
	reg.DefineQueue("iam_lifecycle", 2)

	prov := telemetrytest.NewProviders(t)

	collector := NewQueueLagCollector(nil, reg, 15*time.Second, nil, WithQueueLagMeterProvider(prov.MeterProvider))

	if err := collector.RegisterMetrics(nil); err != nil {
		t.Fatalf("RegisterMetrics failed: %v", err)
	}
	t.Cleanup(func() { _ = collector.Unregister() })

	merged := mergeQueueLagSamples(collector.knownQueues, []QueueLagSample{
		{
			Queue:              "notifications_critical",
			AvailableJobs:      12,
			OldestAgeSeconds:   4.5,
			StateAvailableJobs: 12,
			RunningJobs:        3,
			RetryableJobs:      2,
			ScheduledJobs:      5,
			DiscardedJobs:      1,
		},
		{Queue: "ad_hoc", AvailableJobs: 1, OldestAgeSeconds: -2.0}, // negative age clamped to 0
	})
	collector.snapshot.Store(&merged)

	dest := func(q string) attribute.KeyValue { return attribute.String("messaging.destination.name", q) }
	if prov.GaugeInt64(t, "messaging.river.queue.available_jobs", dest("notifications_critical")) != 12 ||
		prov.GaugeInt64(t, "messaging.river.queue.available_jobs", dest("iam_lifecycle")) != 0 ||
		prov.GaugeInt64(t, "messaging.river.queue.available_jobs", dest("default")) != 0 ||
		prov.GaugeInt64(t, "messaging.river.queue.available_jobs", dest("ad_hoc")) != 1 {
		t.Fatal("unexpected available_jobs gauge points")
	}
	if prov.GaugeFloat64(t, "messaging.river.queue.oldest_age_seconds", dest("notifications_critical")) != 4.5 ||
		prov.GaugeFloat64(t, "messaging.river.queue.oldest_age_seconds", dest("iam_lifecycle")) != 0 ||
		prov.GaugeFloat64(t, "messaging.river.queue.oldest_age_seconds", dest("ad_hoc")) != 0 {
		t.Fatal("unexpected oldest_age_seconds gauge points")
	}
	for _, tc := range []struct {
		queue string
		state string
		want  int64
	}{
		{"notifications_critical", "available", 12},
		{"notifications_critical", "running", 3},
		{"notifications_critical", "retryable", 2},
		{"notifications_critical", "scheduled", 5},
		{"notifications_critical", "discarded", 1},
		{"iam_lifecycle", "retryable", 0},
	} {
		if got := prov.GaugeInt64(t, "messaging.river.queue.jobs", dest(tc.queue), attribute.String("state", tc.state)); got != tc.want {
			t.Fatalf("queue.jobs[%s/%s] = %d, want %d", tc.queue, tc.state, got, tc.want)
		}
	}
}

func TestQueueLagCollectorSampleOnceSuppressesTracing(t *testing.T) {
	t.Parallel()

	stub := &queueLagSuppressedStub{}
	collector := NewQueueLagCollector(raw.NewGlobalHandle(stub), nil, time.Second, nil)
	_ = collector.SampleOnce(t.Context())
	if !stub.sawSuppressed {
		t.Fatal("expected SampleOnce query context to have telemetry.SuppressTracing applied")
	}
}
