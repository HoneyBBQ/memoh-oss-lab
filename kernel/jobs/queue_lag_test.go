package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/felinics/memoh/v2/kernel/db/raw"
	"github.com/felinics/memoh/v2/kernel/telemetry"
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

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	collector := NewQueueLagCollector(nil, reg, 15*time.Second, nil, WithQueueLagMeterProvider(mp))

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

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	avail := make(map[string]int64)
	age := make(map[string]float64)
	stateJobs := make(map[string]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "messaging.river.queue.available_jobs":
				g, ok := m.Data.(metricdata.Gauge[int64])
				if !ok {
					t.Fatalf("unexpected available_jobs metric data type %T", m.Data)
				}
				for _, dp := range g.DataPoints {
					q, _ := dp.Attributes.Value(attribute.Key("messaging.destination.name"))
					avail[q.AsString()] = dp.Value
				}
			case "messaging.river.queue.oldest_age_seconds":
				g, ok := m.Data.(metricdata.Gauge[float64])
				if !ok {
					t.Fatalf("unexpected oldest_age_seconds metric data type %T", m.Data)
				}
				for _, dp := range g.DataPoints {
					q, _ := dp.Attributes.Value(attribute.Key("messaging.destination.name"))
					age[q.AsString()] = dp.Value
				}
			case "messaging.river.queue.jobs":
				g, ok := m.Data.(metricdata.Gauge[int64])
				if !ok {
					t.Fatalf("unexpected queue.jobs metric data type %T", m.Data)
				}
				for _, dp := range g.DataPoints {
					q, _ := dp.Attributes.Value(attribute.Key("messaging.destination.name"))
					st, _ := dp.Attributes.Value(attribute.Key("state"))
					stateJobs[q.AsString()+"/"+st.AsString()] = dp.Value
				}
			}
		}
	}

	if avail["notifications_critical"] != 12 || avail["iam_lifecycle"] != 0 || avail["default"] != 0 || avail["ad_hoc"] != 1 {
		t.Fatalf("unexpected available_jobs gauge points: %+v", avail)
	}
	if age["notifications_critical"] != 4.5 || age["iam_lifecycle"] != 0 || age["ad_hoc"] != 0 {
		t.Fatalf("unexpected oldest_age_seconds gauge points: %+v", age)
	}
	if stateJobs["notifications_critical/available"] != 12 ||
		stateJobs["notifications_critical/running"] != 3 ||
		stateJobs["notifications_critical/retryable"] != 2 ||
		stateJobs["notifications_critical/scheduled"] != 5 ||
		stateJobs["notifications_critical/discarded"] != 1 ||
		stateJobs["iam_lifecycle/retryable"] != 0 {
		t.Fatalf("unexpected queue.jobs state gauge points: %+v", stateJobs)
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
