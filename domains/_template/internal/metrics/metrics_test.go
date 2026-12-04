package metrics_test

import (
	"context"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/felinics/memoh/v2/domains/_template/internal/metrics"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
)

type fakeStateReader struct {
	total int64
}

func (f fakeStateReader) CountAllItems(_ context.Context, _ db.GlobalReader) (int64, error) {
	return f.total, nil
}

func TestRecorderRecordsCounterGaugeAndClosesIdempotently(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.WithoutCancel(t.Context())) })

	rec := metrics.New(metrics.Options{
		AdminReader:   dbtest.FakeSystemReadTx(),
		StateReader:   fakeStateReader{total: 7},
		MeterProvider: mp,
	})

	rec.RecordItemCreated(t.Context())
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("SampleOnce failed: %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	seen := make(map[string]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				if len(data.DataPoints) > 0 {
					seen[m.Name] = data.DataPoints[0].Value
				}
			case metricdata.Gauge[int64]:
				if len(data.DataPoints) > 0 {
					seen[m.Name] = data.DataPoints[0].Value
				}
			}
		}
	}
	if seen["template.items.created"] != 1 {
		t.Fatalf("template.items.created = %d, want 1", seen["template.items.created"])
	}
	if seen["template.items.total"] != 7 {
		t.Fatalf("template.items.total = %d, want 7", seen["template.items.total"])
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
