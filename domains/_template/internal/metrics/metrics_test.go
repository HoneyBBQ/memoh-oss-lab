package metrics_test

import (
	"context"
	"testing"

	"github.com/felinics/memoh/v2/domains/_template/internal/metrics"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/telemetry/telemetrytest"
)

type fakeStateReader struct {
	total int64
}

func (f fakeStateReader) CountAllItems(_ context.Context, _ db.GlobalReader) (int64, error) {
	return f.total, nil
}

func TestRecorderRecordsCounterGaugeAndClosesIdempotently(t *testing.T) {
	t.Parallel()

	prov := telemetrytest.NewProviders(t)
	sysReader := &dbtest.FakeSystemReadRunner{}

	rec := metrics.New(metrics.Options{
		SystemReader:  sysReader,
		AdminReader:   dbtest.FakeGlobalReader(),
		StateReader:   fakeStateReader{total: 7},
		MeterProvider: prov.MeterProvider,
	})

	rec.RecordItemCreated(t.Context())
	if err := rec.SampleOnce(t.Context()); err != nil {
		t.Fatalf("SampleOnce failed: %v", err)
	}
	if sysReader.ReadCalls != 1 {
		t.Fatalf("SystemReader.ReadCalls = %d, want 1", sysReader.ReadCalls)
	}
	if got := prov.CounterInt64(t, "template.items.created"); got != 1 {
		t.Fatalf("template.items.created = %d, want 1", got)
	}
	if got := prov.GaugeInt64(t, "template.items.total"); got != 7 {
		t.Fatalf("template.items.total = %d, want 7", got)
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
