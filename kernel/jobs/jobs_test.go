package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type sampleTraceJobArgs struct {
	EventID        string `json:"event_id"`
	RawTraceParent string `json:"traceparent,omitzero"`
}

func (sampleTraceJobArgs) Kind() string          { return "test.traced_job" }
func (a sampleTraceJobArgs) TraceParent() string { return a.RawTraceParent }

type sampleTraceWorker struct {
	river.WorkerDefaults[sampleTraceJobArgs]
}

func (*sampleTraceWorker) Work(context.Context, *river.Job[sampleTraceJobArgs]) error {
	return nil
}

func TestWorkerConfigValidateAndRiverWiring(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.AddQueue("domain_events", 12)

	cfg := DefaultWorkerConfig()
	cfg.DefaultQueueWorkers = 24
	cfg.QueueWorkers = map[string]int{"domain_events": 32}
	cfg.FetchPollInterval = 500 * time.Millisecond
	cfg.FetchCooldown = 150 * time.Millisecond
	cfg.JobTimeout = 2 * time.Minute
	cfg.RescueStuckJobsAfter = 5 * time.Minute
	cfg.DrainTimeout = 25 * time.Second

	riverCfg, err := buildRiverConfig(reg, cfg)
	if err != nil {
		t.Fatalf("buildRiverConfig failed: %v", err)
	}
	if !riverCfg.PollOnly {
		t.Fatal("expected PollOnly=true for PgBouncer compatibility")
	}
	if len(riverCfg.Middleware) != 1 {
		t.Fatalf("expected 1 OTel worker middleware in riverCfg.Middleware, got %d", len(riverCfg.Middleware))
	}
	if riverCfg.Queues[river.QueueDefault].MaxWorkers != 24 {
		t.Fatalf("default queue MaxWorkers = %d, want 24", riverCfg.Queues[river.QueueDefault].MaxWorkers)
	}
	if riverCfg.Queues["domain_events"].MaxWorkers != 32 {
		t.Fatalf("overridden domain_events MaxWorkers = %d, want 32", riverCfg.Queues["domain_events"].MaxWorkers)
	}
	if riverCfg.FetchPollInterval != 500*time.Millisecond ||
		riverCfg.FetchCooldown != 150*time.Millisecond ||
		riverCfg.JobTimeout != 2*time.Minute ||
		riverCfg.RescueStuckJobsAfter != 5*time.Minute ||
		riverCfg.SoftStopTimeout != 25*time.Second {
		t.Fatalf("unexpected river.Config timing fields: %+v", riverCfg)
	}

	// A4 guardrail: RescueStuckJobsAfter <= JobTimeout must fail fast.
	badRescue := cfg
	badRescue.RescueStuckJobsAfter = badRescue.JobTimeout
	if err := badRescue.Validate(); err == nil {
		t.Fatal("expected Validate to fail when rescue_stuck_jobs_after <= job_timeout")
	}

	// Unregistered queue override must fail fast.
	badOverride := cfg
	badOverride.QueueWorkers = map[string]int{"typo_queue": 4}
	if _, err := buildRiverConfig(reg, badOverride); err == nil {
		t.Fatal("expected buildRiverConfig to reject unregistered queue in queue_workers")
	}
}

func TestOTelWorkerMiddlewareLinksTraceCarrierAndRecordsMetricsAndErrors(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	metricReader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(metricReader))

	prevTP := otel.GetTracerProvider()
	prevMP := otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	})

	reg := NewRegistry()
	reg.AddQueue("domain_events", 4)
	AddWorker(reg, &sampleTraceWorker{})

	riverCfg, err := buildRiverConfig(reg, DefaultWorkerConfig())
	if err != nil {
		t.Fatalf("buildRiverConfig failed: %v", err)
	}
	mw, ok := riverCfg.Middleware[0].(rivertype.WorkerMiddleware)
	if !ok {
		t.Fatalf("expected rivertype.WorkerMiddleware, got %T", riverCfg.Middleware[0])
	}

	// Capture an upstream producer traceparent.
	prodCtx, prodSpan := tp.Tracer("producer").Start(t.Context(), "publish_event")
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(prodCtx, carrier)
	prodSpan.End()
	memExp.Reset()

	encodedArgs, err := json.Marshal(sampleTraceJobArgs{
		EventID:        "evt-1",
		RawTraceParent: carrier.Get("traceparent"),
	})
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}

	jobRow := &rivertype.JobRow{
		ID:          42,
		Kind:        "test.traced_job",
		Queue:       "domain_events",
		EncodedArgs: encodedArgs,
	}

	// 1. Successful execution even under an ambient span on ctx:
	// MUST start a fresh root TraceID (never inheriting ambientSpan) with SpanLinks to producer + ambient.
	ambientCtx, ambientSpan := tp.Tracer("worker_runner").Start(t.Context(), "ambient_poll")
	ambientTraceID := ambientSpan.SpanContext().TraceID()

	var innerSawValidSpan bool
	if err := mw.Work(ambientCtx, jobRow, func(innerCtx context.Context) error {
		innerSawValidSpan = trace.SpanFromContext(innerCtx).SpanContext().IsValid()
		return nil
	}); err != nil {
		t.Fatalf("mw.Work(success) unexpected error: %v", err)
	}
	ambientSpan.End()
	if !innerSawValidSpan {
		t.Fatal("expected doInner to receive active consumer span on ctx")
	}

	// 2. Failing execution: codes.Error + error counter incremented.
	boom := errors.New("downstream timeout")
	if err := mw.Work(t.Context(), jobRow, func(context.Context) error {
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("mw.Work(failure) err = %v, want %v", err, boom)
	}

	spans := memExp.GetSpans()
	if len(spans) != 3 {
		t.Fatalf("exported spans = %d, want 3 (ok consumer + ambient + failed consumer)", len(spans))
	}

	okSpan := spans[0]
	if okSpan.Name != "river.work/test.traced_job" {
		t.Fatalf("span name = %q, want river.work/test.traced_job", okSpan.Name)
	}
	if okSpan.SpanKind != trace.SpanKindConsumer {
		t.Fatalf("span kind = %v, want SpanKindConsumer", okSpan.SpanKind)
	}
	if okSpan.Parent.IsValid() {
		t.Fatalf("expected consumer span to be a fresh root span (no parent), got Parent=%v", okSpan.Parent)
	}
	if okSpan.SpanContext.TraceID() == ambientTraceID || okSpan.SpanContext.TraceID() == prodSpan.SpanContext().TraceID() {
		t.Fatalf("expected fresh consumer TraceID distinct from ambient (%s) and producer (%s), got %s", ambientTraceID, prodSpan.SpanContext().TraceID(), okSpan.SpanContext.TraceID())
	}
	var linkedProducer, linkedAmbient bool
	for _, lnk := range okSpan.Links {
		if lnk.SpanContext.TraceID() == prodSpan.SpanContext().TraceID() {
			linkedProducer = true
		}
		if lnk.SpanContext.TraceID() == ambientTraceID {
			linkedAmbient = true
		}
	}
	if !linkedProducer || !linkedAmbient {
		t.Fatalf("expected span links to producer (%v) and ambient (%v), got links=%+v", linkedProducer, linkedAmbient, okSpan.Links)
	}
	attrs := make(map[attribute.Key]string, len(okSpan.Attributes))
	for _, kv := range okSpan.Attributes {
		attrs[kv.Key] = kv.Value.AsString()
	}
	if attrs["messaging.system"] != "river" ||
		attrs["messaging.destination.name"] != "domain_events" ||
		attrs["messaging.operation.name"] != "process" {
		t.Fatalf("unexpected messaging attributes: %v", attrs)
	}

	errSpan := spans[2]
	if errSpan.Status.Code != codes.Error {
		t.Fatalf("failed job span Status.Code = %v, want codes.Error", errSpan.Status.Code)
	}
	if len(errSpan.Events) == 0 {
		t.Fatal("expected span.RecordError exception event on failed job span")
	}

	var rm metricdata.ResourceMetrics
	if err := metricReader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	foundDuration := false
	foundErrors := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "messaging.process.duration":
				foundDuration = true
			case "messaging.process.errors":
				foundErrors = true
			}
		}
	}
	if !foundDuration || !foundErrors {
		t.Fatalf("expected both messaging.process.duration (%v) and messaging.process.errors (%v) metrics", foundDuration, foundErrors)
	}
}
