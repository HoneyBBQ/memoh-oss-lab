package jobs

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type jobsErrorSink struct {
	mu     sync.Mutex
	events []telemetry.ErrorEventSummary
}

func (s *jobsErrorSink) SendErrorEvent(ev telemetry.ErrorEventSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *jobsErrorSink) snapshot() []telemetry.ErrorEventSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.ErrorEventSummary, len(s.events))
	copy(out, s.events)
	return out
}

func TestWorkerMiddlewareSnoozePanicErrorFilteringAndPreMiddlewareHandler(t *testing.T) {
	sink := &jobsErrorSink{}
	rtTel, err := telemetry.SetupWithWriter(t.Context(), t.Output(), telemetry.DefaultConfig("worker-test"), telemetry.WithErrorSink(sink))
	if err != nil {
		t.Fatalf("SetupWithWriter failed: %v", err)
	}
	t.Cleanup(func() { _ = rtTel.Shutdown(context.WithoutCancel(t.Context())) })

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	mr := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(mr))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(t.Context()))
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	reg := NewRegistry()
	reg.DefineQueue("critical", 2)
	cfg := DefaultWorkerConfig()
	cfg.MeterProvider = mp
	cfg.TracerProvider = tp

	riverCfg, err := buildRiverConfig(reg, cfg)
	if err != nil {
		t.Fatalf("buildRiverConfig failed: %v", err)
	}
	if riverCfg.ErrorHandler == nil {
		t.Fatal("expected riverCfg.ErrorHandler to be wired")
	}
	mw, ok := riverCfg.Middleware[0].(rivertype.WorkerMiddleware)
	if !ok {
		t.Fatalf("expected rivertype.WorkerMiddleware, got %T", riverCfg.Middleware[0])
	}

	// 1. JobSnoozeError -> outcome "snoozed", ZERO errorCounter, ZERO span errors, ZERO Sentry events.
	_ = mw.Work(t.Context(), &rivertype.JobRow{ID: 1, Kind: "k.snooze", Queue: "critical", Attempt: 1, MaxAttempts: 5}, func(context.Context) error {
		return river.JobSnooze(30 * time.Second)
	})

	// 2. Transient retry (non-KindInternal on Attempt 1 < MaxAttempts) -> ZERO Sentry events.
	_ = mw.Work(t.Context(), &rivertype.JobRow{ID: 2, Kind: "k.dep", Queue: "critical", Attempt: 1, MaxAttempts: 5}, func(context.Context) error {
		return apperr.Wrap(errors.New("503 upstream"), apperr.KindDependency, "dep.unavail", "upstream down")
	})

	// 3. Shutdown context.Canceled -> ZERO Sentry events.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = mw.Work(canceledCtx, &rivertype.JobRow{ID: 3, Kind: "k.canceled", Queue: "critical", Attempt: 5, MaxAttempts: 5}, func(ctx context.Context) error {
		return ctx.Err()
	})

	// 4. Normal JobCancel -> ZERO Sentry events.
	_ = mw.Work(t.Context(), &rivertype.JobRow{ID: 4, Kind: "k.cancel", Queue: "critical", Attempt: 1, MaxAttempts: 5}, func(context.Context) error {
		return river.JobCancel(errors.New("cancelled"))
	})

	// 5. KindInternal on Attempt == 1 -> 1 Sentry event (WillRetry=true).
	_ = mw.Work(t.Context(), &rivertype.JobRow{ID: 5, Kind: "k.internal", Queue: "critical", Attempt: 1, MaxAttempts: 5}, func(ctx context.Context) error {
		telemetry.SetDiagnosticTags(ctx, map[string]string{
			"events.consumer": "billing.sync",
			"events.type":     "iam.team.created.v1",
			"events.id":       "evt-123",
		})
		return apperr.Wrap(errors.New("unexpected nil"), apperr.KindInternal, "job.bug", "internal bug")
	})

	// 6. Discarded job (Attempt >= MaxAttempts) -> 1 Sentry event.
	_ = mw.Work(t.Context(), &rivertype.JobRow{ID: 6, Kind: "k.discard", Queue: "critical", Attempt: 5, MaxAttempts: 5}, func(context.Context) error {
		return errors.New("exhausted retries")
	})

	// 7. Panicking job -> captures PCs + 1 fatal Sentry panic event + re-panics.
	var panickedVal any
	func() {
		defer func() { panickedVal = recover() }()
		_ = mw.Work(t.Context(), &rivertype.JobRow{ID: 7, Kind: "k.panic", Queue: "critical", Attempt: 1, MaxAttempts: 5}, func(context.Context) error {
			panic("worker panic")
		})
	}()
	if panickedVal != "worker panic" {
		t.Fatalf("expected panic re-panicked, got %v", panickedVal)
	}

	// 8. Pre-middleware ErrorHandler: captures UnknownJobKindError & decode failure ONLY, ignores normal error & panic.
	_ = riverCfg.ErrorHandler.HandleError(t.Context(), &rivertype.JobRow{ID: 8, Kind: "k.unknown", Queue: "critical", Attempt: 1, MaxAttempts: 5}, &rivertype.UnknownJobKindError{Kind: "k.unknown"})
	_ = riverCfg.ErrorHandler.HandleError(t.Context(), &rivertype.JobRow{ID: 9, Kind: "k.decode", Queue: "critical", Attempt: 1, MaxAttempts: 5}, errors.New("job row couldn't be decoded: bad json"))
	_ = riverCfg.ErrorHandler.HandleError(t.Context(), &rivertype.JobRow{ID: 10, Kind: "k.normal", Queue: "critical", Attempt: 5, MaxAttempts: 5}, errors.New("already handled by middleware"))
	_ = riverCfg.ErrorHandler.HandlePanic(t.Context(), &rivertype.JobRow{ID: 11, Kind: "k.panic", Queue: "critical", Attempt: 1, MaxAttempts: 5}, "worker panic", "trace")

	events := sink.snapshot()
	if len(events) != 5 {
		t.Fatalf("captured Sentry events = %d, want 5 (internal attempt 1, discarded, panic, unknown kind, decode err); got %+v", len(events), events)
	}
	if events[0].Tags["events.consumer"] != "billing.sync" || events[0].Tags["events.id"] != "evt-123" || events[0].Tags["river.will_retry"] != "true" {
		t.Fatalf("unexpected tags on internal subscriber job event[0]: %+v", events[0].Tags)
	}
	if events[1].Mechanism != "memoh.river" || !events[1].Handled {
		t.Fatalf("unexpected discarded job event[1]: %+v", events[1])
	}
	if events[2].Level != "fatal" || events[2].Mechanism != "memoh.panic" || events[2].Handled {
		t.Fatalf("unexpected job panic event[2]: %+v", events[2])
	}
	if events[3].Tags["river.job_kind"] != "k.unknown" || events[4].Tags["river.job_kind"] != "k.decode" {
		t.Fatalf("unexpected pre-middleware ErrorHandler events: [3]=%+v [4]=%+v", events[3], events[4])
	}

	assertSnoozeOutcomeAndNoErrorMetric(t, mr)
	spans := memExp.GetSpans()
	if len(spans) != 7 {
		t.Fatalf("spans = %d, want 7", len(spans))
	}
	if len(spans[0].Events) != 0 {
		t.Fatalf("expected snoozed span to have 0 exception events, got %+v", spans[0].Events)
	}
}

func assertSnoozeOutcomeAndNoErrorMetric(t *testing.T, mr *sdkmetric.ManualReader) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := mr.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	var sawSnoozeOutcome bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == metricRiverJobOutcomes {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						out, _ := dp.Attributes.Value("outcome")
						if out.AsString() == "snoozed" && dp.Value == 1 {
							sawSnoozeOutcome = true
						}
					}
				}
			}
			if m.Name == metricMessagingProcessErrors {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						kind, _ := dp.Attributes.Value(attrRiverJobKind)
						if kind.AsString() == "k.snooze" {
							t.Fatalf("snoozed job must not increment messaging.process.errors: %+v", dp)
						}
					}
				}
			}
		}
	}
	if !sawSnoozeOutcome {
		t.Fatal("expected messaging.river.job.outcomes to record outcome=snoozed")
	}
}
