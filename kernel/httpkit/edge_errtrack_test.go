package httpkit_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type recordedErrorSink struct {
	mu     sync.Mutex
	events []telemetry.ErrorEventSummary
}

func (s *recordedErrorSink) SendErrorEvent(ev telemetry.ErrorEventSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *recordedErrorSink) snapshot() []telemetry.ErrorEventSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]telemetry.ErrorEventSummary, len(s.events))
	copy(out, s.events)
	return out
}

func setupEdgeErrorTracking(t *testing.T) (*recordedErrorSink, *spanCollector, *sdktrace.TracerProvider, *sdkmetric.ManualReader) {
	t.Helper()
	sink := &recordedErrorSink{}
	rt, err := telemetry.SetupWithWriter(t.Context(), t.Output(), telemetry.DefaultConfig("edge-test"), telemetry.WithErrorSink(sink))
	if err != nil {
		t.Fatalf("SetupWithWriter failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.WithoutCancel(t.Context())) })

	sc := &spanCollector{}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(sc))
	t.Cleanup(func() { _ = tp.Shutdown(context.WithoutCancel(t.Context())) })

	mr := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(mr))
	prevMP := otel.GetMeterProvider()
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		otel.SetMeterProvider(prevMP)
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})
	return sink, sc, tp, mr
}

func TestEdgeMiddlewarePanicRecoveryAndAbortPassthrough(t *testing.T) {
	sink, sc, tp, mr := setupEdgeErrorTracking(t)

	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)

	rt := httpkit.NewRouter()
	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{OperationID: "panicBeforeHeader", Method: http.MethodGet, Path: "/panic-before-header"},
		authctx.Public,
		func(http.ResponseWriter, *http.Request) {
			panic("boom before header")
		},
	)
	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{OperationID: "panicAfterHeader", Method: http.MethodGet, Path: "/panic-after-header"},
		authctx.Public,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial-stream"))
			panic("boom after header")
		},
	)
	rt.RegisterRawHTTP(
		httpkit.RawRouteSpec{OperationID: "abortRoute", Method: http.MethodGet, Path: "/abort"},
		authctx.Public,
		func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		},
	)

	handler := httpkit.EdgeMiddleware(
		rt,
		httpkit.DefaultEdgeConfig(),
		nil,
		logger,
		otelhttp.WithTracerProvider(tp),
	)

	// 1. Panic before headers: sanitized 500 JSON + 1 fatal Sentry event + panic metric + exception stacktrace.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/panic-before-header", nil)
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusInternalServerError {
		t.Fatalf("panic before header status = %d, want 500", rec1.Code)
	}
	var problem httpkit.ProblemDetail
	if err := json.Unmarshal(rec1.Body.Bytes(), &problem); err != nil {
		t.Fatalf("unmarshal ProblemDetail: %v (%s)", err, rec1.Body.String())
	}
	if problem.Code != apperr.CodeInternalError || strings.Contains(problem.Detail, "boom before header") {
		t.Fatalf("unexpected sanitized problem payload: %+v", problem)
	}

	// 2. Panic after headers flushed: preserves 200 partial stream, emits WideEvent, records 1 fatal Sentry event.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/panic-after-header", nil)
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || rec2.Body.String() != "partial-stream" {
		t.Fatalf("panic after header altered response: code=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// 3. http.ErrAbortHandler must re-panic and emit ZERO Sentry events.
	var rePanicked any
	func() {
		defer func() { rePanicked = recover() }()
		rec3 := httptest.NewRecorder()
		req3 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/abort", nil)
		handler.ServeHTTP(rec3, req3)
	}()
	if !httpkit.IsAbortHandlerPanic(rePanicked) {
		t.Fatalf("expected http.ErrAbortHandler passthrough, got %v", rePanicked)
	}

	events := sink.snapshot()
	if len(events) != 2 {
		t.Fatalf("captured Sentry events = %d, want 2 (abort must not be captured)", len(events))
	}
	for i, ev := range events {
		if ev.Level != "fatal" || ev.Mechanism != "memoh.panic" || ev.Handled {
			t.Fatalf("event[%d] unexpected: %+v", i, ev)
		}
		if ev.TraceID == "" {
			t.Fatalf("event[%d] missing trace_id correlation", i)
		}
	}

	logs := readRequestLogs(t, logBuf.String())
	if len(logs) != 2 || logs[0].Level != "ERROR" || logs[1].Level != "ERROR" {
		t.Fatalf("expected 2 ERROR WideEvent logs after panics, got %+v", logs)
	}

	assertPanicMetricRecorded(t, mr, 2)
	assertSpanExceptionStacktrace(t, sc)
}

func TestRecordErrorTelemetryDeduplicatesAndAttachesOriginStacktrace(t *testing.T) {
	sink, sc, tp, _ := setupEdgeErrorTracking(t)

	spanCtx, span := tp.Tracer("test").Start(t.Context(), "POST /rpc")
	ctx, _ := telemetry.NewWideEvent(spanCtx)

	cause := errors.New("db connection refused")
	appErr := apperr.Wrap(cause, apperr.KindInternal, "iam.store_failed", "store failed")
	env := apperr.Resolve(appErr, "req-1", span.SpanContext().TraceID().String())

	httpkit.RecordErrorTelemetry(ctx, env, appErr)
	httpkit.RecordErrorTelemetry(ctx, env, nil)
	span.End()

	events := sink.snapshot()
	if len(events) != 1 {
		t.Fatalf("captured events = %d, want 1 (deduplicated)", len(events))
	}
	if events[0].Tags["apperr.code"] != "iam.store_failed" {
		t.Fatalf("unexpected tags: %+v", events[0].Tags)
	}
	assertSpanExceptionStacktrace(t, sc)
}

func assertPanicMetricRecorded(t *testing.T, mr *sdkmetric.ManualReader, want int64) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := mr.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	var total int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "http.server.panics" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				continue
			}
			for _, dp := range sum.DataPoints {
				total += dp.Value
			}
		}
	}
	if total != want {
		t.Fatalf("http.server.panics total = %d, want %d", total, want)
	}
}

func assertSpanExceptionStacktrace(t *testing.T, sc *spanCollector) {
	t.Helper()
	spans := sc.Snapshot()
	if len(spans) == 0 {
		t.Fatal("expected recorded spans")
	}
	for _, ev := range spans[0].Events() {
		if ev.Name != "exception" {
			continue
		}
		for _, kv := range ev.Attributes {
			if kv.Key == semconv.ExceptionStacktraceKey && kv.Value.AsString() != "" {
				return
			}
		}
	}
	t.Fatalf("expected exception event with %s attribute on span[0]", semconv.ExceptionStacktraceKey)
}
