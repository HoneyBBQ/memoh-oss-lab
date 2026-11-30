package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/telemetry"
)

func TestWideEventEmitIncludesFlagsAndTraceCorrelation(t *testing.T) {
	t.Parallel()

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	// Verify WideEvent.Emit injects trace_id and span_id even on a plain slog JSONHandler,
	// and avoids duplicate keys when used with telemetry.NewLogger.
	var plainBuf bytes.Buffer
	plainLogger := slog.New(slog.NewJSONHandler(&plainBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var telBuf bytes.Buffer
	telLogger := telemetry.NewLogger(&telBuf, slog.LevelInfo)

	spanCtx, span := tp.Tracer("test").Start(t.Context(), "GET /api/v1/teams")
	defer span.End()

	ctx, we := telemetry.NewWideEvent(spanCtx)
	we.Set("route", "GET /api/v1/teams")
	telemetry.WideEventFromContext(ctx).RecordFlag("new_planner", true)
	we.Emit(ctx, plainLogger, "http_request", 200, 12*time.Millisecond)
	we.Emit(ctx, telLogger, "http_request", 200, 12*time.Millisecond)

	wantTraceID := span.SpanContext().TraceID().String()
	wantSpanID := span.SpanContext().SpanID().String()

	for name, out := range map[string]string{"plain": plainBuf.String(), "telemetry": telBuf.String()} {
		if !strings.Contains(out, `"new_planner":true`) || !strings.Contains(out, `"http_status":200`) {
			t.Fatalf("%s logger unexpected wide event output: %s", name, out)
		}
		if got := strings.Count(out, `"trace_id"`); got != 1 {
			t.Fatalf("%s logger trace_id key count = %d, want 1 in: %s", name, got, out)
		}
		if got := strings.Count(out, `"span_id"`); got != 1 {
			t.Fatalf("%s logger span_id key count = %d, want 1 in: %s", name, got, out)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("unmarshal %s JSON log: %v", name, err)
		}
		if parsed["trace_id"] != wantTraceID || parsed["span_id"] != wantSpanID {
			t.Fatalf("%s logger trace correlation = (%v, %v), want (%s, %s)", name, parsed["trace_id"], parsed["span_id"], wantTraceID, wantSpanID)
		}
	}
}

func TestAllowlistExporterStripsDisallowedAttributes(t *testing.T) {
	t.Parallel()

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(telemetry.NewAllowlistExporter(memExp)),
	)
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	_, span := tp.Tracer("test").Start(
		t.Context(),
		"http.handle",
		trace.WithAttributes(
			attribute.String("http.request.method", "POST"),
			attribute.String("db.system", "postgresql"),
			attribute.String("blob.operation", "presign_put"),
			attribute.String("blob.bucket", "assets-prod"),
			attribute.String("tenant.id", "01950000-0000-7000-8000-000000000001"),
			attribute.String("user.email", "alice@example.com"),
		),
	)
	span.SetAttributes(
		attribute.String("feature_flag.key", "exp.fast_path"),
		attribute.String("secret_token", "sk_live_12345"),
		attribute.String("raw_body", `{"password":"hunter2"}`),
	)
	span.AddEvent("flag_checked", trace.WithAttributes(
		attribute.String("feature_flag.key", "exp.fast_path"),
		attribute.String("user.email", "alice@example.com"),
		attribute.String("api_key", "secret-key"),
	))
	span.End()

	spans := memExp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("exported spans = %d, want 1", len(spans))
	}

	gotAttrs := make(map[string]string, len(spans[0].Attributes))
	for _, kv := range spans[0].Attributes {
		gotAttrs[string(kv.Key)] = kv.Value.AsString()
	}

	for _, wantKey := range []string{"http.request.method", "db.system", "blob.operation", "blob.bucket", "tenant.id", "feature_flag.key"} {
		if _, ok := gotAttrs[wantKey]; !ok {
			t.Fatalf("expected allowlisted attribute %q to be preserved, got %v", wantKey, gotAttrs)
		}
	}
	for _, forbiddenKey := range []string{"user.email", "secret_token", "raw_body"} {
		if val, leaked := gotAttrs[forbiddenKey]; leaked {
			t.Fatalf("PII/secret attribute %q leaked with value %q", forbiddenKey, val)
		}
	}

	if len(spans[0].Events) != 1 {
		t.Fatalf("exported span events = %d, want 1", len(spans[0].Events))
	}
	evAttrs := make(map[string]string, len(spans[0].Events[0].Attributes))
	for _, kv := range spans[0].Events[0].Attributes {
		evAttrs[string(kv.Key)] = kv.Value.AsString()
	}
	if evAttrs["feature_flag.key"] != "exp.fast_path" {
		t.Fatalf("expected allowlisted event attribute feature_flag.key, got %v", evAttrs)
	}
	for _, forbiddenKey := range []string{"user.email", "api_key"} {
		if val, leaked := evAttrs[forbiddenKey]; leaked {
			t.Fatalf("disallowed event attribute %q leaked with value %q", forbiddenKey, val)
		}
	}
}

func TestTraceLogHandlerInjectsTraceAndSpanIDs(t *testing.T) {
	t.Parallel()

	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })

	var buf bytes.Buffer
	cfg := telemetry.DefaultConfig("edge-api")
	cfg.LogFormat = "json"
	logger := telemetry.NewLoggerFromConfig(&buf, cfg)

	// Logging without an active span must not emit empty trace_id/span_id fields.
	logger.InfoContext(t.Context(), "outside_span")
	firstLine := strings.TrimSpace(buf.String())
	if strings.Contains(firstLine, `"trace_id"`) || strings.Contains(firstLine, `"span_id"`) {
		t.Fatalf("expected no trace_id/span_id outside active span, got: %s", firstLine)
	}

	buf.Reset()
	spanCtx, span := tp.Tracer("test").Start(t.Context(), "inside_op")
	logger.With(slog.String("component", "router")).InfoContext(spanCtx, "inside_span")
	span.End()

	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("unmarshal slog JSON output: %v (raw: %s)", err, buf.String())
	}
	if record["trace_id"] != span.SpanContext().TraceID().String() {
		t.Fatalf("trace_id = %v, want %s", record["trace_id"], span.SpanContext().TraceID().String())
	}
	if record["span_id"] != span.SpanContext().SpanID().String() {
		t.Fatalf("span_id = %v, want %s", record["span_id"], span.SpanContext().SpanID().String())
	}
	if record["service.name"] != "edge-api" || record["component"] != "router" {
		t.Fatalf("missing base/child slog attributes: %v", record)
	}
}

func TestSetupShutdownLifecycleAndTraceContextOnlyPropagator(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	metricReader := sdkmetric.NewManualReader()

	cfg := telemetry.DefaultConfig("edge-api")
	cfg.Environment = "staging"
	cfg.InstanceID = "cell-us-east-1a-01"
	cfg.TraceSampleRatio = 1.0

	rt, err := telemetry.Setup(
		t.Context(),
		cfg,
		telemetry.WithSpanExporter(memExp),
		telemetry.WithMetricReader(metricReader),
	)
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if !rt.Enabled() || rt.TracerProvider() == nil || rt.MeterProvider() == nil {
		t.Fatal("expected TracerProvider and MeterProvider to be initialized when exporters/readers are provided")
	}

	// Verify global propagator injects W3C traceparent and strictly ignores W3C baggage.
	member, err := baggage.NewMember("tenant_secret", "sensitive")
	if err != nil {
		t.Fatalf("baggage.NewMember: %v", err)
	}
	bag, err := baggage.New(member)
	if err != nil {
		t.Fatalf("baggage.New: %v", err)
	}
	ctx := baggage.ContextWithBaggage(t.Context(), bag)
	ctx, span := otel.Tracer("test").Start(ctx, "propagate_check")
	carrier := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, carrier)
	span.End()

	if carrier.Get("traceparent") == "" {
		t.Fatalf("expected traceparent to be injected, got carrier=%v", carrier)
	}
	if leaked := carrier.Get("baggage"); leaked != "" {
		t.Fatalf("expected baggage propagation to be disabled, but got baggage=%q", leaked)
	}

	if err := rt.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
}

func TestSuppressTracingDropsRootAndChildSpans(t *testing.T) {
	memExp := tracetest.NewInMemoryExporter()
	cfg := telemetry.DefaultConfig("edge-api")
	cfg.TraceSampleRatio = 1.0

	rt, err := telemetry.Setup(t.Context(), cfg, telemetry.WithSpanExporter(memExp))
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.WithoutCancel(t.Context())) })

	if telemetry.IsTracingSuppressed(t.Context()) {
		t.Fatal("expected plain context not to have tracing suppressed")
	}

	suppressedCtx := telemetry.SuppressTracing(t.Context())
	if !telemetry.IsTracingSuppressed(suppressedCtx) {
		t.Fatal("expected SuppressTracing context to report IsTracingSuppressed=true")
	}

	// Simulate /readyz probe calling downstream Postgres & Redis instrumentation on suppressedCtx.
	dbCtx, dbSpan := otel.Tracer("otelpgx").Start(suppressedCtx, "db.ping")
	_, redisSpan := otel.Tracer("redisotel").Start(dbCtx, "redis.ping")
	redisSpan.End()
	dbSpan.End()

	if got := len(memExp.GetSpans()); got != 0 {
		t.Fatalf("expected 0 spans under SuppressTracing context, got %d", got)
	}

	// Non-suppressed request still samples cleanly.
	_, okSpan := otel.Tracer("test").Start(t.Context(), "normal.op")
	okSpan.End()
	if got := len(memExp.GetSpans()); got != 1 {
		t.Fatalf("expected 1 span on normal context, got %d", got)
	}
}

func TestZeroCostOffModeAndOTELSDKDisabled(t *testing.T) {
	// 1. Default config has empty OTLPEndpoint -> true zero-cost noop providers, while W3C propagation remains active!
	cfg := telemetry.DefaultConfig("edge-api")
	rt, err := telemetry.Setup(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Setup(off-mode) failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.WithoutCancel(t.Context())) })

	if rt.Enabled() || rt.TracerProvider() != nil || rt.MeterProvider() != nil {
		t.Fatalf("expected noop off-mode (nil SDK providers) when OTLPEndpoint is empty, got Enabled=%v", rt.Enabled())
	}
	_, noopSpan := otel.Tracer("test").Start(t.Context(), "noop_op")
	if noopSpan.IsRecording() {
		t.Fatal("expected noop non-recording span in zero-cost off-mode")
	}
	noopSpan.End()

	// Verify incoming W3C traceparent is still extracted and forwarded across hops even in off-mode!
	const upstreamTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	inCtx := otel.GetTextMapPropagator().Extract(t.Context(), propagation.MapCarrier{
		"traceparent": upstreamTP,
		"baggage":     "secret=1",
	})
	childCtx, childSpan := otel.Tracer("test").Start(inCtx, "forwarded_op")
	outCarrier := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(childCtx, outCarrier)
	childSpan.End()

	if outCarrier.Get("traceparent") != upstreamTP {
		t.Fatalf("expected W3C traceparent %q to propagate in off-mode, got %q", upstreamTP, outCarrier.Get("traceparent"))
	}
	if outCarrier.Get("baggage") != "" {
		t.Fatalf("expected baggage to remain stripped in off-mode, got %q", outCarrier.Get("baggage"))
	}

	// 2. OTEL_SDK_DISABLED=true overrides even an explicit OTLPEndpoint and custom exporters!
	t.Setenv("OTEL_SDK_DISABLED", "true")
	memExp := tracetest.NewInMemoryExporter()
	withEndpoint := telemetry.DefaultConfig("edge-api")
	withEndpoint.OTLPEndpoint = "127.0.0.1:4318"
	withEndpoint.OTLPInsecure = true

	disabledRT, err := telemetry.Setup(t.Context(), withEndpoint, telemetry.WithSpanExporter(memExp))
	if err != nil {
		t.Fatalf("Setup(OTEL_SDK_DISABLED=true) failed: %v", err)
	}
	if disabledRT.Enabled() || disabledRT.TracerProvider() != nil || disabledRT.MeterProvider() != nil || disabledRT.OTLPURL() != "" {
		t.Fatalf("expected OTEL_SDK_DISABLED=true to force off-mode, got Enabled=%v OTLPURL=%q", disabledRT.Enabled(), disabledRT.OTLPURL())
	}
	_, dropped := otel.Tracer("test").Start(t.Context(), "disabled_op")
	dropped.End()
	if len(memExp.GetSpans()) != 0 {
		t.Fatalf("expected 0 spans when OTEL_SDK_DISABLED=true, got %d", len(memExp.GetSpans()))
	}
}

func TestStandardOTelEnvOverridesAndMetricsExporterNone(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "overridden-service")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:4318/v1/traces")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.75")
	t.Setenv("OTEL_METRICS_EXPORTER", "none")

	base := telemetry.DefaultConfig("initial-service")
	effective, disabled := telemetry.ApplyStandardOTelEnv(base)
	if disabled {
		t.Fatal("expected disabled=false")
	}
	if effective.ServiceName != "overridden-service" {
		t.Fatalf("ServiceName = %q, want overridden-service", effective.ServiceName)
	}
	if effective.OTLPEndpoint != "http://127.0.0.1:4318" || !effective.OTLPInsecure {
		t.Fatalf("unexpected effective OTLP config: endpoint=%q insecure=%v", effective.OTLPEndpoint, effective.OTLPInsecure)
	}
	if effective.TraceSampleRatio != 0.75 {
		t.Fatalf("TraceSampleRatio = %v, want 0.75", effective.TraceSampleRatio)
	}

	var logBuf bytes.Buffer
	rt, err := telemetry.SetupWithWriter(t.Context(), &logBuf, base)
	if err != nil {
		t.Fatalf("SetupWithWriter with env overrides failed: %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 50*time.Millisecond)
		defer cancel()
		_ = rt.Shutdown(shutCtx)
	})

	if rt.TracerProvider() == nil {
		t.Fatal("expected TracerProvider enabled when OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is set")
	}
	if rt.MeterProvider() != nil {
		t.Fatal("expected MeterProvider nil when OTEL_METRICS_EXPORTER=none")
	}
	rt.Logger().Info("env_check")
	if !strings.Contains(logBuf.String(), `"service.name":"overridden-service"`) {
		t.Fatalf("expected overridden service.name in logs, got: %s", logBuf.String())
	}

	// Verify OTEL_EXPORTER_OTLP_ENDPOINT + OTEL_EXPORTER_OTLP_INSECURE fallback when TRACES_ENDPOINT is unset.
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "collector.internal:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	eff2, _ := telemetry.ApplyStandardOTelEnv(telemetry.DefaultConfig("svc"))
	if eff2.OTLPEndpoint != "collector.internal:4318" || !eff2.OTLPInsecure {
		t.Fatalf("expected OTEL_EXPORTER_OTLP_ENDPOINT + INSECURE override, got %+v", eff2)
	}
}

func TestStartLinkedRootSpanAlwaysStartsFreshTraceWithLinks(t *testing.T) {
	t.Parallel()

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })
	tracer := tp.Tracer("test")

	ambientCtx, ambientSpan := tracer.Start(t.Context(), "ambient.parent")
	_, remoteSpan := tracer.Start(t.Context(), "remote.producer")
	remoteSC := remoteSpan.SpanContext()
	remoteSpan.End()
	ambientSpan.End()
	memExp.Reset()

	_, rootSpan := telemetry.StartLinkedRootSpan(
		ambientCtx,
		tracer,
		"async.consumer",
		remoteSC,
		trace.WithSpanKind(trace.SpanKindConsumer),
	)
	rootSpan.End()

	spans := memExp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("exported spans = %d, want 1", len(spans))
	}
	got := spans[0]
	if got.Parent.IsValid() {
		t.Fatalf("expected fresh root span with no Parent, got Parent=%v", got.Parent)
	}
	if got.SpanContext.TraceID() == ambientSpan.SpanContext().TraceID() || got.SpanContext.TraceID() == remoteSC.TraceID() {
		t.Fatalf("expected fresh TraceID distinct from ambient and remote producer, got %s", got.SpanContext.TraceID())
	}
	if len(got.Links) != 2 {
		t.Fatalf("expected 2 SpanLinks (remoteParent + ambient), got %d", len(got.Links))
	}
}

func TestExtendedLatencyBucketsAndGoRuntimeMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	cfg := telemetry.DefaultConfig("edge-api")

	rt, err := telemetry.Setup(t.Context(), cfg, telemetry.WithMetricReader(reader))
	if err != nil {
		t.Fatalf("Setup with metric reader failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Shutdown(context.WithoutCancel(t.Context())) })

	meter := otel.Meter("test")
	targetInstruments := []string{
		"http.server.request.duration",
		"http.client.request.duration",
		"rpc.server.duration",
		"rpc.client.duration",
		"messaging.process.duration",
		"blob.operation.duration",
	}
	for _, name := range targetInstruments {
		hist, hErr := meter.Float64Histogram(name)
		if hErr != nil {
			t.Fatalf("create histogram %s: %v", name, hErr)
		}
		hist.Record(t.Context(), 180.0)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect metrics: %v", err)
	}

	seenExtended := make(map[string]bool)
	var sawGoroutineMetric bool
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "go.goroutine.count" {
				sawGoroutineMetric = true
			}
			if slices.Contains(targetInstruments, m.Name) {
				histData, ok := m.Data.(metricdata.Histogram[float64])
				if !ok || len(histData.DataPoints) == 0 {
					t.Fatalf("expected Histogram data points for %s, got %T", m.Name, m.Data)
				}
				if !slices.Equal(histData.DataPoints[0].Bounds, telemetry.ExtendedLatencyBuckets) {
					t.Fatalf("%s bounds = %v, want %v", m.Name, histData.DataPoints[0].Bounds, telemetry.ExtendedLatencyBuckets)
				}
				seenExtended[m.Name] = true
			}
		}
	}

	for _, name := range targetInstruments {
		if !seenExtended[name] {
			t.Errorf("missing extended 300s histogram view on %s", name)
		}
	}
	if !sawGoroutineMetric {
		t.Fatal("expected Go runtime metric go.goroutine.count from otelruntime.Start")
	}
}

func TestConfigValidateAndNewLoggerFromConfig(t *testing.T) {
	cfg := telemetry.DefaultConfig("edge-api")
	cfg.LogLevel = "debug"
	cfg.LogFormat = "text"
	cfg.AddSource = true
	cfg.OTLPEndpoint = "127.0.0.1:4318"
	cfg.OTLPInsecure = true
	cfg.TraceSampleRatio = 1.0

	rt, err := telemetry.NewRuntime(nil, cfg)
	if err != nil {
		t.Fatalf("NewRuntime failed: %v", err)
	}
	t.Cleanup(func() {
		// Short timeout since 127.0.0.1:4318 has no collector listening in unit tests.
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 50*time.Millisecond)
		defer cancel()
		_ = rt.Shutdown(shutCtx)
	})
	if rt.OTLPURL() != "http://127.0.0.1:4318" {
		t.Fatalf("OTLPURL = %q, want http://127.0.0.1:4318", rt.OTLPURL())
	}
	if !rt.ShouldSample("req-123") {
		t.Fatal("expected sample ratio 1.0 to sample request")
	}

	var buf bytes.Buffer
	logger := telemetry.NewLoggerFromConfig(&buf, cfg)
	logger.Debug("bootstrapped")
	logged := buf.String()
	if !strings.Contains(logged, "service.name=edge-api") ||
		!strings.Contains(logged, "source=") ||
		!strings.Contains(logged, "bootstrapped") {
		t.Fatalf("expected text format with service.name and source, got: %s", logged)
	}

	badRatio := telemetry.DefaultConfig("edge-api")
	badRatio.TraceSampleRatio = 1.5
	if err := badRatio.Validate(); err == nil {
		t.Fatal("expected Validate to reject trace_sample_ratio > 1")
	}

	badInsecure := telemetry.DefaultConfig("edge-api")
	badInsecure.OTLPInsecure = true
	if err := badInsecure.Validate(); err == nil {
		t.Fatal("expected Validate to reject otlp_insecure without otlp_endpoint")
	}
}
