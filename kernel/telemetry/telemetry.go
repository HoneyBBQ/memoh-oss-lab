// Package telemetry provides OpenTelemetry SDK setup, attribute privacy filtering,
// trace-correlated structured slog initialization, and canonical per-request Wide Events.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	otelruntime "go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

var allowlistedAttrPrefixes = []string{
	"http.",
	"rpc.",
	"db.",
	"net.",
	"url.",
	"server.",
	"client.",
	"user_agent.",
	"otel.",
	"error.",
	"exception.",
	"feature_flag.",
	"messaging.",
	"redis.",
	"blob.",
}

// ExtendedLatencyBuckets defines explicit histogram bucket boundaries (in seconds) up to 300s (5m)
// so long-running streaming, RPC, background job, and object storage operations retain accurate P95/P99 quantiles.
var ExtendedLatencyBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.075, 0.1,
	0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10,
	15, 30, 60, 120, 300,
}

var extendedLatencyInstruments = []string{
	"http.server.request.duration",
	"http.client.request.duration",
	"rpc.server.duration",
	"rpc.client.duration",
	"rpc.server.call.duration",
	"rpc.client.call.duration",
	"messaging.process.duration",
	"blob.operation.duration",
}

type suppressTracingKey struct{}

// SuppressTracing marks ctx so any downstream span creation (including DB and Redis child spans)
// is dropped at sampling time when evaluated by NewSuppressionSampler.
func SuppressTracing(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, suppressTracingKey{}, true)
}

// IsTracingSuppressed reports whether SuppressTracing was applied to ctx.
func IsTracingSuppressed(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	suppressed, _ := ctx.Value(suppressTracingKey{}).(bool)
	return suppressed
}

type suppressionSampler struct {
	delegate sdktrace.Sampler
}

// NewSuppressionSampler wraps delegate so spans started under a SuppressTracing context
// always return sdktrace.Drop before consulting delegate.
func NewSuppressionSampler(delegate sdktrace.Sampler) sdktrace.Sampler {
	if delegate == nil {
		delegate = sdktrace.AlwaysSample()
	}
	return suppressionSampler{delegate: delegate}
}

func (s suppressionSampler) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	if IsTracingSuppressed(p.ParentContext) {
		return sdktrace.SamplingResult{
			Decision:   sdktrace.Drop,
			Tracestate: trace.SpanContextFromContext(p.ParentContext).TraceState(),
		}
	}
	return s.delegate.ShouldSample(p)
}

func (s suppressionSampler) Description() string {
	return "SuppressionSampler{" + s.delegate.Description() + "}"
}

// StartLinkedRootSpan starts a fresh root trace span (trace.WithNewRoot) and links back to
// remoteParent and/or any active span on ctx via trace.WithLinks so async background consumers
// never inherit long-lived or ambient parent TraceIDs.
func StartLinkedRootSpan(
	ctx context.Context,
	tracer trace.Tracer,
	spanName string,
	remoteParent trace.SpanContext,
	opts ...trace.SpanStartOption,
) (context.Context, trace.Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tracer == nil {
		tracer = otel.Tracer("kernel/telemetry")
	}

	var links []trace.Link
	if remoteParent.IsValid() {
		links = append(links, trace.Link{SpanContext: remoteParent})
	}
	if ambient := trace.SpanContextFromContext(ctx); ambient.IsValid() {
		if !remoteParent.IsValid() || ambient.TraceID() != remoteParent.TraceID() || ambient.SpanID() != remoteParent.SpanID() {
			links = append(links, trace.Link{SpanContext: ambient})
		}
	}

	startOpts := make([]trace.SpanStartOption, 0, len(opts)+2)
	startOpts = append(startOpts, trace.WithNewRoot())
	if len(links) > 0 {
		startOpts = append(startOpts, trace.WithLinks(links...))
	}
	startOpts = append(startOpts, opts...)
	return tracer.Start(ctx, spanName, startOpts...)
}

// isAllowlistedAttrKey enforces A5 Guardrail #6: only semantic infrastructure prefixes and
// approved non-PII correlation keys may leave the process in exported spans.
func isAllowlistedAttrKey(key attribute.Key) bool {
	k := string(key)
	switch k {
	case "tenant.id", "actor.id", "auth.plane", "request.id", "webhook.provider":
		return true
	}
	for _, pfx := range allowlistedAttrPrefixes {
		if strings.HasPrefix(k, pfx) {
			return true
		}
	}
	return false
}

func filterAllowlistedAttrs(attrs []attribute.KeyValue) ([]attribute.KeyValue, int) {
	if len(attrs) == 0 {
		return nil, 0
	}
	kept := make([]attribute.KeyValue, 0, len(attrs))
	dropped := 0
	for _, kv := range attrs {
		if isAllowlistedAttrKey(kv.Key) {
			kept = append(kept, kv)
		} else {
			dropped++
		}
	}
	return kept, dropped
}

type allowlistSpan struct {
	sdktrace.ReadOnlySpan
}

func (s allowlistSpan) Attributes() []attribute.KeyValue {
	kept, _ := filterAllowlistedAttrs(s.ReadOnlySpan.Attributes())
	return kept
}

func (s allowlistSpan) DroppedAttributes() int {
	_, dropped := filterAllowlistedAttrs(s.ReadOnlySpan.Attributes())
	return s.ReadOnlySpan.DroppedAttributes() + dropped
}

func (s allowlistSpan) Events() []sdktrace.Event {
	orig := s.ReadOnlySpan.Events()
	if len(orig) == 0 {
		return nil
	}
	out := make([]sdktrace.Event, len(orig))
	for i, ev := range orig {
		kept, dropped := filterAllowlistedAttrs(ev.Attributes)
		out[i] = sdktrace.Event{
			Name:                  ev.Name,
			Attributes:            kept,
			DroppedAttributeCount: ev.DroppedAttributeCount + dropped,
			Time:                  ev.Time,
		}
	}
	return out
}

func (s allowlistSpan) Links() []sdktrace.Link {
	orig := s.ReadOnlySpan.Links()
	if len(orig) == 0 {
		return nil
	}
	out := make([]sdktrace.Link, len(orig))
	for i, lnk := range orig {
		kept, dropped := filterAllowlistedAttrs(lnk.Attributes)
		out[i] = sdktrace.Link{
			SpanContext:           lnk.SpanContext,
			Attributes:            kept,
			DroppedAttributeCount: lnk.DroppedAttributeCount + dropped,
		}
	}
	return out
}

type allowlistExporter struct {
	next sdktrace.SpanExporter
}

// NewAllowlistExporter wraps next so any span, event, or link attribute key outside the
// privacy allowlist is stripped prior to export.
func NewAllowlistExporter(next sdktrace.SpanExporter) sdktrace.SpanExporter {
	return &allowlistExporter{next: next}
}

func (e *allowlistExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if e == nil || e.next == nil || len(spans) == 0 {
		return nil
	}
	filtered := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, sp := range spans {
		filtered[i] = allowlistSpan{ReadOnlySpan: sp}
	}
	return e.next.ExportSpans(ctx, filtered)
}

func (e *allowlistExporter) Shutdown(ctx context.Context) error {
	if e == nil || e.next == nil {
		return nil
	}
	return e.next.Shutdown(ctx)
}

// Config defines structured logging and OpenTelemetry collector export settings for a process.
type Config struct {
	ServiceName      string  `json:"service_name"`
	Environment      string  `json:"environment,omitzero"`
	InstanceID       string  `json:"instance_id,omitzero"`
	LogLevel         string  `json:"log_level"`
	LogFormat        string  `json:"log_format"`
	AddSource        bool    `json:"add_source,omitzero"`
	OTLPEndpoint     string  `json:"otlp_endpoint,omitzero"`
	OTLPInsecure     bool    `json:"otlp_insecure,omitzero"`
	TraceSampleRatio float64 `json:"trace_sample_ratio"`
}

// DefaultConfig returns production-safe logging and trace sampling defaults for serviceName.
func DefaultConfig(serviceName string) Config {
	return Config{
		ServiceName:      serviceName,
		LogLevel:         "info",
		LogFormat:        "json",
		TraceSampleRatio: 0.1,
	}
}

// ApplyStandardOTelEnv overlays standard OpenTelemetry operator/collector environment variables
// onto cfg and reports whether OTEL_SDK_DISABLED=true is set.
func ApplyStandardOTelEnv(cfg Config) (effective Config, sdkDisabled bool) {
	effective = cfg

	if rawDisabled := strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED")); strings.EqualFold(rawDisabled, "true") {
		sdkDisabled = true
	}

	if svcName := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME")); svcName != "" {
		effective.ServiceName = svcName
	}

	var envEndpoint string
	if tracesEP := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")); tracesEP != "" {
		envEndpoint = stripSignalPathSuffix(tracesEP, "/v1/traces")
	} else if baseEP := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")); baseEP != "" {
		envEndpoint = baseEP
	}
	if envEndpoint != "" {
		effective.OTLPEndpoint = envEndpoint
	}

	var explicitInsecureSet bool
	if rawTracesInsec := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_INSECURE")); rawTracesInsec != "" {
		if parsed, err := strconv.ParseBool(rawTracesInsec); err == nil {
			explicitInsecureSet = true
			if strings.TrimSpace(effective.OTLPEndpoint) != "" {
				effective.OTLPInsecure = parsed
			}
		}
	} else if rawInsec := strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_INSECURE")); rawInsec != "" {
		if parsed, err := strconv.ParseBool(rawInsec); err == nil {
			explicitInsecureSet = true
			if strings.TrimSpace(effective.OTLPEndpoint) != "" {
				effective.OTLPInsecure = parsed
			}
		}
	}

	if envEndpoint != "" && !explicitInsecureSet {
		lowerEP := strings.ToLower(envEndpoint)
		switch {
		case strings.HasPrefix(lowerEP, "http://"):
			effective.OTLPInsecure = true
		case strings.HasPrefix(lowerEP, "https://"):
			effective.OTLPInsecure = false
		}
	}

	if rawSamplerArg := strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_ARG")); rawSamplerArg != "" {
		if ratio, err := strconv.ParseFloat(rawSamplerArg, 64); err == nil && !math.IsNaN(ratio) && !math.IsInf(ratio, 0) && ratio >= 0 && ratio <= 1 {
			effective.TraceSampleRatio = ratio
		}
	}

	return effective, sdkDisabled
}

func stripSignalPathSuffix(rawURL, suffix string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if strings.HasSuffix(strings.ToLower(trimmed), suffix) {
		return trimmed[:len(trimmed)-len(suffix)]
	}
	return rawURL
}

// Validate enforces telemetry log level, format, OTLP endpoint, and trace sample ratio bounds.
func (c Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.ServiceName) == "" {
		errs = append(errs, errors.New("telemetry: service_name is required"))
	}
	if _, ok := parseLogLevel(c.LogLevel); !ok {
		errs = append(errs, fmt.Errorf("telemetry: unsupported log_level %q (want debug|info|warn|error)", c.LogLevel))
	}
	switch strings.ToLower(strings.TrimSpace(c.LogFormat)) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("telemetry: unsupported log_format %q (want json|text)", c.LogFormat))
	}
	if math.IsNaN(c.TraceSampleRatio) || c.TraceSampleRatio < 0 || c.TraceSampleRatio > 1 {
		errs = append(errs, errors.New("telemetry: trace_sample_ratio must be in [0, 1]"))
	}
	endpoint := strings.TrimSpace(c.OTLPEndpoint)
	if endpoint == "" && c.OTLPInsecure {
		errs = append(errs, errors.New("telemetry: otlp_insecure requires otlp_endpoint"))
	}
	if endpoint != "" {
		if _, err := resolveOTLPURL(endpoint, c.OTLPInsecure); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func parseLogLevel(raw string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return slog.LevelInfo, false
	}
}

func resolveOTLPURL(rawEndpoint string, insecure bool) (string, error) {
	trimmed := strings.TrimSpace(rawEndpoint)
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("telemetry: invalid otlp_endpoint %q", rawEndpoint)
		}
		switch u.Scheme {
		case "http":
			if !insecure {
				return "", errors.New("telemetry: http:// otlp_endpoint requires otlp_insecure=true")
			}
		case "https":
			if insecure {
				return "", errors.New("telemetry: https:// otlp_endpoint conflicts with otlp_insecure=true")
			}
		default:
			return "", fmt.Errorf("telemetry: unsupported otlp_endpoint scheme %q", u.Scheme)
		}
		return u.String(), nil
	}
	scheme := "https"
	if insecure {
		scheme = "http"
	}
	u, err := url.Parse(scheme + "://" + trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("telemetry: invalid otlp_endpoint %q", rawEndpoint)
	}
	return u.String(), nil
}

type traceLogHandler struct {
	next slog.Handler
}

func (h *traceLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *traceLogHandler) Handle(ctx context.Context, rec slog.Record) error {
	if ctx != nil {
		if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
			var hasTraceID, hasSpanID bool
			rec.Attrs(func(a slog.Attr) bool {
				switch a.Key {
				case "trace_id":
					hasTraceID = true
				case "span_id":
					hasSpanID = true
				}
				return !hasTraceID || !hasSpanID
			})
			if !hasTraceID || !hasSpanID {
				rec = rec.Clone()
				if !hasTraceID {
					rec.AddAttrs(slog.String("trace_id", sc.TraceID().String()))
				}
				if !hasSpanID {
					rec.AddAttrs(slog.String("span_id", sc.SpanID().String()))
				}
			}
		}
	}
	return h.next.Handle(ctx, rec)
}

func (h *traceLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceLogHandler{next: h.next.WithAttrs(attrs)}
}

func (h *traceLogHandler) WithGroup(name string) slog.Handler {
	return &traceLogHandler{next: h.next.WithGroup(name)}
}

// NewLogger constructs a trace-correlated structured JSON slog.Logger writing to w (defaults to os.Stdout if nil).
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	base := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
	})
	return slog.New(&traceLogHandler{next: base})
}

// NewLoggerFromConfig constructs a trace-correlated structured JSON or text slog.Logger honoring Config
// level, format, source attribution, OTLP collector metadata, and canonical service.name attribute.
func NewLoggerFromConfig(w io.Writer, cfg Config) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	lvl, ok := parseLogLevel(cfg.LogLevel)
	if !ok {
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{
		Level:     lvl,
		AddSource: cfg.AddSource,
	}
	var base slog.Handler
	if strings.EqualFold(strings.TrimSpace(cfg.LogFormat), "text") {
		base = slog.NewTextHandler(w, opts)
	} else {
		base = slog.NewJSONHandler(w, opts)
	}
	handler := &traceLogHandler{next: base}

	baseAttrs := []any{slog.String("service.name", cfg.ServiceName)}
	if strings.TrimSpace(cfg.OTLPEndpoint) != "" {
		if resolved, err := resolveOTLPURL(cfg.OTLPEndpoint, cfg.OTLPInsecure); err == nil {
			baseAttrs = append(baseAttrs, slog.String("telemetry.otlp_endpoint", resolved))
		}
	}
	return slog.New(handler).With(baseAttrs...)
}

type setupOptions struct {
	spanExporters []sdktrace.SpanExporter
	metricReaders []sdkmetric.Reader
}

// SetupOption customizes OpenTelemetry SDK initialization (e.g. injecting in-memory test exporters/readers).
type SetupOption func(*setupOptions)

// WithSpanExporter registers an additional sdktrace.SpanExporter (wrapped with NewAllowlistExporter)
// and activates the SDK TracerProvider even when OTLPEndpoint is empty (unless OTEL_SDK_DISABLED=true).
func WithSpanExporter(exp sdktrace.SpanExporter) SetupOption {
	return func(o *setupOptions) {
		if exp != nil {
			o.spanExporters = append(o.spanExporters, exp)
		}
	}
}

// WithMetricReader registers an additional sdkmetric.Reader and activates the SDK MeterProvider
// even when OTLPEndpoint is empty (unless OTEL_SDK_DISABLED=true or OTEL_METRICS_EXPORTER=none).
func WithMetricReader(reader sdkmetric.Reader) SetupOption {
	return func(o *setupOptions) {
		if reader != nil {
			o.metricReaders = append(o.metricReaders, reader)
		}
	}
}

// Runtime binds the process logger, OpenTelemetry TracerProvider/MeterProvider, and OTLP collector target.
type Runtime struct {
	logger         *slog.Logger
	otlpURL        string
	sampleRatio    float64
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider
}

// Setup validates cfg (with standard OTEL_* env overrides), initializes the OpenTelemetry SDK or zero-cost noop
// providers when off, installs the strict W3C TraceContext-only propagator, and returns the process Runtime.
func Setup(ctx context.Context, cfg Config, opts ...SetupOption) (*Runtime, error) {
	return SetupWithWriter(ctx, os.Stdout, cfg, opts...)
}

// SetupWithWriter initializes the OpenTelemetry SDK and writes structured logs to w (defaults to os.Stdout if nil).
func SetupWithWriter(ctx context.Context, w io.Writer, cfg Config, opts ...SetupOption) (*Runtime, error) {
	effectiveCfg, sdkDisabled := ApplyStandardOTelEnv(cfg)
	if err := effectiveCfg.Validate(); err != nil {
		return nil, err
	}

	var sOpts setupOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&sOpts)
		}
	}

	// Strictly register W3C TraceContext ONLY — never Baggage — unconditionally, even in off-mode,
	// so propagation is always on while tenant or PII attributes cannot leak across hops.
	otel.SetTextMapPropagator(propagation.TraceContext{})

	if sdkDisabled {
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
		disabledLogCfg := effectiveCfg
		disabledLogCfg.OTLPEndpoint = ""
		disabledLogCfg.OTLPInsecure = false
		return &Runtime{
			logger:      NewLoggerFromConfig(w, disabledLogCfg),
			sampleRatio: effectiveCfg.TraceSampleRatio,
		}, nil
	}

	var otlpURL string
	if strings.TrimSpace(effectiveCfg.OTLPEndpoint) != "" {
		var err error
		otlpURL, err = resolveOTLPURL(effectiveCfg.OTLPEndpoint, effectiveCfg.OTLPInsecure)
		if err != nil {
			return nil, err
		}
	}

	metricsDisabledByEnv := strings.EqualFold(strings.TrimSpace(os.Getenv("OTEL_METRICS_EXPORTER")), "none")
	enableTraces := otlpURL != "" || len(sOpts.spanExporters) > 0
	enableMetrics := !metricsDisabledByEnv && (otlpURL != "" || len(sOpts.metricReaders) > 0)

	// True zero-cost off-mode: when no collector endpoint and no custom test exporters/readers are configured,
	// install noop providers so local/dev runs incur zero SDK span or metric allocation overhead.
	if !enableTraces && !enableMetrics {
		otel.SetTracerProvider(noop.NewTracerProvider())
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
		return &Runtime{
			logger:      NewLoggerFromConfig(w, effectiveCfg),
			sampleRatio: effectiveCfg.TraceSampleRatio,
		}, nil
	}

	res, err := buildResource(effectiveCfg)
	if err != nil {
		return nil, fmt.Errorf("telemetry: build resource: %w", err)
	}

	var (
		traceOpts  []otlptracehttp.Option
		metricOpts []otlpmetrichttp.Option
	)
	if otlpURL != "" {
		var parseErr error
		traceOpts, metricOpts, parseErr = buildOTLPHTTPOptions(otlpURL)
		if parseErr != nil {
			return nil, parseErr
		}
	}

	var (
		tp       *sdktrace.TracerProvider
		traceExp sdktrace.SpanExporter
	)
	if enableTraces {
		sampler := NewSuppressionSampler(
			sdktrace.ParentBased(sdktrace.TraceIDRatioBased(effectiveCfg.TraceSampleRatio)),
		)
		tpOpts := []sdktrace.TracerProviderOption{
			sdktrace.WithResource(res),
			sdktrace.WithSampler(sampler),
		}
		if otlpURL != "" {
			var traceErr error
			traceExp, traceErr = otlptracehttp.New(ctx, traceOpts...)
			if traceErr != nil {
				return nil, fmt.Errorf("telemetry: create otlp trace exporter: %w", traceErr)
			}
			tpOpts = append(tpOpts, sdktrace.WithSpanProcessor(
				sdktrace.NewBatchSpanProcessor(NewAllowlistExporter(traceExp)),
			))
		}
		for _, exp := range sOpts.spanExporters {
			tpOpts = append(tpOpts, sdktrace.WithSyncer(NewAllowlistExporter(exp)))
		}
		tp = sdktrace.NewTracerProvider(tpOpts...)
		otel.SetTracerProvider(tp)
	} else {
		otel.SetTracerProvider(noop.NewTracerProvider())
	}

	var mp *sdkmetric.MeterProvider
	if enableMetrics {
		mpOpts := []sdkmetric.Option{
			sdkmetric.WithResource(res),
			sdkmetric.WithView(buildExtendedLatencyViews()...),
		}
		if otlpURL != "" {
			metricExp, metricErr := otlpmetrichttp.New(ctx, metricOpts...)
			if metricErr != nil {
				if tp != nil {
					_ = tp.Shutdown(ctx)
				} else if traceExp != nil {
					_ = traceExp.Shutdown(ctx)
				}
				return nil, fmt.Errorf("telemetry: create otlp metric exporter: %w", metricErr)
			}
			mpOpts = append(mpOpts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp)))
		}
		for _, reader := range sOpts.metricReaders {
			mpOpts = append(mpOpts, sdkmetric.WithReader(reader))
		}
		mp = sdkmetric.NewMeterProvider(mpOpts...)
		otel.SetMeterProvider(mp)
		if rtErr := otelruntime.Start(otelruntime.WithMeterProvider(mp)); rtErr != nil {
			if tp != nil {
				_ = tp.Shutdown(ctx)
			}
			_ = mp.Shutdown(ctx)
			return nil, fmt.Errorf("telemetry: start go runtime metrics: %w", rtErr)
		}
	} else {
		otel.SetMeterProvider(metricnoop.NewMeterProvider())
	}

	return &Runtime{
		logger:         NewLoggerFromConfig(w, effectiveCfg),
		otlpURL:        otlpURL,
		sampleRatio:    effectiveCfg.TraceSampleRatio,
		tracerProvider: tp,
		meterProvider:  mp,
	}, nil
}

// NewRuntime validates cfg and initializes the process OpenTelemetry Runtime writing logs to w.
func NewRuntime(w io.Writer, cfg Config, opts ...SetupOption) (*Runtime, error) {
	return SetupWithWriter(context.Background(), w, cfg, opts...)
}

func buildExtendedLatencyViews() []sdkmetric.View {
	views := make([]sdkmetric.View, 0, len(extendedLatencyInstruments))
	for _, name := range extendedLatencyInstruments {
		views = append(views, sdkmetric.NewView(
			sdkmetric.Instrument{
				Name: name,
				Kind: sdkmetric.InstrumentKindHistogram,
			},
			sdkmetric.Stream{
				Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
					Boundaries: slices.Clone(ExtendedLatencyBuckets),
				},
			},
		))
	}
	return views
}

func buildResource(cfg Config) (*resource.Resource, error) {
	envName := strings.TrimSpace(cfg.Environment)
	if envName == "" {
		envName = strings.TrimSpace(os.Getenv("OTEL_DEPLOYMENT_ENVIRONMENT"))
	}
	if envName == "" {
		envName = "local"
	}

	instanceID := strings.TrimSpace(cfg.InstanceID)
	if instanceID == "" {
		if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
			instanceID = strings.TrimSpace(host)
		} else {
			instanceID = uuid.NewV7().String()
		}
	}

	svcRes := resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName(strings.TrimSpace(cfg.ServiceName)),
		semconv.DeploymentEnvironmentNameKey.String(envName),
		semconv.ServiceInstanceID(instanceID),
	)
	return resource.Merge(resource.Default(), svcRes)
}

func buildOTLPHTTPOptions(resolvedURL string) ([]otlptracehttp.Option, []otlpmetrichttp.Option, error) {
	u, err := url.Parse(resolvedURL)
	if err != nil || u.Host == "" {
		return nil, nil, fmt.Errorf("telemetry: parse resolved otlp url %q: %w", resolvedURL, err)
	}

	traceOpts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(u.Host)}
	metricOpts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpoint(u.Host)}

	if u.Scheme == "http" {
		traceOpts = append(traceOpts, otlptracehttp.WithInsecure())
		metricOpts = append(metricOpts, otlpmetrichttp.WithInsecure())
	}
	if trimmedPath := strings.TrimRight(u.Path, "/"); trimmedPath != "" {
		traceOpts = append(traceOpts, otlptracehttp.WithURLPath(trimmedPath+"/v1/traces"))
		metricOpts = append(metricOpts, otlpmetrichttp.WithURLPath(trimmedPath+"/v1/metrics"))
	}
	return traceOpts, metricOpts, nil
}

// Logger returns the configured process *slog.Logger.
func (r *Runtime) Logger() *slog.Logger {
	return r.logger
}

// OTLPURL returns the resolved OTLP collector URL (empty when OTLP export is disabled).
func (r *Runtime) OTLPURL() string {
	return r.otlpURL
}

// Enabled reports whether an active SDK TracerProvider or MeterProvider is installed (false in noop off-mode).
func (r *Runtime) Enabled() bool {
	return r != nil && (r.tracerProvider != nil || r.meterProvider != nil)
}

// TracerProvider returns the SDK TracerProvider managed by Runtime (nil when off-mode noop provider is active).
func (r *Runtime) TracerProvider() *sdktrace.TracerProvider {
	if r == nil {
		return nil
	}
	return r.tracerProvider
}

// MeterProvider returns the SDK MeterProvider managed by Runtime (nil when off-mode noop provider is active).
func (r *Runtime) MeterProvider() *sdkmetric.MeterProvider {
	if r == nil {
		return nil
	}
	return r.meterProvider
}

// ShouldSample deterministically decides whether requestID/traceID is sampled under TraceSampleRatio.
func (r *Runtime) ShouldSample(key string) bool {
	if r == nil || r.sampleRatio <= 0 {
		return false
	}
	if r.sampleRatio >= 1 {
		return true
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	threshold := uint64(r.sampleRatio * float64(math.MaxUint64))
	return h.Sum64() <= threshold
}

// Shutdown flushes and shuts down OpenTelemetry trace and metric providers cleanly during process exit.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r == nil {
		return nil
	}
	var errs []error
	if r.tracerProvider != nil {
		if err := r.tracerProvider.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("telemetry: shutdown tracer provider: %w", err))
		}
	}
	if r.meterProvider != nil {
		if err := r.meterProvider.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("telemetry: shutdown meter provider: %w", err))
		}
	}
	return errors.Join(errs...)
}

// WideEvent accumulates request-scoped attributes and feature flag evaluations for a single summary log.
type WideEvent struct {
	mu    sync.Mutex
	attrs map[string]any
	flags map[string]any
}

type wideEventKey struct{}

// NewWideEvent creates and attaches a WideEvent collector to ctx.
func NewWideEvent(ctx context.Context) (context.Context, *WideEvent) {
	we := &WideEvent{
		attrs: make(map[string]any, 8),
		flags: make(map[string]any),
	}
	return context.WithValue(ctx, wideEventKey{}, we), we
}

// WideEventFromContext retrieves the active WideEvent from ctx if present.
func WideEventFromContext(ctx context.Context) *WideEvent {
	we, _ := ctx.Value(wideEventKey{}).(*WideEvent)
	return we
}

// Set records a safe scalar attribute on the current request's WideEvent.
func (w *WideEvent) Set(key string, val any) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.attrs[key] = val
}

// RecordFlag records a feature flag evaluation on the current request's WideEvent for A/B analysis.
func (w *WideEvent) RecordFlag(flagKey string, value any) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flags[flagKey] = value
}

// Snapshot returns copies of collected attributes and flag evaluations.
func (w *WideEvent) Snapshot() (attrs, flags map[string]any) {
	if w == nil {
		return nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.attrs), maps.Clone(w.flags)
}

// Emit writes the canonical request summary log line to logger, automatically including trace_id and span_id if active on ctx.
func (w *WideEvent) Emit(ctx context.Context, logger *slog.Logger, msg string, status int, dur time.Duration) {
	if logger == nil || w == nil {
		return
	}
	attrs, flags := w.Snapshot()
	logAttrs := make([]slog.Attr, 0, len(attrs)+5)
	logAttrs = append(logAttrs,
		slog.Int("http_status", status),
		slog.Float64("duration_ms", float64(dur.Microseconds())/1000.0),
	)
	if ctx != nil {
		if sc := trace.SpanFromContext(ctx).SpanContext(); sc.IsValid() {
			if _, ok := attrs["trace_id"]; !ok {
				logAttrs = append(logAttrs, slog.String("trace_id", sc.TraceID().String()))
			}
			if _, ok := attrs["span_id"]; !ok {
				logAttrs = append(logAttrs, slog.String("span_id", sc.SpanID().String()))
			}
		}
	}
	for k, v := range attrs {
		logAttrs = append(logAttrs, slog.Any(k, v))
	}
	if len(flags) > 0 {
		logAttrs = append(logAttrs, slog.Any("flags", flags))
	}
	lvl := slog.LevelInfo
	if status >= 500 {
		lvl = slog.LevelError
	}
	logger.LogAttrs(ctx, lvl, msg, logAttrs...)
}
