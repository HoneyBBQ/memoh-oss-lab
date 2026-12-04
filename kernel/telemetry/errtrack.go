package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/getsentry/sentry-go"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpclient"
)

const (
	firstPartyModulePrefix = "github.com/felinics/memoh/v2"
	generatedPathSegment   = "/gen/"
	sqlcPathSegment        = "/sqlcgen/"

	maxSentryFlushTimeout = 2 * time.Second
	maxCapturePCs         = 32
	panicCallerSkip       = 2
	errorCallerSkip       = 3

	mechanismPanic     = "memoh.panic"
	mechanismAppErr    = "memoh.apperr"
	mechanismRiver     = "memoh.river"
	mechanismFatal     = "memoh.fatal"
	defaultFingerprint = "{{ default }}"

	tagServiceName    = "service.name"
	tagAuthPlane      = "auth.plane"
	tagTenantID       = "tenant.id"
	tagRequestID      = "request.id"
	tagHTTPRoute      = "http.route"
	tagHTTPMethod     = "http.method"
	tagHTTPStatusCode = "http.status_code"
	tagAppErrCode     = "apperr.code"
	tagAppErrKind     = "apperr.kind"
	tagRiverQueue     = "river.queue"
	tagRiverJobKind   = "river.job_kind"
	tagRiverJobID     = "river.job_id"
	tagRiverAttempt   = "river.attempt"
	tagRiverWillRetry = "river.will_retry"
	tagTraceID        = "trace_id"
	tagComponent      = "component"

	redactedValue = "[REDACTED]"
)

var (
	defaultErrorTracker atomic.Pointer[errorReporterSlot]

	errTextURLPattern      = regexp.MustCompile(`https?://[^\s"'<>]+`)
	errTextRelQueryPattern = regexp.MustCompile(`(?:^|\s)(/[^\s"'<>?]+\?[^\s"'<>]+)`)
	errTextBearerPattern   = regexp.MustCompile(`(?i)Bearer\s+[^\s"'<>]+`)
	sensitiveFieldTerms    = []string{
		"password",
		"secret",
		"token",
		"cookie",
		"authorization",
		"email",
		"otp",
		"totp",
		"credential",
		"dsn",
		"api_key",
		"private_key",
	}
)

// ErrorEventSummary is a transport-neutral representation of a scrubbed error-tracking event for tests.
type ErrorEventSummary struct {
	// Level is the event severity level (e.g. "error" or "fatal").
	Level string
	// Message is the scrubbed event or primary exception message.
	Message string
	// Mechanism is the exception mechanism identifier (e.g. "memoh.panic", "memoh.apperr", "memoh.river").
	Mechanism string
	// Handled reports whether the error was handled (false for unhandled panics and fatal errors).
	Handled bool
	// TraceID is the correlated OpenTelemetry trace identifier when present.
	TraceID string
	// SpanID is the correlated OpenTelemetry span identifier when present.
	SpanID string
	// Tags contains safe non-PII event tags after BeforeSend scrubbing.
	Tags map[string]string
	// UserID contains the scrubbed principal UUID when authenticated.
	UserID string
	// Fingerprint contains the event grouping fingerprint.
	Fingerprint []string
}

// ErrorSink receives scrubbed error-tracking events without performing network I/O (intended for tests).
type ErrorSink interface {
	// SendErrorEvent records a single post-BeforeSend error-tracking event summary.
	SendErrorEvent(summary ErrorEventSummary)
}

// ErrorReporter is a vendor-neutral backend error-tracking driver interface.
// The built-in Sentry driver implements ErrorReporter, and custom drivers may be injected via WithErrorReporter.
type ErrorReporter interface {
	// Enabled reports whether the error reporter is active and accepting events.
	Enabled() bool
	// CaptureRequestError reports a qualifying server-side request error.
	CaptureRequestError(ctx context.Context, report RequestErrorReport)
	// CapturePanic reports an unhandled recovered panic as a fatal event.
	CapturePanic(ctx context.Context, report PanicReport)
	// CaptureJobError reports a qualifying background job failure.
	CaptureJobError(ctx context.Context, report JobErrorReport)
	// CaptureJobPanic reports a recovered background job panic.
	CaptureJobPanic(ctx context.Context, report JobPanicReport)
	// CaptureFatalError reports a fatal startup or process termination error.
	CaptureFatalError(ctx context.Context, err error)
	// Flush blocks until buffered error events are delivered or timeout elapses.
	Flush(timeout time.Duration)
	// Close releases resources held by the error reporter.
	Close()
}

// RequestErrorReport carries request-scoped error metadata for CaptureRequestError.
type RequestErrorReport struct {
	// Code is the canonical machine-readable apperr code.
	Code string
	// Kind is the semantic apperr classification.
	Kind apperr.Kind
	// HTTPStatus is the mapped HTTP status code.
	HTTPStatus int
	// Message is the safe client-facing error message.
	Message string
	// InternalError is the server-side cause description when present.
	InternalError string
	// Cause is the underlying Go error value.
	Cause error
	// Route is the low-cardinality HTTP route or ConnectRPC procedure pattern.
	Route string
	// Method is the HTTP method if applicable.
	Method string
	// RequestID is the inbound request correlation identifier.
	RequestID string
	// Op is the Sentry trace context operation name (e.g. "http.server" or "rpc.server").
	Op string
	// URL is the raw request URL (scrubbed before sending).
	URL string
	// QueryString is the raw request query string (scrubbed before sending).
	QueryString string
}

// PanicReport carries recovered panic metadata for CapturePanic.
type PanicReport struct {
	// Panic is the recovered panic value.
	Panic any
	// PCs holds captured program counters at the panic site.
	PCs []uintptr
	// Op is the Sentry trace context operation name.
	Op string
	// Route is the low-cardinality HTTP route or ConnectRPC procedure pattern.
	Route string
	// Method is the HTTP method if applicable.
	Method string
	// RequestID is the inbound request correlation identifier.
	RequestID string
	// Component identifies a background component when outside a request.
	Component string
}

// JobErrorReport carries River background job failure metadata for CaptureJobError.
type JobErrorReport struct {
	// JobID is the River job row identifier.
	JobID int64
	// JobKind is the River job kind string.
	JobKind string
	// Queue is the River queue name.
	Queue string
	// Attempt is the current execution attempt number.
	Attempt int
	// MaxAttempts is the configured maximum attempts for the job.
	MaxAttempts int
	// WillRetry reports whether River will schedule another attempt.
	WillRetry bool
	// Err is the job failure error.
	Err error
	// Tags holds optional non-PII diagnostic tags (such as events.consumer or events.type).
	Tags map[string]string
}

// JobPanicReport carries River background job panic metadata for CaptureJobPanic.
type JobPanicReport struct {
	// JobID is the River job row identifier.
	JobID int64
	// JobKind is the River job kind string.
	JobKind string
	// Queue is the River queue name.
	Queue string
	// Attempt is the current execution attempt number.
	Attempt int
	// MaxAttempts is the configured maximum attempts for the job.
	MaxAttempts int
	// Panic is the recovered panic value.
	Panic any
	// PCs holds captured program counters at the panic site before re-panicking.
	PCs []uintptr
	// Tags holds optional non-PII diagnostic tags.
	Tags map[string]string
}

// DiagnosticTags is a concurrency-safe per-execution tag bag attached to a context so downstream
// components can propagate diagnostic metadata (such as event consumer tags) up to an enclosing boundary.
type DiagnosticTags struct {
	mu   sync.Mutex
	tags map[string]string
}

type (
	diagnosticTagsKey struct{}
	errorReporterSlot struct {
		reporter ErrorReporter
	}
	errorTracker struct {
		client       *sentry.Client
		serviceName  string
		environment  string
		release      string
		captureDep   bool
		customActive bool
	}
)

type sinkTransport struct {
	sink ErrorSink
}

type principalContext struct {
	plane   string
	actorID string
	teamID  string
	reqID   string
	route   string
	method  string
}

// WithErrorSink registers a pure-Go ErrorSink for testing error-tracking capture without network I/O
// and activates the error tracker even when SentryDSN and OTLPEndpoint are empty.
func WithErrorSink(sink ErrorSink) SetupOption {
	return func(o *setupOptions) {
		if sink != nil {
			o.errorSink = sink
		}
	}
}

// WithErrorReporter injects a custom vendor-neutral ErrorReporter driver instead of initializing the built-in Sentry adapter.
func WithErrorReporter(reporter ErrorReporter) SetupOption {
	return func(o *setupOptions) {
		if reporter != nil {
			o.errorReporter = reporter
		}
	}
}

// WithDiagnosticTags attaches a fresh DiagnosticTags bag to ctx and returns the derived context and bag.
func WithDiagnosticTags(ctx context.Context) (context.Context, *DiagnosticTags) {
	if ctx == nil {
		ctx = context.Background()
	}
	bag := &DiagnosticTags{tags: make(map[string]string)}
	return context.WithValue(ctx, diagnosticTagsKey{}, bag), bag
}

// SetDiagnosticTags merges non-empty key/value pairs into any DiagnosticTags bag bound to ctx.
func SetDiagnosticTags(ctx context.Context, tags map[string]string) {
	if ctx == nil || len(tags) == 0 {
		return
	}
	bag, ok := ctx.Value(diagnosticTagsKey{}).(*DiagnosticTags)
	if !ok || bag == nil {
		return
	}
	bag.mu.Lock()
	defer bag.mu.Unlock()
	for k, v := range tags {
		if k != "" && v != "" {
			bag.tags[k] = v
		}
	}
}

// Snapshot returns a cloned map of recorded diagnostic tags (nil if empty or nil receiver).
func (d *DiagnosticTags) Snapshot() map[string]string {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.tags) == 0 {
		return nil
	}
	return maps.Clone(d.tags)
}

// CaptureCallers captures up to 32 live program counters skipping skip frames.
func CaptureCallers(skip int) []uintptr {
	var pcs [maxCapturePCs]uintptr
	n := runtime.Callers(max(skip, 0)+1, pcs[:])
	if n == 0 {
		return nil
	}
	return slices.Clone(pcs[:n])
}

// CaptureRequestError reports a qualifying server-side request error to the active error reporter.
func CaptureRequestError(ctx context.Context, report RequestErrorReport) {
	slot := defaultErrorTracker.Load()
	if slot == nil || slot.reporter == nil || !slot.reporter.Enabled() {
		return
	}
	slot.reporter.CaptureRequestError(ctx, report)
}

// CapturePanic reports an unhandled recovered panic to the active error reporter as a fatal event.
func CapturePanic(ctx context.Context, report PanicReport) {
	slot := defaultErrorTracker.Load()
	if slot == nil || slot.reporter == nil || !slot.reporter.Enabled() {
		return
	}
	if isAbortHandlerPanic(report.Panic) {
		return
	}
	slot.reporter.CapturePanic(ctx, report)
}

// CaptureJobError reports a qualifying background job failure to the active error reporter.
func CaptureJobError(ctx context.Context, report JobErrorReport) {
	slot := defaultErrorTracker.Load()
	if slot == nil || slot.reporter == nil || !slot.reporter.Enabled() {
		return
	}
	if report.Err == nil || errors.Is(report.Err, context.Canceled) {
		return
	}
	slot.reporter.CaptureJobError(ctx, report)
}

// CaptureJobPanic reports a recovered background job panic to the active error reporter.
func CaptureJobPanic(ctx context.Context, report JobPanicReport) {
	slot := defaultErrorTracker.Load()
	if slot == nil || slot.reporter == nil || !slot.reporter.Enabled() {
		return
	}
	if isAbortHandlerPanic(report.Panic) {
		return
	}
	slot.reporter.CaptureJobPanic(ctx, report)
}

// RecoverGoroutine recovers a panic in a deferred background goroutine call, logs it with trace
// correlation, and reports a fatal unhandled panic event to the active error reporter.
func RecoverGoroutine(ctx context.Context, logger *slog.Logger, component string) {
	rec := recover()
	if rec == nil {
		return
	}
	if isAbortHandlerPanic(rec) {
		panic(rec)
	}
	pcs := CaptureCallers(panicCallerSkip)
	if logger != nil {
		logger.ErrorContext(ctx, "background_goroutine_panicked",
			slog.String(tagComponent, component),
			slog.Any("panic", rec),
		)
	}
	CapturePanic(ctx, PanicReport{
		Panic:     rec,
		PCs:       pcs,
		Op:        "goroutine.panic",
		Component: component,
	})
	if slot := defaultErrorTracker.Load(); slot != nil && slot.reporter != nil {
		slot.reporter.Flush(maxSentryFlushTimeout)
	}
}

func hasErrorTrackerConfig(cfg Config, sOpts setupOptions) bool {
	return sOpts.errorReporter != nil ||
		strings.TrimSpace(cfg.SentryDSN.ExposeSecret()) != "" ||
		sOpts.sentryTransport != nil ||
		sOpts.errorSink != nil
}

func initErrorReporter(cfg Config, sOpts setupOptions) (ErrorReporter, error) {
	if sOpts.errorReporter != nil {
		return sOpts.errorReporter, nil
	}
	return initErrorTracker(cfg, sOpts)
}

func initErrorTracker(cfg Config, sOpts setupOptions) (*errorTracker, error) {
	dsn := strings.TrimSpace(cfg.SentryDSN.ExposeSecret())
	tr := sOpts.sentryTransport
	if tr == nil && sOpts.errorSink != nil {
		tr = &sinkTransport{sink: sOpts.errorSink}
	}

	env := resolveSentryEnvironment(cfg)
	release := strings.TrimSpace(cfg.SentryRelease)
	if release == "" {
		release = readVCSRevision()
	}

	pathRedactors := sanitizePathRedactors(sOpts.pathRedactors)
	clientOpts := sentry.ClientOptions{
		Dsn:              dsn,
		Environment:      env,
		Release:          release,
		SampleRate:       cfg.SentrySampleRate,
		ServerName:       strings.TrimSpace(cfg.InstanceID),
		AttachStacktrace: false,
		DataCollection: &sentry.DataCollection{
			UserInfo: sentry.Set(false),
			Cookies:  &sentry.KeyValueCollectionBehavior{Mode: sentry.CollectionOff},
			HTTPHeaders: &sentry.HeaderCollectionConfig{
				Request:  &sentry.KeyValueCollectionBehavior{Mode: sentry.CollectionOff},
				Response: &sentry.KeyValueCollectionBehavior{Mode: sentry.CollectionOff},
			},
			HTTPBodies:  []sentry.BodyType{},
			QueryParams: &sentry.KeyValueCollectionBehavior{Mode: sentry.CollectionOff},
		},
		BeforeSend: func(event *sentry.Event, hint *sentry.EventHint) *sentry.Event {
			return scrubSentryEvent(event, hint, pathRedactors)
		},
	}
	if tr != nil {
		clientOpts.Transport = tr
	} else {
		clientOpts.HTTPClient = httpclient.NewExternal(
			httpclient.DefaultTrustedConfig(),
			otelhttp.WithTracerProvider(tracenoop.NewTracerProvider()),
		)
	}

	client, err := sentry.NewClient(clientOpts)
	if err != nil {
		return nil, fmt.Errorf("telemetry: init sentry client: %w", err)
	}
	return &errorTracker{
		client:       client,
		serviceName:  strings.TrimSpace(cfg.ServiceName),
		environment:  env,
		release:      release,
		captureDep:   cfg.SentryCaptureDependencyErrors,
		customActive: tr != nil,
	}, nil
}

func (t *errorTracker) Enabled() bool {
	return t != nil && t.client != nil && t.client.IsEnabled()
}

func (t *errorTracker) Flush(timeout time.Duration) {
	if t == nil || t.client == nil || timeout <= 0 {
		return
	}
	_ = t.client.Flush(timeout)
}

func (t *errorTracker) Close() {
	if t == nil || t.client == nil {
		return
	}
	t.client.Close()
}

func (t *errorTracker) CaptureFatalError(ctx context.Context, err error) {
	if !t.Enabled() || err == nil || errors.Is(err, context.Canceled) {
		return
	}
	ev := t.newBaseEvent(ctx, "process.fatal", "")
	ev.Level = sentry.LevelFatal
	code := apperr.CodeInternalError
	if ae, ok := errors.AsType[*apperr.Error](err); ok && strings.TrimSpace(ae.Code) != "" {
		code = ae.Code
		ev.Tags[tagAppErrCode] = ae.Code
		ev.Tags[tagAppErrKind] = ae.Kind.String()
	}
	ev.Fingerprint = []string{defaultFingerprint, code}
	attachException(ev, err, "", mechanismFatal, false, CaptureCallers(errorCallerSkip))
	t.client.CaptureEvent(ev, nil, nil)
}

func (t *errorTracker) CaptureRequestError(ctx context.Context, report RequestErrorReport) {
	if !t.Enabled() || !shouldCaptureRequestError(report, t.captureDep) {
		return
	}
	op := report.Op
	if op == "" {
		op = "http.server"
	}
	ev := t.newBaseEvent(ctx, op, report.Route)
	ev.Level = sentry.LevelError

	code := strings.TrimSpace(report.Code)
	if code == "" {
		code = apperr.CodeInternalError
	}
	ev.Tags[tagAppErrCode] = code
	ev.Tags[tagAppErrKind] = report.Kind.String()
	if report.Route != "" {
		ev.Tags[tagHTTPRoute] = report.Route
	}
	if report.Method != "" {
		ev.Tags[tagHTTPMethod] = report.Method
	}
	if report.HTTPStatus > 0 {
		ev.Tags[tagHTTPStatusCode] = strconv.Itoa(report.HTTPStatus)
	}
	if report.RequestID != "" {
		ev.Tags[tagRequestID] = report.RequestID
	}
	if report.URL != "" || report.QueryString != "" || report.Method != "" {
		ev.Request = &sentry.Request{
			Method:      report.Method,
			URL:         report.URL,
			QueryString: report.QueryString,
		}
	}
	ev.Fingerprint = []string{defaultFingerprint, code}

	cause := report.Cause
	if cause == nil && report.InternalError != "" {
		cause = errors.New(report.InternalError)
	}
	attachException(ev, cause, report.InternalError, mechanismAppErr, true, CaptureCallers(errorCallerSkip))
	t.client.CaptureEvent(ev, nil, nil)
}

func (t *errorTracker) CapturePanic(ctx context.Context, report PanicReport) {
	if !t.Enabled() || isAbortHandlerPanic(report.Panic) {
		return
	}
	op := report.Op
	if op == "" {
		op = "http.server"
	}
	ev := t.newBaseEvent(ctx, op, report.Route)
	ev.Level = sentry.LevelFatal
	ev.Fingerprint = []string{defaultFingerprint}

	if report.Route != "" {
		ev.Tags[tagHTTPRoute] = report.Route
	}
	if report.Method != "" {
		ev.Tags[tagHTTPMethod] = report.Method
	}
	if report.RequestID != "" {
		ev.Tags[tagRequestID] = report.RequestID
	}
	if report.Component != "" {
		ev.Tags[tagComponent] = report.Component
	}
	ev.Tags[tagAppErrCode] = apperr.CodeInternalError
	ev.Tags[tagAppErrKind] = apperr.KindInternal.String()

	panicErr := panicToError(report.Panic)
	pcs := report.PCs
	if len(pcs) == 0 {
		pcs = CaptureCallers(panicCallerSkip)
	}
	attachException(ev, panicErr, panicErr.Error(), mechanismPanic, false, pcs)
	t.client.CaptureEvent(ev, nil, nil)
}

func (t *errorTracker) CaptureJobError(ctx context.Context, report JobErrorReport) {
	if !t.Enabled() || report.Err == nil || errors.Is(report.Err, context.Canceled) {
		return
	}
	ev := t.newBaseEvent(ctx, "queue.process", report.JobKind)
	ev.Level = sentry.LevelError

	code := apperr.CodeInternalError
	kind := apperr.KindInternal
	if ae, ok := errors.AsType[*apperr.Error](report.Err); ok {
		if strings.TrimSpace(ae.Code) != "" {
			code = ae.Code
		}
		kind = ae.Kind
	}

	ev.Tags[tagAppErrCode] = code
	ev.Tags[tagAppErrKind] = kind.String()
	applyJobTags(ev.Tags, report.JobID, report.JobKind, report.Queue, report.Attempt, report.WillRetry, report.Tags)
	ev.Fingerprint = []string{defaultFingerprint, report.JobKind, code}
	attachException(ev, report.Err, "", mechanismRiver, true, CaptureCallers(errorCallerSkip))
	t.client.CaptureEvent(ev, nil, nil)
}

func (t *errorTracker) CaptureJobPanic(ctx context.Context, report JobPanicReport) {
	if !t.Enabled() || isAbortHandlerPanic(report.Panic) {
		return
	}
	ev := t.newBaseEvent(ctx, "queue.process", report.JobKind)
	ev.Level = sentry.LevelFatal
	ev.Fingerprint = []string{defaultFingerprint}
	ev.Tags[tagAppErrCode] = apperr.CodeInternalError
	ev.Tags[tagAppErrKind] = apperr.KindInternal.String()
	applyJobTags(ev.Tags, report.JobID, report.JobKind, report.Queue, report.Attempt, false, report.Tags)

	panicErr := panicToError(report.Panic)
	pcs := report.PCs
	if len(pcs) == 0 {
		pcs = CaptureCallers(panicCallerSkip)
	}
	attachException(ev, panicErr, panicErr.Error(), mechanismPanic, false, pcs)
	t.client.CaptureEvent(ev, nil, nil)
}

func (t *errorTracker) newBaseEvent(ctx context.Context, op, desc string) *sentry.Event {
	ev := sentry.NewEvent()
	ev.Platform = "go"
	ev.Environment = t.environment
	ev.Release = t.release
	if t.serviceName != "" {
		ev.Tags[tagServiceName] = t.serviceName
	}

	sc := extractSpanContext(ctx)
	if sc.IsValid() {
		ev.Contexts["trace"] = sentry.TraceContext{
			TraceID:     sentry.TraceID(sc.TraceID()),
			SpanID:      sentry.SpanID(sc.SpanID()),
			Op:          op,
			Description: desc,
		}.Map()
		ev.Tags[tagTraceID] = sc.TraceID().String()
	}

	attachPrincipalContext(ctx, ev)
	return ev
}

func (s *sinkTransport) Flush(time.Duration) bool              { return true }
func (s *sinkTransport) FlushWithContext(context.Context) bool { return true }
func (s *sinkTransport) Configure(sentry.ClientOptions)        {}
func (s *sinkTransport) Close()                                {}
func (s *sinkTransport) SendEvent(ev *sentry.Event)            { s.sink.SendErrorEvent(summarizeEvent(ev)) }

func shouldCaptureRequestError(report RequestErrorReport, captureDep bool) bool {
	if report.HTTPStatus < http.StatusInternalServerError {
		return false
	}
	if errors.Is(report.Cause, context.Canceled) ||
		errors.Is(report.Cause, context.DeadlineExceeded) ||
		errors.Is(report.Cause, http.ErrAbortHandler) {
		return false
	}
	switch report.Kind {
	case apperr.KindInternal:
		return true
	case apperr.KindDependency:
		return captureDep
	default:
		return false
	}
}

func isAbortHandlerPanic(v any) bool {
	err, ok := v.(error)
	return ok && errors.Is(err, http.ErrAbortHandler)
}

func resolveSentryEnvironment(cfg Config) string {
	if env := strings.TrimSpace(cfg.SentryEnvironment); env != "" {
		return env
	}
	if env := strings.TrimSpace(cfg.Environment); env != "" {
		return env
	}
	return strings.TrimSpace(os.Getenv(envOTELDeploymentEnvironment))
}

func extractSpanContext(ctx context.Context) trace.SpanContext {
	if we := WideEventFromContext(ctx); we != nil {
		if sc := we.spanContext(); sc.IsValid() {
			return sc
		}
	}
	if ctx != nil {
		return trace.SpanFromContext(ctx).SpanContext()
	}
	return trace.SpanContext{}
}

func attachPrincipalContext(ctx context.Context, ev *sentry.Event) {
	p := extractPrincipalContext(ctx)
	if p.plane != "" {
		ev.Tags[tagAuthPlane] = p.plane
	}
	if p.teamID != "" {
		ev.Tags[tagTenantID] = p.teamID
	}
	if p.actorID != "" {
		ev.User = sentry.User{ID: p.actorID}
	}
	if p.reqID != "" {
		ev.Tags[tagRequestID] = p.reqID
	}
	if p.route != "" {
		ev.Tags[tagHTTPRoute] = p.route
	}
	if p.method != "" {
		ev.Tags[tagHTTPMethod] = p.method
	}
}

func extractPrincipalContext(ctx context.Context) principalContext {
	var p principalContext
	if ctx == nil {
		return p
	}
	if ac, ok := authctx.FromContext(ctx); ok {
		p.plane = string(ac.Plane)
		if ac.ActorID != uuid.Nil() {
			p.actorID = ac.ActorID.String()
		}
		if ac.TeamID != uuid.Nil() {
			p.teamID = ac.TeamID.String()
		}
	}
	if we := WideEventFromContext(ctx); we != nil {
		attrs, _ := we.Snapshot()
		mergeWideEventPrincipal(&p, attrs)
	}
	return p
}

func mergeWideEventPrincipal(p *principalContext, attrs map[string]any) {
	if p.plane == "" {
		p.plane, _ = attrs[logFieldPlane].(string)
	}
	if p.actorID == "" {
		p.actorID, _ = attrs[logFieldActorID].(string)
	}
	if p.teamID == "" {
		p.teamID, _ = attrs[logFieldTeamID].(string)
	}
	p.reqID, _ = attrs["request_id"].(string)
	p.route, _ = attrs["http_route"].(string)
	p.method, _ = attrs["method"].(string)
}

func applyJobTags(
	tags map[string]string,
	jobID int64,
	jobKind, queue string,
	attempt int,
	willRetry bool,
	extra map[string]string,
) {
	if jobID > 0 {
		tags[tagRiverJobID] = strconv.FormatInt(jobID, 10)
	}
	if jobKind != "" {
		tags[tagRiverJobKind] = jobKind
	}
	if queue != "" {
		tags[tagRiverQueue] = queue
	}
	if attempt > 0 {
		tags[tagRiverAttempt] = strconv.Itoa(attempt)
	}
	if willRetry {
		tags[tagRiverWillRetry] = "true"
	}
	for k, v := range extra {
		if k != "" && v != "" && !isSensitiveKey(k) {
			tags[k] = v
		}
	}
}

func attachException(
	ev *sentry.Event,
	err error,
	overrideValue string,
	mechType string,
	handled bool,
	fallbackPCs []uintptr,
) {
	exType, exValue, pcs := resolveExceptionDetails(ev, err, overrideValue, mechType, fallbackPCs)
	ev.Message = exValue
	ev.Exception = []sentry.Exception{{
		Type:  exType,
		Value: exValue,
		Mechanism: &sentry.Mechanism{
			Type:    mechType,
			Handled: new(handled),
		},
		Stacktrace: buildSentryStacktrace(pcs),
	}}
}

func resolveExceptionDetails(
	ev *sentry.Event,
	err error,
	overrideValue string,
	mechType string,
	fallbackPCs []uintptr,
) (string, string, []uintptr) {
	if err == nil {
		exValue := overrideValue
		if exValue == "" {
			exValue = mechType
		}
		return mechType, exValue, fallbackPCs
	}

	ae, isAppErr := errors.AsType[*apperr.Error](err)
	if !isAppErr {
		exValue := overrideValue
		if exValue == "" {
			exValue = err.Error()
		}
		return fmt.Sprintf("%T", err), exValue, fallbackPCs
	}

	pcs := fallbackPCs
	if originPCs := ae.OriginPCs(); len(originPCs) > 0 {
		pcs = originPCs
	}
	attachSafeAppErrFields(ev, ae.Fields)
	if ae.Unwrap() != nil {
		exValue := overrideValue
		if exValue == "" {
			exValue = ae.Unwrap().Error()
		}
		return fmt.Sprintf("%T", ae.Unwrap()), exValue, pcs
	}
	exValue := overrideValue
	if exValue == "" {
		exValue = ae.Error()
	}
	return ae.Code, exValue, pcs
}

func attachSafeAppErrFields(ev *sentry.Event, fields map[string]any) {
	if len(fields) == 0 {
		return
	}
	safe := make(map[string]any, len(fields))
	for k, v := range fields {
		if isSensitiveKey(k) {
			safe[k] = redactedValue
			continue
		}
		safe[k] = v
	}
	ev.Contexts["apperr_fields"] = safe
}

func buildSentryStacktrace(pcs []uintptr) *sentry.Stacktrace {
	if len(pcs) == 0 {
		return nil
	}
	cf := runtime.CallersFrames(pcs)
	frames := make([]sentry.Frame, 0, len(pcs))
	for {
		rf, more := cf.Next()
		if rf.Function != "" || rf.File != "" {
			sf := sentry.NewFrame(rf)
			sf.Filename = rf.File
			sf.AbsPath = rf.File
			sf.Lineno = rf.Line
			sf.InApp = isFirstPartyPackage(sf.Module)
			frames = append(frames, sf)
		}
		if !more {
			break
		}
	}
	if len(frames) == 0 {
		return nil
	}
	// Sentry expects frames ordered oldest -> newest (origin callsite at frames[len-1]).
	slices.Reverse(frames)
	frames = trimGoPanicFrames(frames)
	if len(frames) == 0 {
		return nil
	}
	return &sentry.Stacktrace{Frames: frames}
}

func trimGoPanicFrames(frames []sentry.Frame) []sentry.Frame {
	for i, f := range slices.Backward(frames) {
		if f.Module == "runtime" && f.Function == "gopanic" {
			trimmed := frames[:i]
			for len(trimmed) > 0 && trimmed[len(trimmed)-1].Module == "runtime" {
				trimmed = trimmed[:len(trimmed)-1]
			}
			return trimmed
		}
	}
	return frames
}

func isFirstPartyPackage(module string) bool {
	if !strings.HasPrefix(module, firstPartyModulePrefix) {
		return false
	}
	if strings.Contains(module, generatedPathSegment) || strings.Contains(module, sqlcPathSegment) {
		return false
	}
	return true
}

func panicToError(v any) error {
	if err, ok := v.(error); ok {
		return err
	}
	return fmt.Errorf("panic: %v", v)
}

func scrubSentryEvent(event *sentry.Event, _ *sentry.EventHint, redactors []PathRedactor) *sentry.Event {
	if event == nil {
		return nil
	}
	event.User.Email = ""
	event.User.IPAddress = ""
	event.User.Username = ""
	event.User.Name = ""
	event.User.Data = nil

	if event.Request != nil {
		event.Request.Cookies = ""
		event.Request.Data = ""
		event.Request.Env = nil
		event.Request.Headers = nil
		event.Request.URL = scrubURLFull(event.Request.URL, redactors)
		event.Request.QueryString = scrubURLQuery(event.Request.QueryString)
	}

	event.Message = scrubErrorText(event.Message, redactors)
	for i := range event.Exception {
		event.Exception[i].Value = scrubErrorText(event.Exception[i].Value, redactors)
	}
	for k, v := range event.Tags {
		if isSensitiveKey(k) {
			event.Tags[k] = redactedValue
		} else if v != "" {
			event.Tags[k] = scrubErrorText(v, redactors)
		}
	}
	if fields, ok := event.Contexts["apperr_fields"]; ok {
		for k, v := range fields {
			if isSensitiveKey(k) {
				fields[k] = redactedValue
			} else if str, isStr := v.(string); isStr {
				fields[k] = scrubErrorText(str, redactors)
			}
		}
	}
	return event
}

func scrubErrorText(raw string, redactors []PathRedactor) string {
	if raw == "" {
		return ""
	}
	scrubbed := errTextURLPattern.ReplaceAllStringFunc(raw, func(match string) string {
		return scrubURLFull(match, redactors)
	})
	scrubbed = errTextRelQueryPattern.ReplaceAllStringFunc(scrubbed, func(match string) string {
		trimmed := strings.TrimLeft(match, " \t\r\n")
		prefix := match[:len(match)-len(trimmed)]
		return prefix + scrubURLFull(trimmed, redactors)
	})
	scrubbed = errTextBearerPattern.ReplaceAllString(scrubbed, "Bearer "+redactedValue)
	return scrubPathTokens(scrubbed, redactors)
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, term := range sensitiveFieldTerms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func summarizeEvent(ev *sentry.Event) ErrorEventSummary {
	if ev == nil {
		return ErrorEventSummary{}
	}
	summary := ErrorEventSummary{
		Level:       string(ev.Level),
		Message:     ev.Message,
		Tags:        maps.Clone(ev.Tags),
		UserID:      ev.User.ID,
		Fingerprint: slices.Clone(ev.Fingerprint),
	}
	if len(ev.Exception) > 0 {
		ex := ev.Exception[len(ev.Exception)-1]
		if ex.Value != "" {
			summary.Message = ex.Value
		}
		if ex.Mechanism != nil {
			summary.Mechanism = ex.Mechanism.Type
			if ex.Mechanism.Handled != nil {
				summary.Handled = *ex.Mechanism.Handled
			}
		}
	}
	if tc, ok := ev.Contexts["trace"]; ok {
		switch v := tc["trace_id"].(type) {
		case sentry.TraceID:
			summary.TraceID = v.String()
		case string:
			summary.TraceID = v
		}
		switch v := tc["span_id"].(type) {
		case sentry.SpanID:
			summary.SpanID = v.String()
		case string:
			summary.SpanID = v
		}
	}
	return summary
}
