package httpkit

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

// DefaultTeamHeader is the canonical HTTP request header selecting an explicit team scope.
const DefaultTeamHeader = "X-Memoh-Team-ID"

const (
	maxUserAgentBytes      = 256
	maxAcceptLanguageBytes = 256
	maxRequestIDBytes      = 128

	asciiPrintableMin = 0x21
	asciiPrintableMax = 0x7E

	headerCORSAllowOrigin      = "Access-Control-Allow-Origin"
	headerCORSAllowCredentials = "Access-Control-Allow-Credentials"
	headerCORSExposeHeaders    = "Access-Control-Expose-Headers"
	headerCORSRequestMethod    = "Access-Control-Request-Method"
	headerCORSAllowMethods     = "Access-Control-Allow-Methods"
	headerCORSAllowHeaders     = "Access-Control-Allow-Headers"
	headerCORSMaxAge           = "Access-Control-Max-Age"

	corsAllowCredentialsTrue = "true"
	corsMaxAgeSeconds        = "600"
	corsAllowedMethods       = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
	corsExposedHeaders       = "X-Request-Id, X-Trace-Id, Retry-After, Connect-Content-Encoding, Connect-Accept-Encoding"

	upgradeWebSocket = "websocket"
	hostLocalhost    = "localhost"
	loopbackIPv4     = "127.0.0.1"
	loopbackIPv6     = "::1"

	httpkitInstrumentationName = "github.com/felinics/memoh/v2/kernel/httpkit"
	metricHTTPServerPanics     = "http.server.panics"
	metricUnitPanic            = "{panic}"
	attrPanicPlane             = "plane"
	attrPanicRoute             = "route"
	panicPlaneAnonymous        = "anonymous"
	panicCallerSkip            = 2
	defaultInternalMessage     = "internal server error"
)

var _ routeMatcher = (*Router)(nil)

// RequestMeta captures sanitized edge client network and transport metadata for the active HTTP request.
type RequestMeta struct {
	// RequestID is the sanitized inbound or generated request correlation identifier.
	RequestID string
	// ClientIP is the parsed remote peer IP address without port.
	ClientIP string
	// UserAgent is the bounded inbound User-Agent header value.
	UserAgent string
	// AcceptLanguage is the bounded inbound Accept-Language header value.
	AcceptLanguage string
	// LocalPlainHTTP reports whether the request arrived over loopback plain HTTP.
	LocalPlainHTTP bool
}

// EdgeConfig configures trusted browser origins, reverse proxy CIDRs, and request metadata policies.
type EdgeConfig struct {
	// TrustedOrigins lists exact "scheme://host[:port]" origins trusted for CSRF and CORS.
	TrustedOrigins []string `json:"trusted_origins,omitzero"`
	// TrustedProxyCIDRs lists reverse-proxy CIDR ranges allowed to supply X-Forwarded-For client IPs.
	TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs,omitzero" doc:"Reverse-proxy CIDR ranges trusted to supply X-Forwarded-For client IP hops"`
	// TeamHeader overrides DefaultTeamHeader when selecting an explicit team scope.
	TeamHeader string `json:"team_header,omitzero"`
	// AllowLocalPlainHTTP explicitly opts local loopback plain-HTTP development requests into LocalPlainHTTP metadata
	// and non-Secure redirect cookie downgrade; forbidden outside development environments.
	AllowLocalPlainHTTP bool `json:"allow_local_plain_http,omitzero" doc:"Allow loopback plain HTTP to downgrade Secure cookies in local development only"`
	// LocaleMatcher negotiates Accept-Language headers onto context when configured.
	LocaleMatcher *i18n.Matcher `json:"-"`
}

// Authenticator resolves an incoming HTTP request's credential into an AuthContext before header scrubbing.
type Authenticator interface {
	// Authenticate inspects r's credentials and returns the resolved AuthContext.
	Authenticate(r *http.Request) (authctx.AuthContext, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(r *http.Request) (authctx.AuthContext, error)

type (
	requestMetaKey     struct{}
	ceremonyCookiesKey struct{}
	edgeStateKey       struct{}
)

type edgeState struct {
	mu       sync.Mutex
	span     trace.Span
	method   string
	route    string
	routeSet bool
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	we          *telemetry.WideEvent
}

type routeMatcher interface {
	HasRoute(r *http.Request) bool
}

type edgeRuntime struct {
	cfg            EdgeConfig
	router         *Router
	matcher        routeMatcher
	protected      http.Handler
	authn          Authenticator
	logger         *slog.Logger
	trustedOrigins map[string]struct{}
	trustedProxies []netip.Prefix
	localeMatcher  *i18n.Matcher
}

// DefaultEdgeConfig returns a zero-trust EdgeConfig with no cross-origin browser exemptions.
func DefaultEdgeConfig() EdgeConfig {
	return EdgeConfig{TeamHeader: DefaultTeamHeader}
}

// WithCeremonyCookies attaches only preselected, short-lived ceremony values.
func WithCeremonyCookies(ctx context.Context, values map[string]string) context.Context {
	return context.WithValue(ctx, ceremonyCookiesKey{}, values)
}

// CeremonyCookie reads a value selected by the matched redirect route.
func CeremonyCookie(ctx context.Context, name string) (string, bool) {
	values, _ := ctx.Value(ceremonyCookiesKey{}).(map[string]string)
	value, ok := values[name]
	return value, ok
}

// WithRequestMeta attaches RequestMeta onto ctx (useful for EdgeMiddleware and unit tests).
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	return context.WithValue(ctx, requestMetaKey{}, meta)
}

// RequestMetaFromContext extracts RequestMeta from ctx, returning a zero value if absent.
func RequestMetaFromContext(ctx context.Context) RequestMeta {
	if ctx == nil {
		return RequestMeta{}
	}
	meta, _ := ctx.Value(requestMetaKey{}).(RequestMeta)
	return meta
}

// RecordRoute stamps a matched low-cardinality route pattern (e.g. "/webhooks/stripe" or "/iam.v1.IAMService/GetCurrentTeam")
// onto the otelhttp metric Labeler, the edge HTTP server Span, and the canonical request WideEvent.
func RecordRoute(ctx context.Context, method, routePattern string) {
	if ctx == nil || routePattern == "" {
		return
	}

	var span trace.Span
	resolvedMethod := strings.ToUpper(strings.TrimSpace(method))
	if st, ok := ctx.Value(edgeStateKey{}).(*edgeState); ok && st != nil {
		st.mu.Lock()
		if st.routeSet {
			st.mu.Unlock()
			return
		}
		st.routeSet = true
		st.route = routePattern
		span = st.span
		if resolvedMethod == "" {
			resolvedMethod = st.method
		}
		st.mu.Unlock()
	}
	if span == nil {
		span = trace.SpanFromContext(ctx)
	}

	if labeler, ok := otelhttp.LabelerFromContext(ctx); ok {
		labeler.Add(semconv.HTTPRoute(routePattern))
	}
	if span != nil {
		if resolvedMethod != "" {
			span.SetName(resolvedMethod + " " + routePattern)
		} else {
			span.SetName(routePattern)
		}
		if span.IsRecording() {
			span.SetAttributes(semconv.HTTPRoute(routePattern))
		}
	}
	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.Set("http_route", routePattern)
	}
}

// EdgeMiddleware enforces browser origin policy and authenticates before scrubbing raw credentials.
// Inbound traceparents are linked to independent server traces; unmatched requests use
// "HTTP <METHOD>" span names, and wide events record paths without query strings.
func EdgeMiddleware(
	next http.Handler,
	cfg EdgeConfig,
	authn Authenticator,
	logger *slog.Logger,
	otelOpts ...otelhttp.Option,
) http.Handler {
	csrf, trustedOrigins := buildEdgeCSRFProtection(next, cfg.TrustedOrigins)
	protected := csrf.Handler(next)
	router, _ := next.(*Router)
	matcher, _ := next.(routeMatcher)

	localeMatcher := cfg.LocaleMatcher
	if localeMatcher == nil {
		localeMatcher = i18n.DefaultMatcher()
	}

	rt := &edgeRuntime{
		cfg:            cfg,
		router:         router,
		matcher:        matcher,
		protected:      protected,
		authn:          authn,
		logger:         logger,
		trustedOrigins: trustedOrigins,
		trustedProxies: parseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs),
		localeMatcher:  localeMatcher,
	}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveEdgeRequest(w, r, rt)
	})

	handlerOpts := make([]otelhttp.Option, 0, len(otelOpts)+3)
	handlerOpts = append(handlerOpts,
		otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }),
		otelhttp.WithFilter(func(r *http.Request) bool {
			return !isProbeRequest(r) && !isWebSocketUpgrade(r)
		}),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return "HTTP " + r.Method
		}),
	)
	handlerOpts = append(handlerOpts, otelOpts...)

	return otelhttp.NewHandler(inner, "http.edge", handlerOpts...)
}

// InternalEdgeMiddleware wraps the internal ConnectRPC H2C listener (:9090) with X-Request-Id propagation,
// RequestMeta attachment, and canonical WideEvent summary logging without creating a duplicate otelhttp server span.
func InternalEdgeMiddleware(next http.Handler, logger *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		probe := isProbeRequest(r)

		reqID := sanitizeRequestID(r.Header.Get(HeaderRequestID))
		w.Header().Set(HeaderRequestID, reqID)

		ctx, we := telemetry.NewWideEvent(r.Context())
		if probe {
			ctx = telemetry.SuppressTracing(ctx)
		}
		ctx = context.WithValue(ctx, edgeStateKey{}, &edgeState{
			method: strings.ToUpper(strings.TrimSpace(r.Method)),
		})
		ctx = WithRequestMeta(ctx, extractRequestMeta(r, reqID, nil, false))

		we.Set("request_id", reqID)
		we.Set("method", r.Method)
		we.Set("path", r.URL.Path)

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, we: we}
		defer func() {
			if recovered := recover(); recovered != nil {
				handleEdgePanic(ctx, rec, r, nil, we, logger, probe, start, recovered, "rpc.server", "internal_rpc_request")
			}
		}()

		next.ServeHTTP(rec, r.WithContext(ctx))
		if !probe || rec.status >= http.StatusBadRequest {
			we.Emit(ctx, logger, "internal_rpc_request", rec.status, time.Since(start))
		}
	})
}

// RecordPanicTelemetry records panic counter metrics, OpenTelemetry span exception attributes,
// WideEvent failure status, and error-tracking capture once per request.
func RecordPanicTelemetry(ctx context.Context, op, route, method string, recovered any, pcs []uintptr) {
	if IsAbortHandlerPanic(recovered) {
		return
	}
	we := telemetry.WideEventFromContext(ctx)
	if we != nil {
		we.SetError(apperr.CodeInternalError, apperr.KindInternal.String(), http.StatusInternalServerError)
		if !we.TryMarkErrorRecorded() {
			return
		}
	}

	resolvedRoute := route
	if resolvedRoute == "" {
		resolvedRoute = routeFromContext(ctx)
	}
	resolvedMethod := method
	if resolvedMethod == "" {
		resolvedMethod = methodFromContext(ctx)
	}

	recordServerPanicMetric(ctx, resolvedRoute)
	recordPanicSpan(ctx, recovered, pcs)

	telemetry.CapturePanic(ctx, telemetry.PanicReport{
		Panic:     recovered,
		PCs:       pcs,
		Op:        op,
		Route:     resolvedRoute,
		Method:    resolvedMethod,
		RequestID: RequestMetaFromContext(ctx).RequestID,
	})
}

// IsAbortHandlerPanic reports whether recovered is net/http's ErrAbortHandler sentinel.
func IsAbortHandlerPanic(recovered any) bool {
	err, ok := recovered.(error)
	return ok && errors.Is(err, http.ErrAbortHandler)
}

// Validate verifies every configured origin and trusted reverse-proxy CIDR prefix.
func (c EdgeConfig) Validate() error {
	var errs []error
	probe := http.NewCrossOriginProtection()
	for _, origin := range c.TrustedOrigins {
		if strings.TrimSpace(origin) == "" {
			errs = append(errs, errors.New("httpkit: trusted_origins must not contain empty origin"))
			continue
		}
		if err := probe.AddTrustedOrigin(origin); err != nil {
			errs = append(errs, fmt.Errorf("httpkit: invalid trusted origin %q: %w", origin, err))
		}
	}
	for _, rawCIDR := range c.TrustedProxyCIDRs {
		trimmed := strings.TrimSpace(rawCIDR)
		if trimmed == "" {
			errs = append(errs, errors.New("httpkit: trusted_proxy_cidrs must not contain empty CIDR"))
			continue
		}
		if _, err := netip.ParsePrefix(trimmed); err != nil {
			errs = append(errs, fmt.Errorf("httpkit: invalid trusted proxy CIDR %q: %w", rawCIDR, err))
		}
	}
	return errors.Join(errs...)
}

// ValidateEnv enforces environment-aware edge security invariants in addition to Validate.
// Outside development (!isDev), AllowLocalPlainHTTP must remain false so loopback sidecar proxies
// can never downgrade Secure cookies.
func (c EdgeConfig) ValidateEnv(isDev bool) error {
	var errs []error
	if err := c.Validate(); err != nil {
		errs = append(errs, err)
	}
	if !isDev && c.AllowLocalPlainHTTP {
		errs = append(errs, errors.New("httpkit: allow_local_plain_http must not be enabled outside dev"))
	}
	return errors.Join(errs...)
}

// Authenticate implements Authenticator without changing the request passed to fn.
func (fn AuthenticatorFunc) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	return fn(r)
}

func (c EdgeConfig) teamHeader() string {
	if trimmed := strings.TrimSpace(c.TeamHeader); trimmed != "" {
		return trimmed
	}
	return DefaultTeamHeader
}

func buildEdgeCSRFProtection(next http.Handler, origins []string) (*http.CrossOriginProtection, map[string]struct{}) {
	csrf := http.NewCrossOriginProtection()
	trustedOrigins := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		if err := csrf.AddTrustedOrigin(origin); err == nil {
			trustedOrigins[origin] = struct{}{}
		}
	}
	router, _ := next.(*Router)
	if router != nil {
		for _, pattern := range router.CrossSitePostPatterns() {
			csrf.AddInsecureBypassPattern(pattern)
		}
	}
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := apperr.New(apperr.KindPermissionDenied, CodeCSRFRejected, "cross-origin request rejected")
		if isConnectEdgeRequest(router, r) {
			WriteConnectError(r.Context(), w, r, err, http.StatusForbidden)
			return
		}
		WriteError(r.Context(), w, err)
	}))
	return csrf, trustedOrigins
}

func serveEdgeRequest(w http.ResponseWriter, r *http.Request, rt *edgeRuntime) {
	start := time.Now()
	probe := isProbeRequest(r)

	ctx, we := telemetry.NewWideEvent(r.Context())
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, we: we}
	ctx = initEdgeContext(ctx, rec, r, we, probe, rt.trustedProxies, rt.cfg.AllowLocalPlainHTTP, rt.localeMatcher)
	r = r.WithContext(ctx)

	defer func() {
		if recovered := recover(); recovered != nil {
			handleEdgePanic(ctx, rec, r, rt.router, we, rt.logger, probe, start, recovered, "http.server", "http_request")
		}
	}()

	if applyCORSAndHandlePreflight(rec, r, rt.cfg, rt.trustedOrigins) {
		scrubCredentialHeaders(r)
		rec.WriteHeader(http.StatusNoContent)
		if !probe {
			we.Emit(ctx, rt.logger, "http_request", http.StatusNoContent, time.Since(start))
		}
		return
	}

	if rt.matcher == nil || rt.matcher.HasRoute(r) {
		var handled bool
		ctx, handled = authenticateEdgeRequest(ctx, rec, r, rt.router, rt.authn, we, rt.logger, probe, start)
		if handled {
			return
		}
		if rt.router != nil {
			ctx = rt.router.captureCeremonyCookies(ctx, r)
		}
	}
	// Downstream handlers and logs must never receive raw credentials.
	scrubCredentialHeaders(r)

	rt.protected.ServeHTTP(rec, r.WithContext(ctx))
	if !probe || rec.status >= http.StatusBadRequest {
		we.Emit(ctx, rt.logger, "http_request", rec.status, time.Since(start))
	}
}

func handleEdgePanic(
	ctx context.Context,
	rec *statusRecorder,
	r *http.Request,
	router *Router,
	we *telemetry.WideEvent,
	logger *slog.Logger,
	probe bool,
	start time.Time,
	recovered any,
	op, logMsg string,
) {
	if IsAbortHandlerPanic(recovered) {
		panic(recovered)
	}
	pcs := telemetry.CaptureCallers(panicCallerSkip)
	scrubCredentialHeaders(r)

	var route, method string
	if r != nil {
		method = r.Method
		if r.URL != nil {
			route = routeFromContext(ctx)
			if route == "" {
				route = r.URL.Path
			}
		}
	}
	RecordPanicTelemetry(ctx, op, route, method, recovered, pcs)

	if rec != nil && !rec.wroteHeader {
		err := apperr.New(apperr.KindInternal, apperr.CodeInternalError, defaultInternalMessage)
		if isConnectEdgeRequest(router, r) {
			WriteConnectError(ctx, rec, r, err, http.StatusInternalServerError)
		} else {
			WriteError(ctx, rec, err)
		}
	}
	status := http.StatusInternalServerError
	if rec != nil && rec.wroteHeader && rec.status != 0 {
		status = rec.status
	}
	if !probe || status >= http.StatusBadRequest {
		we.Emit(ctx, logger, logMsg, status, time.Since(start))
	}
}

func recordServerPanicMetric(ctx context.Context, route string) {
	plane := panicPlaneAnonymous
	if ac, ok := authctx.FromContext(ctx); ok && ac.Plane != "" {
		plane = string(ac.Plane)
	}
	counter, err := otel.GetMeterProvider().Meter(httpkitInstrumentationName).Int64Counter(
		metricHTTPServerPanics,
		metric.WithUnit(metricUnitPanic),
		metric.WithDescription("Count of recovered panics across HTTP and ConnectRPC server handlers."),
	)
	if err != nil {
		return
	}
	counter.Add(ctx, 1, metric.WithAttributes(
		attribute.String(attrPanicPlane, plane),
		attribute.String(attrPanicRoute, route),
	))
}

func recordPanicSpan(ctx context.Context, recovered any, pcs []uintptr) {
	span := trace.SpanFromContext(ctx)
	if !span.IsRecording() {
		return
	}
	var panicErr error
	if err, ok := recovered.(error); ok {
		panicErr = err
	} else {
		panicErr = fmt.Errorf("panic: %v", recovered)
	}
	var recOpts []trace.EventOption
	if stack := apperr.FormatStackFrames(pcs); stack != "" {
		recOpts = append(recOpts, trace.WithAttributes(semconv.ExceptionStacktrace(stack)))
	}
	span.RecordError(panicErr, recOpts...)
	span.SetStatus(codes.Error, apperr.CodeInternalError)
}

func routeFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	st, ok := ctx.Value(edgeStateKey{}).(*edgeState)
	if !ok || st == nil {
		return ""
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.route
}

func methodFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	st, ok := ctx.Value(edgeStateKey{}).(*edgeState)
	if !ok || st == nil {
		return ""
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.method
}

func initEdgeContext(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	we *telemetry.WideEvent,
	probe bool,
	trustedProxies []netip.Prefix,
	allowLocalPlainHTTP bool,
	localeMatcher *i18n.Matcher,
) context.Context {
	reqID := sanitizeRequestID(r.Header.Get(HeaderRequestID))
	w.Header().Set(HeaderRequestID, reqID)

	if probe {
		// Suppress downstream child spans (e.g. /readyz DB & Redis pings) at the OTel Sampler layer.
		ctx = telemetry.SuppressTracing(ctx)
	}
	rootSpan := trace.SpanFromContext(ctx)
	we.SetRootSpan(rootSpan)
	if rootSpan.IsRecording() {
		rootSpan.SetAttributes(attribute.String(telemetry.AttrRequestID, reqID))
	}
	ctx = context.WithValue(ctx, edgeStateKey{}, &edgeState{
		span:   rootSpan,
		method: strings.ToUpper(strings.TrimSpace(r.Method)),
	})
	meta := extractRequestMeta(r, reqID, trustedProxies, allowLocalPlainHTTP)
	ctx = WithRequestMeta(ctx, meta)
	if loc, ok := localeMatcher.MatchAcceptLanguage(meta.AcceptLanguage); ok {
		ctx = i18n.WithLocale(ctx, loc)
	}

	we.Set("request_id", reqID)
	we.Set("method", r.Method)
	we.Set("path", r.URL.Path)

	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		traceID := sc.TraceID().String()
		w.Header().Set(HeaderTraceID, traceID)
		we.Set("trace_id", traceID)
		we.Set("span_id", sc.SpanID().String())
	}
	return ctx
}

func applyCORSAndHandlePreflight(
	w http.ResponseWriter,
	r *http.Request,
	cfg EdgeConfig,
	trustedOrigins map[string]struct{},
) bool {
	if len(trustedOrigins) == 0 {
		return false
	}
	w.Header().Add(HeaderVary, HeaderOrigin)
	reqOrigin := r.Header.Get(HeaderOrigin)
	if reqOrigin == "" {
		return false
	}
	if _, ok := trustedOrigins[reqOrigin]; !ok {
		return false
	}
	w.Header().Set(headerCORSAllowOrigin, reqOrigin)
	w.Header().Set(headerCORSAllowCredentials, corsAllowCredentialsTrue)
	w.Header().Set(headerCORSExposeHeaders, corsExposedHeaders)
	if r.Method == http.MethodOptions && r.Header.Get(headerCORSRequestMethod) != "" {
		w.Header().Set(headerCORSAllowMethods, corsAllowedMethods)
		w.Header().Set(
			headerCORSAllowHeaders,
			"Authorization, Content-Type, X-Request-Id, Accept-Language, "+cfg.teamHeader()+", Connect-Protocol-Version, Connect-Timeout-Ms, Connect-Content-Encoding, Connect-Accept-Encoding",
		)
		w.Header().Set(headerCORSMaxAge, corsMaxAgeSeconds)
		return true
	}
	return false
}

func authenticateEdgeRequest(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	router *Router,
	authn Authenticator,
	we *telemetry.WideEvent,
	logger *slog.Logger,
	probe bool,
	start time.Time,
) (context.Context, bool) {
	if authn == nil {
		return ctx, false
	}
	ac, err := authn.Authenticate(r)
	if err != nil {
		we.Set("authn_rejected", true)
		if !shouldRejectAuthAtEdge(r, err) {
			return ctx, false
		}
		scrubCredentialHeaders(r)
		if isConnectEdgeRequest(router, r) {
			WriteConnectError(ctx, w, r, err, 0)
		} else {
			WriteError(ctx, w, err)
		}
		status := recordedHTTPStatus(w)
		if !probe || status >= http.StatusBadRequest {
			we.Emit(ctx, logger, "http_request", status, time.Since(start))
		}
		return ctx, true
	}
	if ac.Plane != "" && ac.Plane != authctx.PlaneAnonymous {
		ctx = authctx.WithContext(ctx, ac)
		var teamIDStr string
		if ac.TeamID != uuid.Nil() {
			teamIDStr = ac.TeamID.String()
		}
		we.SetAuth(string(ac.Plane), ac.ActorID.String(), teamIDStr)
		if ac.CredentialKind != "" {
			we.SetCredentialKind(string(ac.CredentialKind))
		}
	}
	return ctx, false
}

func recordedHTTPStatus(w http.ResponseWriter) int {
	if rec, ok := w.(*statusRecorder); ok && rec.wroteHeader {
		return rec.status
	}
	return http.StatusInternalServerError
}

func scrubCredentialHeaders(r *http.Request) {
	r.Header.Del(HeaderCookie)
	r.Header.Del(HeaderAuthorization)
}

func extractRequestMeta(r *http.Request, requestID string, trustedProxies []netip.Prefix, allowLocalPlainHTTP bool) RequestMeta {
	if r == nil {
		return RequestMeta{RequestID: requestID}
	}
	clientIP, clientAddr, clientValid := resolveClientIP(r, trustedProxies)
	ua := strings.TrimSpace(r.Header.Get(HeaderUserAgent))
	if len(ua) > maxUserAgentBytes {
		ua = ua[:maxUserAgentBytes]
	}
	al := strings.TrimSpace(r.Header.Get(HeaderAcceptLanguage))
	if len(al) > maxAcceptLanguageBytes {
		al = al[:maxAcceptLanguageBytes]
	}
	return RequestMeta{
		RequestID:      requestID,
		ClientIP:       clientIP,
		UserAgent:      ua,
		AcceptLanguage: al,
		LocalPlainHTTP: allowLocalPlainHTTP && isLocalPlainHTTP(r) && (!clientValid || clientAddr.IsLoopback()),
	}
}

func parseTrustedProxyCIDRs(cidrs []string) []netip.Prefix {
	if len(cidrs) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, rawCIDR := range cidrs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR)); err == nil {
			out = append(out, pfx)
		}
	}
	return out
}

func parsePeerAddr(remoteAddr string) (string, netip.Addr, bool) {
	raw := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return raw, netip.Addr{}, false
	}
	addr = addr.Unmap()
	return addr.String(), addr, true
}

func isTrustedProxy(addr netip.Addr, proxies []netip.Prefix) bool {
	if !addr.IsValid() || len(proxies) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, pfx := range proxies {
		if pfx.Contains(addr) || pfx.Contains(unmapped) {
			return true
		}
	}
	return false
}

func resolveClientIP(r *http.Request, trustedProxies []netip.Prefix) (string, netip.Addr, bool) {
	peerIP, peerAddr, peerValid := parsePeerAddr(r.RemoteAddr)
	if !peerValid || !isTrustedProxy(peerAddr, trustedProxies) {
		return peerIP, peerAddr, peerValid
	}
	hops := splitForwardedForHops(r.Header.Values(HeaderForwardedFor))
	for _, hop := range slices.Backward(hops) {
		hopAddr, ok := parseForwardedIP(hop)
		if !ok {
			// Fail closed on malformed proxy hops instead of trusting client-controlled prefix entries.
			return peerIP, peerAddr, true
		}
		if !isTrustedProxy(hopAddr, trustedProxies) {
			return hopAddr.String(), hopAddr, true
		}
	}
	return peerIP, peerAddr, true
}

func splitForwardedForHops(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	var hops []string
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				hops = append(hops, trimmed)
			}
		}
	}
	return hops
}

func parseForwardedIP(raw string) (netip.Addr, bool) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func sanitizeRequestID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxRequestIDBytes {
		return rand.Text()
	}
	for i := range len(trimmed) {
		b := trimmed[i]
		if b < asciiPrintableMin || b > asciiPrintableMax {
			return rand.Text()
		}
	}
	return trimmed
}

func isProbeRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	switch r.URL.Path {
	case HealthzPath, ReadyzPath, LivezPath:
		return true
	default:
		return false
	}
}

func isWebSocketUpgrade(r *http.Request) bool {
	return r != nil && strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderUpgrade)), upgradeWebSocket)
}

func isConnectEdgeRequest(router *Router, r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Header.Get(HeaderConnectProtocolVersion) != "" ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderContentType))), MediaTypeConnectPrefix) {
		return true
	}
	return router != nil && router.IsConnectPath(r.URL.Path)
}

func hasExplicitBearerHeader(r *http.Request) bool {
	values := r.Header.Values(HeaderAuthorization)
	if len(values) > 1 {
		return true
	}
	for _, raw := range values {
		fields := strings.Fields(raw)
		if len(fields) > 0 && strings.EqualFold(fields[0], AuthSchemeBearer) {
			return true
		}
	}
	return false
}

func shouldRejectAuthAtEdge(r *http.Request, err error) bool {
	if err == nil {
		return false
	}
	if hasExplicitBearerHeader(r) {
		return true
	}
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok {
		return true
	}
	// Stale browser cookies must still fall back to anonymous on PLANE_PUBLIC endpoints, whereas
	// dependency outages, malformed X-Memoh-Team-ID headers, or wrong-plane denials reject immediately.
	return ae.Kind != apperr.KindUnauthenticated
}

func isLocalPlainHTTP(r *http.Request) bool {
	if r == nil || r.TLS != nil || strings.EqualFold(r.URL.Scheme, SchemeHTTPS) || strings.EqualFold(r.Header.Get(HeaderForwardedProto), SchemeHTTPS) {
		return false
	}
	if meta, ok := r.Context().Value(requestMetaKey{}).(RequestMeta); ok && !meta.LocalPlainHTTP {
		return false
	}
	_, remoteAddr, ok := parsePeerAddr(r.RemoteAddr)
	if !ok || !remoteAddr.IsLoopback() {
		return false
	}
	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.EqualFold(host, hostLocalhost) || host == loopbackIPv4 || host == loopbackIPv6
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.wroteHeader = true
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(s.ResponseWriter).Hijack()
	if err == nil && !s.wroteHeader {
		s.status = http.StatusSwitchingProtocols
		s.wroteHeader = true
	}
	return conn, rw, err
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

func (s *statusRecorder) wideEvent() *telemetry.WideEvent {
	return s.we
}
