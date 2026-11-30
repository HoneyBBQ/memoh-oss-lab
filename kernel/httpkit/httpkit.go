// Package httpkit provides hardened stdlib HTTP servers, OTel/CSRF/CORS edge middleware,
// immediate credential header scrubbing, and strongly-encapsulated non-RPC edge route primitives.
package httpkit

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	// DefaultWebhookMaxBodyBytes caps inbound webhook payloads to 1 MiB unless overridden.
	DefaultWebhookMaxBodyBytes int64 = 1 << 20
	readinessProbeTimeout            = 2 * time.Second
)

// ServerConfig defines timeout, header/body limit, and graceful drain settings for an HTTP listener.
type ServerConfig struct {
	Addr              string        `json:"addr"`
	ReadHeaderTimeout time.Duration `json:"read_header_timeout"`
	ReadTimeout       time.Duration `json:"read_timeout"`
	WriteTimeout      time.Duration `json:"write_timeout,omitzero"`
	IdleTimeout       time.Duration `json:"idle_timeout"`
	MaxHeaderBytes    int           `json:"max_header_bytes"`
	MaxHeaderCount    int           `json:"max_header_count"`
	MaxBodyBytes      int64         `json:"max_body_bytes"`
	DrainDelay        time.Duration `json:"drain_delay"`
	ShutdownTimeout   time.Duration `json:"shutdown_timeout"`
}

// DefaultServerConfig returns production-hardened HTTP listener defaults with WriteTimeout=0 for SSE/streaming safety.
func DefaultServerConfig(addr string) ServerConfig {
	return ServerConfig{
		Addr:              addr,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    65536,
		MaxHeaderCount:    100,
		MaxBodyBytes:      4194304,
		DrainDelay:        3 * time.Second,
		ShutdownTimeout:   20 * time.Second,
	}
}

// Validate enforces listener address, timeout, header/body cap, and drain bounds.
func (c ServerConfig) Validate() error {
	var errs []error
	if strings.TrimSpace(c.Addr) == "" {
		errs = append(errs, errors.New("httpkit: addr is required"))
	}
	if c.ReadHeaderTimeout <= 0 {
		errs = append(errs, errors.New("httpkit: read_header_timeout must be positive"))
	}
	if c.ReadTimeout <= 0 {
		errs = append(errs, errors.New("httpkit: read_timeout must be positive"))
	} else if c.ReadHeaderTimeout > c.ReadTimeout {
		errs = append(errs, errors.New("httpkit: read_header_timeout must not exceed read_timeout"))
	}
	if c.WriteTimeout < 0 {
		errs = append(errs, errors.New("httpkit: write_timeout must not be negative"))
	}
	if c.IdleTimeout <= 0 {
		errs = append(errs, errors.New("httpkit: idle_timeout must be positive"))
	}
	if c.MaxHeaderBytes < 1024 {
		errs = append(errs, errors.New("httpkit: max_header_bytes must be >= 1024"))
	}
	if c.MaxHeaderCount < 1 {
		errs = append(errs, errors.New("httpkit: max_header_count must be >= 1"))
	}
	if c.MaxBodyBytes < 0 {
		errs = append(errs, errors.New("httpkit: max_body_bytes must not be negative"))
	}
	if c.DrainDelay < 0 {
		errs = append(errs, errors.New("httpkit: drain_delay must not be negative"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("httpkit: shutdown_timeout must be positive"))
	}
	return errors.Join(errs...)
}

// NewHTTPServer constructs a *http.Server with all ServerConfig bounds, MaxHeaderValueCount, MaxBytesHandler, and optional H2C wired.
func NewHTTPServer(cfg ServerConfig, handler http.Handler, enableH2C bool) *http.Server {
	wrapped := handler
	if cfg.MaxBodyBytes > 0 && wrapped != nil {
		wrapped = http.MaxBytesHandler(wrapped, cfg.MaxBodyBytes)
	}
	srv := &http.Server{
		Addr:                cfg.Addr,
		Handler:             wrapped,
		ReadHeaderTimeout:   cfg.ReadHeaderTimeout,
		ReadTimeout:         cfg.ReadTimeout,
		WriteTimeout:        cfg.WriteTimeout,
		IdleTimeout:         cfg.IdleTimeout,
		MaxHeaderBytes:      cfg.MaxHeaderBytes,
		MaxHeaderValueCount: cfg.MaxHeaderCount,
	}
	if enableH2C {
		var protocols http.Protocols
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		srv.Protocols = &protocols
	}
	return srv
}

// ManagedServer pairs a named *http.Server with its ServerConfig for coordinated graceful shutdown.
type ManagedServer struct {
	Name   string
	Config ServerConfig
	Server *http.Server
}

// RunServers starts all ManagedServers, waits for ctx cancellation or listener failure, invokes onDrain,
// honors DrainDelay for load-balancer endpoint propagation, and shuts down each server within ShutdownTimeout.
func RunServers(
	ctx context.Context,
	logger *slog.Logger,
	onDrain func(),
	servers ...ManagedServer,
) error {
	return RunServersWithPreShutdown(ctx, logger, onDrain, nil, servers...)
}

// RunServersWithPreShutdown behaves like RunServers and runs beforeShutdown after DrainDelay and prior to srv.Shutdown.
func RunServersWithPreShutdown(
	ctx context.Context,
	logger *slog.Logger,
	onDrain func(),
	beforeShutdown func(),
	servers ...ManagedServer,
) error {
	errCh := make(chan error, len(servers))
	for _, entry := range servers {
		go func(m ManagedServer) {
			if logger != nil {
				logger.Info("http_server_listening", slog.String("server", m.Name), slog.String("addr", m.Server.Addr))
			}
			if err := m.Server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s (%s): %w", m.Name, m.Server.Addr, err)
			}
		}(entry)
	}

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-errCh:
		runErr = err
	}

	if onDrain != nil {
		onDrain()
	}

	var maxDrainDelay time.Duration
	for _, entry := range servers {
		if entry.Config.DrainDelay > maxDrainDelay {
			maxDrainDelay = entry.Config.DrainDelay
		}
	}
	if runErr == nil && maxDrainDelay > 0 {
		timer := time.NewTimer(maxDrainDelay)
		<-timer.C
	}

	if beforeShutdown != nil {
		beforeShutdown()
	}

	var (
		mu           sync.Mutex
		shutdownErrs []error
		wg           sync.WaitGroup
	)
	if runErr != nil {
		shutdownErrs = append(shutdownErrs, runErr)
	}

	for _, entry := range servers {
		wg.Add(1)
		go func(m ManagedServer) {
			defer wg.Done()
			timeout := m.Config.ShutdownTimeout
			if timeout <= 0 {
				timeout = DefaultServerConfig(m.Server.Addr).ShutdownTimeout
			}
			sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer cancel()
			if err := m.Server.Shutdown(sCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				mu.Lock()
				shutdownErrs = append(shutdownErrs, fmt.Errorf("shutdown %s: %w", m.Name, err))
				mu.Unlock()
			}
		}(entry)
	}
	wg.Wait()

	return errors.Join(shutdownErrs...)
}

// EdgeConfig configures trusted browser origins for Go 1.27 CSRF protection and strict Origin-matching CORS.
type EdgeConfig struct {
	TrustedOrigins []string `json:"trusted_origins,omitzero"`
}

// DefaultEdgeConfig returns a zero-trust EdgeConfig with no cross-origin browser exemptions.
func DefaultEdgeConfig() EdgeConfig {
	return EdgeConfig{}
}

// Validate verifies every configured origin satisfies Go 1.27 CrossOriginProtection origin syntax ("scheme://host[:port]").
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
	return errors.Join(errs...)
}

// Authenticator resolves an incoming HTTP request's credential into an AuthContext before header scrubbing.
type Authenticator interface {
	Authenticate(r *http.Request) (authctx.AuthContext, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(r *http.Request) (authctx.AuthContext, error)

// Authenticate invokes fn(r).
func (fn AuthenticatorFunc) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	return fn(r)
}

// RouteMeta records every registered non-RPC HTTP route for offline contract verification in bootstrap_test.go.
type RouteMeta struct {
	OperationID string
	Method      string
	Path        string
	Permission  authctx.Permission
}

// ReadinessCheck defines a named dependency probe evaluated by GET /readyz under a bounded 2s deadline.
type ReadinessCheck struct {
	Name  string
	Check func(ctx context.Context) error
}

// WebhookSpec configures an inbound third-party webhook endpoint mounted via RegisterWebhook.
type WebhookSpec struct {
	OperationID  string
	Provider     string
	Path         string
	MaxBodyBytes int64
}

// SignatureVerifier cryptographically verifies an inbound webhook request against its exact raw body bytes.
type SignatureVerifier interface {
	Verify(r *http.Request, rawBody []byte) error
}

// SignatureVerifierFunc adapts a function to SignatureVerifier.
type SignatureVerifierFunc func(r *http.Request, rawBody []byte) error

// Verify invokes fn(r, rawBody).
func (fn SignatureVerifierFunc) Verify(r *http.Request, rawBody []byte) error {
	return fn(r, rawBody)
}

// WebhookHandler processes a signature-verified webhook payload.
type WebhookHandler func(ctx context.Context, headers http.Header, rawBody []byte) error

// RedirectSpec configures a browser callback or POST-handoff redirect endpoint with open-redirect protection.
type RedirectSpec struct {
	OperationID            string
	Method                 string
	Path                   string
	AllowedRedirectOrigins []string
}

// RedirectResult describes the validated redirect target, HTTP status code, and cookies to set.
type RedirectResult struct {
	Location string
	Status   int
	Cookies  []*http.Cookie
}

// RedirectHandler executes browser redirect/handoff logic and returns a RedirectResult.
type RedirectHandler func(ctx context.Context, r *http.Request) (RedirectResult, error)

// RawRouteSpec configures a controlled native streaming or protocol HTTP endpoint.
type RawRouteSpec struct {
	OperationID string
	Method      string
	Path        string
}

// ProblemDetail represents an RFC 9457 Problem Details JSON response body for non-RPC HTTP errors.
type ProblemDetail struct {
	Type      string            `json:"type"`
	Title     string            `json:"title"`
	Status    int               `json:"status"`
	Detail    string            `json:"detail"`
	Code      string            `json:"code"`
	Retryable bool              `json:"retryable,omitempty"`
	TraceID   string            `json:"trace_id,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Router wraps a stdlib *http.ServeMux, atomic drain state, and route metadata tracking for ConnectRPC and edge HTTP primitives.
type Router struct {
	mu              sync.RWMutex
	mux             *http.ServeMux
	routes          []RouteMeta
	connectPrefixes []string
	draining        atomic.Bool
}

// NewRouter constructs a Router backed by Go 1.27 stdlib net/http.ServeMux.
func NewRouter() *Router {
	return &Router{
		mux: http.NewServeMux(),
	}
}

// Mux returns the underlying stdlib *http.ServeMux.
func (rt *Router) Mux() *http.ServeMux {
	return rt.mux
}

// ServeHTTP dispatches requests directly to the underlying ServeMux.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt.mux.ServeHTTP(w, r)
}

// Routes returns a snapshot of all registered non-RPC RouteMeta entries for offline contract tests.
func (rt *Router) Routes() []RouteMeta {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return slices.Clone(rt.routes)
}

// ConnectPrefixes returns a snapshot of all mounted ConnectRPC service prefixes.
func (rt *Router) ConnectPrefixes() []string {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return slices.Clone(rt.connectPrefixes)
}

// SetDraining updates the atomic draining flag consulted by GET /readyz.
func (rt *Router) SetDraining(draining bool) {
	rt.draining.Store(draining)
}

// Draining reports whether the router has entered graceful drain mode.
func (rt *Router) Draining() bool {
	return rt.draining.Load()
}

// MountConnect mounts a ConnectRPC service handler onto the router's ServeMux and records
// low-cardinality http.route metadata for single-segment RPC method calls that match.
func (rt *Router) MountConnect(prefix string, handler http.Handler) {
	trimmed := validateConnectMount(prefix, handler)
	prefixWithSlash := strings.TrimRight(trimmed, "/") + "/"

	rt.mu.Lock()
	rt.connectPrefixes = append(rt.connectPrefixes, trimmed)
	rt.mu.Unlock()

	rt.mux.Handle(trimmed, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		handler.ServeHTTP(rec, r)
		if rec.status != http.StatusNotFound && isSingleMethodSegmentUnderPrefix(r.URL.Path, prefixWithSlash) {
			RecordRoute(r.Context(), r.Method, r.URL.Path)
		}
	}))
}

// MountConnectProcedures mounts a ConnectRPC service handler along with its exact descriptor-derived
// procedure allowlist so only registered RPC methods populate http.route and span names.
func (rt *Router) MountConnectProcedures(prefix string, procedures []string, handler http.Handler) {
	trimmed := validateConnectMount(prefix, handler)

	allowed := make(map[string]struct{}, len(procedures))
	for _, proc := range procedures {
		if p := strings.TrimSpace(proc); p != "" {
			allowed[p] = struct{}{}
		}
	}

	rt.mu.Lock()
	rt.connectPrefixes = append(rt.connectPrefixes, trimmed)
	rt.mu.Unlock()

	rt.mux.Handle(trimmed, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := allowed[r.URL.Path]; ok {
			RecordRoute(r.Context(), r.Method, r.URL.Path)
		}
		handler.ServeHTTP(w, r)
	}))
}

func validateConnectMount(prefix string, handler http.Handler) string {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		panic(fmt.Sprintf("httpkit: MountConnect requires a leading-slash prefix, got %q", prefix))
	}
	if handler == nil {
		panic("httpkit: MountConnect requires a non-nil http.Handler")
	}
	return trimmed
}

func isSingleMethodSegmentUnderPrefix(urlPath, prefixWithSlash string) bool {
	if !strings.HasPrefix(urlPath, prefixWithSlash) {
		return false
	}
	rest := urlPath[len(prefixWithSlash):]
	if rest == "" || len(rest) > 128 || strings.ContainsRune(rest, '/') {
		return false
	}
	for i := range len(rest) {
		b := rest[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
		if !isAlphaNum {
			return false
		}
	}
	return true
}

// RegisterProbes mounts GET /healthz & GET /livez (pure process liveness) and GET /readyz (atomic drain + bounded 2s dependency checks).
func (rt *Router) RegisterProbes(readyChecks ...ReadinessCheck) {
	checks := slices.Clone(readyChecks)

	liveness := func(route string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			RecordRoute(r.Context(), r.Method, route)
			WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		}
	}
	rt.mux.HandleFunc("GET /healthz", liveness("/healthz"))
	rt.mux.HandleFunc("GET /livez", liveness("/livez"))

	rt.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		RecordRoute(r.Context(), r.Method, "/readyz")
		if rt.Draining() {
			WriteJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "not_ready",
				"failed": []string{"draining"},
			})
			return
		}

		var failed []string
		if len(checks) > 0 {
			probeCtx, cancel := context.WithTimeout(r.Context(), readinessProbeTimeout)
			defer cancel()

			for i, rc := range checks {
				if rc.Check == nil {
					continue
				}
				name := strings.TrimSpace(rc.Name)
				if name == "" {
					name = fmt.Sprintf("check_%d", i)
				}
				if err := rc.Check(probeCtx); err != nil {
					failed = append(failed, name)
				}
			}
		}

		if len(failed) > 0 {
			WriteJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "not_ready",
				"failed": failed,
			})
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
}

// RegisterWebhook mounts a POST-only third-party webhook endpoint with mandatory cryptographic SignatureVerifier,
// bounded MaxBytesReader body reading (default 1 MiB), WideEvent & OTel Span provider attribution, and RFC 9457 error output.
func (rt *Router) RegisterWebhook(spec WebhookSpec, verifier SignatureVerifier, handler WebhookHandler) {
	if verifier == nil {
		panic("httpkit: RegisterWebhook requires a non-nil SignatureVerifier")
	}
	if handler == nil {
		panic("httpkit: RegisterWebhook requires a non-nil WebhookHandler")
	}
	provider := strings.TrimSpace(spec.Provider)
	if provider == "" {
		panic("httpkit: RegisterWebhook requires a non-empty WebhookSpec.Provider")
	}
	path := strings.TrimSpace(spec.Path)
	if path == "" || !strings.HasPrefix(path, "/") {
		panic(fmt.Sprintf("httpkit: RegisterWebhook requires a leading-slash path, got %q", spec.Path))
	}

	opID := strings.TrimSpace(spec.OperationID)
	if opID == "" {
		opID = "webhook-" + sanitizeIdentifier(provider)
	}
	maxBytes := spec.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = DefaultWebhookMaxBodyBytes
	}

	rt.recordRoute(RouteMeta{
		OperationID: opID,
		Method:      http.MethodPost,
		Path:        path,
		Permission:  authctx.Public,
	})

	rt.mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		RecordRoute(ctx, r.Method, path)
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			WriteError(ctx, w, apperr.New(apperr.KindInvalidInput, "http.method_not_allowed", "webhook endpoint requires POST"))
			return
		}

		if we := telemetry.WideEventFromContext(ctx); we != nil {
			we.Set("webhook.provider", provider)
		}
		if span := trace.SpanFromContext(ctx); span.IsRecording() {
			span.SetAttributes(attribute.String("webhook.provider", provider))
		}

		limitedBody := http.MaxBytesReader(w, r.Body, maxBytes)
		defer func() { _ = limitedBody.Close() }()

		rawBody, err := io.ReadAll(limitedBody)
		if err != nil {
			WriteError(ctx, w, err)
			return
		}

		if verifyErr := verifier.Verify(r, rawBody); verifyErr != nil {
			WriteError(ctx, w, apperr.Wrap(verifyErr, apperr.KindUnauthenticated, "webhook.invalid_signature", "invalid webhook signature"))
			return
		}

		if err := handler(ctx, r.Header.Clone(), rawBody); err != nil {
			WriteError(ctx, w, err)
			return
		}

		WriteJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
	})
}

// RegisterRedirect mounts a browser OAuth/OIDC callback or POST-handoff redirect endpoint with compile-time mandatory
// authctx.Permission, hardened cookie defaults, and built-in open-redirect protection.
func (rt *Router) RegisterRedirect(spec RedirectSpec, perm authctx.Permission, handler RedirectHandler) {
	if handler == nil {
		panic("httpkit: RegisterRedirect requires a non-nil RedirectHandler")
	}
	if strings.TrimSpace(string(perm)) == "" {
		panic("httpkit: RegisterRedirect requires a non-empty authctx.Permission")
	}
	path := strings.TrimSpace(spec.Path)
	if path == "" || !strings.HasPrefix(path, "/") {
		panic(fmt.Sprintf("httpkit: RegisterRedirect requires a leading-slash path, got %q", spec.Path))
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}

	allowedOrigins := make(map[string]struct{}, len(spec.AllowedRedirectOrigins))
	for _, rawOrigin := range spec.AllowedRedirectOrigins {
		normalized, err := normalizeOrigin(rawOrigin)
		if err != nil {
			panic(fmt.Sprintf("httpkit: invalid AllowedRedirectOrigins entry %q: %v", rawOrigin, err))
		}
		allowedOrigins[normalized] = struct{}{}
	}

	opID := strings.TrimSpace(spec.OperationID)
	if opID == "" {
		opID = "redirect-" + sanitizeIdentifier(method+"-"+path)
	}

	rt.recordRoute(RouteMeta{
		OperationID: opID,
		Method:      method,
		Path:        path,
		Permission:  perm,
	})

	rt.mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		RecordRoute(ctx, r.Method, path)
		if err := authctx.Authorize(ctx, perm); err != nil {
			WriteError(ctx, w, err)
			return
		}

		res, err := handler(ctx, r)
		if err != nil {
			WriteError(ctx, w, err)
			return
		}

		if !isAllowedRedirectLocation(res.Location, allowedOrigins) {
			WriteError(ctx, w, apperr.New(apperr.KindInvalidInput, "http.unsafe_redirect", "redirect location is not allowed"))
			return
		}

		status := res.Status
		if status == 0 {
			if r.Method == http.MethodPost {
				status = http.StatusSeeOther
			} else {
				status = http.StatusFound
			}
		}
		if status < 300 || status > 399 {
			WriteError(ctx, w, apperr.New(apperr.KindInvalidInput, "http.invalid_redirect_status", "redirect status must be 3xx"))
			return
		}

		secureCookie := !isLocalPlainHTTP(r)
		for _, c := range res.Cookies {
			if c == nil {
				continue
			}
			ck := *c
			ck.HttpOnly = true
			if secureCookie || strings.HasPrefix(ck.Name, "__Host-") || strings.HasPrefix(ck.Name, "__Secure-") {
				ck.Secure = true
			}
			if ck.SameSite == 0 {
				ck.SameSite = http.SameSiteLaxMode
			}
			if ck.Path == "" {
				ck.Path = "/"
			}
			http.SetCookie(w, &ck)
		}

		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", res.Location)
		w.WriteHeader(status)
	})
}

// RegisterRawHTTP mounts a controlled native streaming or protocol HTTP endpoint with compile-time mandatory
// authctx.Permission, automatic Authorize enforcement, and route metadata tracking.
func (rt *Router) RegisterRawHTTP(spec RawRouteSpec, perm authctx.Permission, handler http.HandlerFunc) {
	if handler == nil {
		panic("httpkit: RegisterRawHTTP requires a non-nil http.HandlerFunc")
	}
	if strings.TrimSpace(string(perm)) == "" {
		panic("httpkit: RegisterRawHTTP requires a non-empty authctx.Permission")
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		panic("httpkit: RegisterRawHTTP requires a non-empty HTTP method")
	}
	path := strings.TrimSpace(spec.Path)
	if path == "" || !strings.HasPrefix(path, "/") {
		panic(fmt.Sprintf("httpkit: RegisterRawHTTP requires a leading-slash path, got %q", spec.Path))
	}

	opID := strings.TrimSpace(spec.OperationID)
	if opID == "" {
		opID = "raw-" + sanitizeIdentifier(method+"-"+path)
	}

	rt.recordRoute(RouteMeta{
		OperationID: opID,
		Method:      method,
		Path:        path,
		Permission:  perm,
	})

	rt.mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		RecordRoute(ctx, r.Method, path)
		if err := authctx.Authorize(ctx, perm); err != nil {
			WriteError(ctx, w, err)
			return
		}
		handler(w, r)
	})
}

func (rt *Router) recordRoute(meta RouteMeta) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.routes = append(rt.routes, meta)
}

// WriteJSON encodes payload as application/json with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError translates *apperr.Error and transport errors into sanitized RFC 9457 Problem Details JSON
// while recording error_code and internal_error onto WideEvent and the active OTel Span.
func WriteError(ctx context.Context, w http.ResponseWriter, err error) {
	if err == nil {
		return
	}

	var traceID string
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		traceID = sc.TraceID().String()
	}

	if ae, ok := errors.AsType[*apperr.Error](err); ok {
		status := ae.Kind.HTTPStatus()
		if we := telemetry.WideEventFromContext(ctx); we != nil {
			we.Set("error_code", ae.Code)
			if ae.Unwrap() != nil {
				we.Set("internal_error", ae.Unwrap().Error())
			}
		}
		if span := trace.SpanFromContext(ctx); span.IsRecording() {
			span.SetAttributes(
				attribute.String("http.apperr.code", ae.Code),
				attribute.Bool("http.apperr.retryable", ae.Retryable),
			)
			if status >= http.StatusInternalServerError {
				if ae.Unwrap() != nil {
					span.RecordError(ae.Unwrap())
				}
				span.SetStatus(codes.Error, ae.Code)
			}
		}

		var meta map[string]string
		if len(ae.Fields) > 0 {
			meta = make(map[string]string, len(ae.Fields))
			for k, v := range ae.Fields {
				meta[k] = fmt.Sprint(v)
			}
		}

		writeProblem(w, ProblemDetail{
			Type:      "about:blank",
			Title:     http.StatusText(status),
			Status:    status,
			Detail:    ae.Message,
			Code:      ae.Code,
			Retryable: ae.Retryable,
			TraceID:   traceID,
			Metadata:  meta,
		})
		return
	}

	if _, isMaxBytes := errors.AsType[*http.MaxBytesError](err); isMaxBytes {
		const status = http.StatusRequestEntityTooLarge
		if we := telemetry.WideEventFromContext(ctx); we != nil {
			we.Set("error_code", "http.payload_too_large")
		}
		writeProblem(w, ProblemDetail{
			Type:    "about:blank",
			Title:   http.StatusText(status),
			Status:  status,
			Detail:  "request body exceeds maximum allowed size",
			Code:    "http.payload_too_large",
			TraceID: traceID,
		})
		return
	}

	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.Set("error_code", "internal_error")
		we.Set("internal_error", err.Error())
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.RecordError(err)
		span.SetStatus(codes.Error, "internal_error")
	}

	const status = http.StatusInternalServerError
	writeProblem(w, ProblemDetail{
		Type:    "about:blank",
		Title:   http.StatusText(status),
		Status:  status,
		Detail:  "internal server error",
		Code:    "internal_error",
		TraceID: traceID,
	})
}

func writeProblem(w http.ResponseWriter, problem ProblemDetail) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(problem.Status)
	_ = json.NewEncoder(w).Encode(problem)
}

type edgeStateKey struct{}

type edgeState struct {
	mu       sync.Mutex
	span     trace.Span
	method   string
	routeSet bool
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

func isProbeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.URL != nil {
		switch r.URL.Path {
		case "/healthz", "/readyz", "/livez":
			return true
		}
	}
	return strings.HasPrefix(r.Header.Get("User-Agent"), "kube-probe/")
}

func isWebSocketUpgrade(r *http.Request) bool {
	return r != nil && strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// EdgeMiddleware wraps the HTTP pipeline in otelhttp.NewHandler (configured as an untrusted public endpoint so external
// traceparent headers create a Span Link instead of hijacking trace IDs, filtering out K8s probes and WebSocket upgrades,
// and naming unmatched spans "HTTP <METHOD>" for low cardinality), propagates X-Trace-Id + X-Request-Id, populates WideEvent
// (scrubbing raw query strings), enforces TrustedOrigins CORS + Go 1.27 CrossOriginProtection, runs Authenticator, and
// IMMEDIATELY scrubs Cookie and Authorization headers before downstream handlers execute.
func EdgeMiddleware(
	next http.Handler,
	cfg EdgeConfig,
	authn Authenticator,
	logger *slog.Logger,
	otelOpts ...otelhttp.Option,
) http.Handler {
	csrf := http.NewCrossOriginProtection()
	trustedOrigins := make(map[string]struct{}, len(cfg.TrustedOrigins))
	for _, origin := range cfg.TrustedOrigins {
		if err := csrf.AddTrustedOrigin(origin); err == nil {
			trustedOrigins[origin] = struct{}{}
		}
	}
	protected := csrf.Handler(next)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		probe := isProbeRequest(r)

		reqID := r.Header.Get("X-Request-Id")
		if reqID == "" {
			reqID = rand.Text()
		}
		w.Header().Set("X-Request-Id", reqID)

		ctx, we := telemetry.NewWideEvent(r.Context())
		if probe {
			// Suppress downstream child spans (e.g. /readyz DB & Redis pings) at the OTel Sampler layer.
			ctx = telemetry.SuppressTracing(ctx)
		}
		ctx = context.WithValue(ctx, edgeStateKey{}, &edgeState{
			span:   trace.SpanFromContext(ctx),
			method: strings.ToUpper(strings.TrimSpace(r.Method)),
		})

		we.Set("request_id", reqID)
		we.Set("method", r.Method)
		we.Set("path", r.URL.Path)

		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			traceID := sc.TraceID().String()
			w.Header().Set("X-Trace-Id", traceID)
			we.Set("trace_id", traceID)
			we.Set("span_id", sc.SpanID().String())
		}

		if len(trustedOrigins) > 0 {
			w.Header().Add("Vary", "Origin")
			if reqOrigin := r.Header.Get("Origin"); reqOrigin != "" {
				if _, ok := trustedOrigins[reqOrigin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", reqOrigin)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
					w.Header().Set("Access-Control-Expose-Headers", "X-Request-Id, X-Trace-Id, Connect-Content-Encoding, Connect-Accept-Encoding")
					if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
						w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
						w.Header().Set(
							"Access-Control-Allow-Headers",
							"Authorization, Content-Type, Idempotency-Key, X-Request-Id, Connect-Protocol-Version, Connect-Timeout-Ms, Connect-Content-Encoding, Connect-Accept-Encoding",
						)
						w.Header().Set("Access-Control-Max-Age", "600")
						r.Header.Del("Cookie")
						r.Header.Del("Authorization")
						w.WriteHeader(http.StatusNoContent)
						if !probe {
							we.Emit(ctx, logger, "http_request", http.StatusNoContent, time.Since(start))
						}
						return
					}
				}
			}
		}

		if authn != nil {
			ac, err := authn.Authenticate(r)
			if err != nil {
				we.Set("authn_rejected", true)
			} else if ac.Plane != "" && ac.Plane != authctx.PlaneAnonymous {
				ctx = authctx.WithContext(ctx, ac)
				we.Set("plane", string(ac.Plane))
				we.Set("actor_id", ac.ActorID.String())
				if ac.TeamID.String() != "00000000-0000-0000-0000-000000000000" {
					we.Set("team_id", ac.TeamID.String())
				}
			}
		}

		// Security invariant (A2): immediately scrub raw credentials so downstream handlers/loggers cannot leak them.
		r.Header.Del("Cookie")
		r.Header.Del("Authorization")

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		protected.ServeHTTP(rec, r.WithContext(ctx))
		if !probe || rec.status >= http.StatusBadRequest {
			we.Emit(ctx, logger, "http_request", rec.status, time.Since(start))
		}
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

func normalizeOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty origin")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", errors.New("origin must be http://host[:port] or https://host[:port]")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("origin must not include path, query, or fragment")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}

func isAllowedRedirectLocation(loc string, allowedOrigins map[string]struct{}) bool {
	if loc == "" {
		return false
	}
	for i := range len(loc) {
		b := loc[i]
		if b <= 0x20 || b == 0x7f {
			return false
		}
	}

	if strings.HasPrefix(loc, "/") {
		if len(loc) >= 2 && (loc[1] == '/' || loc[1] == '\\') {
			return false
		}
		pathPart := loc
		if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
			pathPart = pathPart[:idx]
		}
		if strings.ContainsRune(pathPart, '\\') {
			return false
		}
		u, err := url.Parse(loc)
		return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
	}

	if strings.HasPrefix(loc, "\\") {
		return false
	}

	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	if strings.ContainsAny(u.Host, "\\@") {
		return false
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	_, ok := allowedOrigins[origin]
	return ok
}

func isLocalPlainHTTP(r *http.Request) bool {
	if r.TLS != nil || strings.EqualFold(r.URL.Scheme, "https") || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return false
	}
	host := strings.TrimSpace(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

func sanitizeIdentifier(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "op"
	}
	return out
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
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
