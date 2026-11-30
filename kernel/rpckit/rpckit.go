// Package rpckit provides ConnectRPC service registration, complete-mediation auth interceptors,
// OpenTelemetry instrumentation, structured ErrorDetail translation, and internal workload clients/servers.
package rpckit

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	commonv1 "github.com/felinics/memoh/v2/gen/proto/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpclient"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const internalTokenHeader = "X-Memoh-Internal-Token"

type internalVerifiedKey struct{}

func withInternalVerified(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalVerifiedKey{}, true)
}

func isInternalVerified(ctx context.Context) bool {
	ok, _ := ctx.Value(internalVerifiedKey{}).(bool)
	return ok
}

// ServerConfig configures an internal ConnectRPC H2C listener and optional shared workload secret.
type ServerConfig struct {
	HTTP         httpkit.ServerConfig `json:"http"`
	SharedSecret config.Secret        `json:"shared_secret,omitzero"`
}

// DefaultServerConfig returns production-safe H2C ConnectRPC server defaults for addr.
func DefaultServerConfig(addr string) ServerConfig {
	return ServerConfig{
		HTTP: httpkit.DefaultServerConfig(addr),
	}
}

// Validate enforces internal RPC HTTP listener configuration invariants.
func (c ServerConfig) Validate() error {
	return c.HTTP.Validate()
}

// ClientConfig configures outbound ConnectRPC clients dialing internal control-plane or gateway services.
type ClientConfig struct {
	BaseURL            string            `json:"base_url"`
	SharedSecret       config.Secret     `json:"shared_secret,omitzero"`
	DefaultCallTimeout time.Duration     `json:"default_call_timeout"`
	HTTP               httpclient.Config `json:"http"`
}

// DefaultClientConfig returns production-safe outbound ConnectRPC client defaults for baseURL.
func DefaultClientConfig(baseURL string) ClientConfig {
	return ClientConfig{
		BaseURL:            baseURL,
		DefaultCallTimeout: 5 * time.Second,
		HTTP:               httpclient.DefaultTrustedConfig(),
	}
}

// Validate enforces target URL, default call deadline, and outbound HTTP transport bounds.
func (c ClientConfig) Validate() error {
	var errs []error
	trimmedURL := strings.TrimSpace(c.BaseURL)
	if trimmedURL == "" {
		errs = append(errs, errors.New("rpckit: base_url is required"))
	} else {
		u, err := url.Parse(trimmedURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			errs = append(errs, fmt.Errorf("rpckit: base_url %q must be a valid http:// or https:// URL", c.BaseURL))
		}
	}
	if c.DefaultCallTimeout <= 0 {
		errs = append(errs, errors.New("rpckit: default_call_timeout must be positive"))
	}
	errs = append(errs, c.HTTP.Validate())
	return errors.Join(errs...)
}

// NewHTTPClient constructs a timeout-bounded outbound *http.Client from cfg.HTTP.
func NewHTTPClient(cfg ClientConfig) *http.Client {
	return httpclient.NewTrusted(cfg.HTTP)
}

// MethodRule holds the validated plane and capability permission extracted from common.v1.method_auth.
type MethodRule struct {
	Plane      commonv1.Plane
	Permission authctx.Permission
}

// ProcedureMeta records a mounted ConnectRPC procedure and its declared authorization policy for offline contract tests.
type ProcedureMeta struct {
	Procedure  string
	Plane      commonv1.Plane
	Permission authctx.Permission
	Annotated  bool
}

// ServiceRegistrar mounts ConnectRPC service handlers while extracting and enforcing common.v1.method_auth rules.
type ServiceRegistrar struct {
	mu               sync.RWMutex
	interceptors     []connect.Interceptor
	procedures       []ProcedureMeta
	validationErrors []error
	rules            atomic.Pointer[map[string]MethodRule]
}

// NewRegistrar constructs a ServiceRegistrar pre-configured with optional ConnectRPC interceptors.
func NewRegistrar(interceptors ...connect.Interceptor) *ServiceRegistrar {
	reg := &ServiceRegistrar{}
	empty := make(map[string]MethodRule)
	reg.rules.Store(&empty)
	for _, ic := range interceptors {
		if ic != nil {
			reg.interceptors = append(reg.interceptors, ic)
		}
	}
	return reg
}

// Use appends additional ConnectRPC interceptors to be applied on subsequent Mount calls.
func (r *ServiceRegistrar) Use(interceptors ...connect.Interceptor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ic := range interceptors {
		if ic != nil {
			r.interceptors = append(r.interceptors, ic)
		}
	}
}

// HandlerOptions returns the Connect HandlerOptions (including complete-mediation AuthInterceptor) for this registrar.
func (r *ServiceRegistrar) HandlerOptions() []connect.HandlerOption {
	r.mu.RLock()
	chain := make([]connect.Interceptor, 0, len(r.interceptors)+1)
	hasAuth := false
	for _, ic := range r.interceptors {
		if ai, ok := ic.(*authInterceptor); ok && ai.reg == r {
			hasAuth = true
		}
		chain = append(chain, ic)
	}
	r.mu.RUnlock()

	if !hasAuth {
		chain = append(chain, NewAuthInterceptor(r))
	}
	return []connect.HandlerOption{connect.WithInterceptors(chain...)}
}

// Mount extracts common.v1.method_auth extensions from sd, records procedure metadata, and mounts the Connect handler onto mux.
func (r *ServiceRegistrar) Mount(
	mux *http.ServeMux,
	sd protoreflect.ServiceDescriptor,
	handlerConstructor func(opts ...connect.HandlerOption) (string, http.Handler),
) {
	r.recordDescriptor(sd)
	if mux == nil || handlerConstructor == nil {
		return
	}
	prefix, handler := handlerConstructor(r.HandlerOptions()...)
	mux.Handle(prefix, handler)
}

// MountRouter extracts common.v1.method_auth extensions from sd and mounts the Connect handler onto an *httpkit.Router.
func (r *ServiceRegistrar) MountRouter(
	rt *httpkit.Router,
	sd protoreflect.ServiceDescriptor,
	handlerConstructor func(opts ...connect.HandlerOption) (string, http.Handler),
) {
	r.recordDescriptor(sd)
	if rt == nil || handlerConstructor == nil {
		return
	}
	prefix, handler := handlerConstructor(r.HandlerOptions()...)
	var procs []string
	if sd != nil {
		methods := sd.Methods()
		procs = make([]string, 0, methods.Len())
		for i := range methods.Len() {
			procs = append(procs, "/"+string(sd.FullName())+"/"+string(methods.Get(i).Name()))
		}
	}
	rt.MountConnectProcedures(prefix, procs, handler)
}

// MountService is a generic convenience helper binding a Connect handler implementation and constructor onto mux.
func MountService[T any](
	reg *ServiceRegistrar,
	mux *http.ServeMux,
	sd protoreflect.ServiceDescriptor,
	svc T,
	constructor func(T, ...connect.HandlerOption) (string, http.Handler),
) {
	reg.Mount(mux, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return constructor(svc, opts...)
	})
}

func (r *ServiceRegistrar) recordDescriptor(sd protoreflect.ServiceDescriptor) {
	if sd == nil {
		r.mu.Lock()
		r.validationErrors = append(r.validationErrors, errors.New("rpckit: nil ServiceDescriptor passed to Mount"))
		r.mu.Unlock()
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	nextRules := maps.Clone(*r.rules.Load())
	methods := sd.Methods()
	for i := range methods.Len() {
		md := methods.Get(i)
		proc := "/" + string(sd.FullName()) + "/" + string(md.Name())

		rule, err := extractMethodRule(proc, md)
		if err != nil {
			r.validationErrors = append(r.validationErrors, err)
			r.procedures = append(r.procedures, ProcedureMeta{
				Procedure:  proc,
				Plane:      rule.Plane,
				Permission: rule.Permission,
				Annotated:  false,
			})
			delete(nextRules, proc)
			continue
		}

		if _, exists := nextRules[proc]; exists {
			r.validationErrors = append(r.validationErrors, fmt.Errorf("rpckit: duplicate procedure registration %s", proc))
		}
		nextRules[proc] = rule
		r.procedures = append(r.procedures, ProcedureMeta{
			Procedure:  proc,
			Plane:      rule.Plane,
			Permission: rule.Permission,
			Annotated:  true,
		})
	}
	r.rules.Store(&nextRules)
}

func extractMethodRule(proc string, md protoreflect.MethodDescriptor) (MethodRule, error) {
	opts := md.Options()
	if opts == nil || !proto.HasExtension(opts, commonv1.E_MethodAuth) {
		return MethodRule{}, fmt.Errorf("rpckit: procedure %s is missing mandatory (common.v1.method_auth) option", proc)
	}
	ext, ok := proto.GetExtension(opts, commonv1.E_MethodAuth).(*commonv1.MethodAuthRule)
	if !ok || ext == nil {
		return MethodRule{}, fmt.Errorf("rpckit: procedure %s has invalid (common.v1.method_auth) extension", proc)
	}

	plane := ext.GetPlane()
	perm := authctx.Permission(strings.TrimSpace(ext.GetPermission()))
	candidate := MethodRule{Plane: plane, Permission: perm}

	switch plane {
	case commonv1.Plane_PLANE_PUBLIC,
		commonv1.Plane_PLANE_CUSTOMER,
		commonv1.Plane_PLANE_STAFF,
		commonv1.Plane_PLANE_INTERNAL:
	case commonv1.Plane_PLANE_UNSPECIFIED:
		return candidate, fmt.Errorf("rpckit: procedure %s has PLANE_UNSPECIFIED in (common.v1.method_auth)", proc)
	default:
		return candidate, fmt.Errorf("rpckit: procedure %s has unknown Plane %v in (common.v1.method_auth)", proc, plane)
	}

	if perm == "" {
		return candidate, fmt.Errorf("rpckit: procedure %s has empty permission in (common.v1.method_auth)", proc)
	}
	if plane == commonv1.Plane_PLANE_PUBLIC && perm != authctx.Public {
		return candidate, fmt.Errorf("rpckit: PLANE_PUBLIC procedure %s must declare permission %q, got %q", proc, authctx.Public, perm)
	}
	if plane != commonv1.Plane_PLANE_PUBLIC && perm == authctx.Public {
		return candidate, fmt.Errorf("rpckit: non-public procedure %s (%s) must not declare permission %q", proc, plane, authctx.Public)
	}
	if plane == commonv1.Plane_PLANE_STAFF && !strings.HasPrefix(string(perm), "staff:") {
		return candidate, fmt.Errorf("rpckit: PLANE_STAFF procedure %s must declare a staff:* permission, got %q", proc, perm)
	}

	return candidate, nil
}

// Procedures returns a snapshot of all mounted procedures and their authorization metadata.
func (r *ServiceRegistrar) Procedures() []ProcedureMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.procedures)
}

// RuleForProcedure performs a lock-free lookup in the registrar's immutable procedure rule table.
func (r *ServiceRegistrar) RuleForProcedure(procedure string) (MethodRule, bool) {
	if r == nil {
		return MethodRule{}, false
	}
	tbl := r.rules.Load()
	if tbl == nil {
		return MethodRule{}, false
	}
	rule, ok := (*tbl)[procedure]
	return rule, ok
}

// ValidateAllAnnotated returns a descriptive joined error if any mounted procedure lacked a valid common.v1.method_auth rule.
func (r *ServiceRegistrar) ValidateAllAnnotated() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return errors.Join(r.validationErrors...)
}

type authInterceptor struct {
	reg *ServiceRegistrar
}

// NewAuthInterceptor returns a Connect Interceptor enforcing complete-mediation common.v1.method_auth rules
// and apperr -> ConnectError + common.v1.ErrorDetail translation across BOTH Unary and Streaming RPCs.
func NewAuthInterceptor(reg *ServiceRegistrar) connect.Interceptor {
	return &authInterceptor{reg: reg}
}

func (a *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := a.authorizeProcedure(ctx, req.Spec().Procedure); err != nil {
			return nil, err
		}
		resp, err := next(ctx, req)
		if err != nil {
			return nil, ToConnectError(ctx, err)
		}
		return resp, nil
	}
}

func (a *authInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (a *authInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := a.authorizeProcedure(ctx, conn.Spec().Procedure); err != nil {
			return err
		}
		if err := next(ctx, conn); err != nil {
			return ToConnectError(ctx, err)
		}
		return nil
	}
}

func (a *authInterceptor) authorizeProcedure(ctx context.Context, procedure string) error {
	rule, ok := a.reg.RuleForProcedure(procedure)
	if !ok || rule.Plane == commonv1.Plane_PLANE_UNSPECIFIED || strings.TrimSpace(string(rule.Permission)) == "" {
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "rpc.unannotated_procedure", "procedure missing authorization policy"))
	}

	httpkit.RecordRoute(ctx, "", procedure)
	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.Set("rpc.procedure", procedure)
		we.Set("rpc.plane", rule.Plane.String())
	}

	switch rule.Plane {
	case commonv1.Plane_PLANE_PUBLIC:
		if rule.Permission != authctx.Public {
			return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "rpc.invalid_public_policy", "invalid public procedure policy"))
		}
		if err := authctx.Authorize(ctx, rule.Permission); err != nil {
			return ToConnectError(ctx, err)
		}
		return nil

	case commonv1.Plane_PLANE_CUSTOMER:
		ac, hasAuth := authctx.FromContext(ctx)
		if !hasAuth {
			return ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, "auth.unauthenticated", "authentication required"))
		}
		if ac.Plane != authctx.PlaneCustomer && ac.Plane != authctx.PlaneMachine {
			return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "auth.wrong_plane", "principal plane not allowed on customer procedure"))
		}
		if rule.Permission == authctx.Public {
			return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "rpc.invalid_customer_policy", "public permission not allowed on customer plane"))
		}
		if err := authctx.Authorize(ctx, rule.Permission); err != nil {
			return ToConnectError(ctx, err)
		}
		return nil

	case commonv1.Plane_PLANE_STAFF:
		ac, hasAuth := authctx.FromContext(ctx)
		if !hasAuth {
			return ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, "auth.unauthenticated", "authentication required"))
		}
		if ac.Plane != authctx.PlaneStaff {
			return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "auth.staff_only", "staff identity required"))
		}
		if rule.Permission == authctx.StaffReadOnly {
			if err := authctx.Authorize(ctx, rule.Permission); err != nil {
				return ToConnectError(ctx, err)
			}
			return nil
		}
		if !strings.HasPrefix(string(rule.Permission), "staff:") || !slices.Contains(ac.Permissions, rule.Permission) {
			return ToConnectError(
				ctx,
				apperr.New(apperr.KindPermissionDenied, "auth.forbidden", "insufficient staff permissions").
					WithField("required_permission", string(rule.Permission)),
			)
		}
		return nil

	case commonv1.Plane_PLANE_INTERNAL:
		if isInternalVerified(ctx) {
			return nil
		}
		if ac, hasAuth := authctx.FromContext(ctx); hasAuth && ac.Plane == authctx.PlaneMachine {
			return nil
		}
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "auth.internal_only", "internal workload identity required"))

	default:
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, "rpc.unsupported_plane", "unsupported authorization plane"))
	}
}

// NewOTelInterceptor constructs an OpenTelemetry ConnectRPC interceptor for tracing and metrics.
// Set trustRemote=true ONLY on trusted internal listeners (:9090); leave false on internet-facing servers.
func NewOTelInterceptor(trustRemote bool, opts ...otelconnect.Option) (connect.Interceptor, error) {
	allOpts := make([]otelconnect.Option, 0, len(opts)+1)
	if trustRemote {
		allOpts = append(allOpts, otelconnect.WithTrustRemote())
	}
	allOpts = append(allOpts, opts...)
	return otelconnect.NewInterceptor(allOpts...)
}

type internalServerInterceptor struct {
	expected []byte
}

// NewInternalServerInterceptor enforces explicit deadlines, constant-time X-Memoh-Internal-Token verification,
// and structured apperr translation across BOTH Unary and Streaming internal RPCs.
func NewInternalServerInterceptor(sharedSecret config.Secret) connect.Interceptor {
	return &internalServerInterceptor{
		expected: []byte(sharedSecret.ExposeSecret()),
	}
}

// NewServerInterceptor is an alias for NewInternalServerInterceptor.
func NewServerInterceptor(sharedSecret config.Secret) connect.Interceptor {
	return NewInternalServerInterceptor(sharedSecret)
}

func (s *internalServerInterceptor) verifyCall(ctx context.Context, headers http.Header) (context.Context, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return ctx, connect.NewError(connect.CodeInvalidArgument, errors.New("rpckit: explicit deadline required on internal RPC"))
	}
	if len(s.expected) > 0 {
		got := []byte(headers.Get(internalTokenHeader))
		if subtle.ConstantTimeCompare(got, s.expected) != 1 {
			return ctx, connect.NewError(connect.CodeUnauthenticated, errors.New("rpckit: invalid internal workload token"))
		}
	}
	return withInternalVerified(ctx), nil
}

func (s *internalServerInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		verifiedCtx, err := s.verifyCall(ctx, req.Header())
		if err != nil {
			return nil, err
		}
		resp, callErr := next(verifiedCtx, req)
		if callErr != nil {
			return nil, ToConnectError(verifiedCtx, callErr)
		}
		return resp, nil
	}
}

func (s *internalServerInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (s *internalServerInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		verifiedCtx, err := s.verifyCall(ctx, conn.RequestHeader())
		if err != nil {
			return err
		}
		if callErr := next(verifiedCtx, conn); callErr != nil {
			return ToConnectError(verifiedCtx, callErr)
		}
		return nil
	}
}

type clientInterceptor struct {
	token          string
	defaultTimeout time.Duration
	otel           connect.Interceptor
}

// NewClientInterceptor constructs an outbound ConnectRPC Interceptor that applies DefaultCallTimeout when absent,
// injects the internal workload token header, and instruments Unary & Streaming calls via otelconnect.
func NewClientInterceptor(cfg ClientConfig, otelOpts ...otelconnect.Option) connect.Interceptor {
	otelInt, _ := otelconnect.NewInterceptor(otelOpts...)
	return &clientInterceptor{
		token:          cfg.SharedSecret.ExposeSecret(),
		defaultTimeout: cfg.DefaultCallTimeout,
		otel:           otelInt,
	}
}

func (c *clientInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	if c.otel != nil {
		next = c.otel.WrapUnary(next)
	}
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.defaultTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
			defer cancel()
		}
		if c.token != "" {
			req.Header().Set(internalTokenHeader, c.token)
		}
		return next(ctx, req)
	}
}

func (c *clientInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	if c.otel != nil {
		next = c.otel.WrapStreamingClient(next)
	}
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.defaultTimeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, c.defaultTimeout)
		}
		conn := next(ctx, spec)
		if c.token != "" {
			conn.RequestHeader().Set(internalTokenHeader, c.token)
		}
		return &clientStreamConn{
			StreamingClientConn: conn,
			token:               c.token,
			cancel:              cancel,
		}
	}
}

func (c *clientInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

type clientStreamConn struct {
	connect.StreamingClientConn
	token    string
	cancel   context.CancelFunc
	sentOnce sync.Once
}

func (c *clientStreamConn) Send(msg any) error {
	c.sentOnce.Do(func() {
		if c.token != "" {
			c.RequestHeader().Set(internalTokenHeader, c.token)
		}
	})
	return c.StreamingClientConn.Send(msg)
}

func (c *clientStreamConn) Receive(msg any) error {
	err := c.StreamingClientConn.Receive(msg)
	if err != nil && c.cancel != nil {
		c.cancel()
	}
	return err
}

func (c *clientStreamConn) CloseResponse() error {
	err := c.StreamingClientConn.CloseResponse()
	if c.cancel != nil {
		c.cancel()
	}
	return err
}

// ToConnectError translates *apperr.Error and unexpected Go errors into canonical *connect.Error values
// with common.v1.ErrorDetail attached, recording error_code and internal_error onto WideEvent and the OTel Span
// without leaking internal cause strings over the wire.
func ToConnectError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}

	if ae, ok := errors.AsType[*apperr.Error](err); ok {
		code := mapAppErrKind(ae.Kind)
		if we := telemetry.WideEventFromContext(ctx); we != nil {
			we.Set("error_code", ae.Code)
			if ae.Unwrap() != nil {
				we.Set("internal_error", ae.Unwrap().Error())
			}
		}
		if span := trace.SpanFromContext(ctx); span.IsRecording() {
			span.SetAttributes(
				attribute.String("rpc.apperr.code", ae.Code),
				attribute.Bool("rpc.apperr.retryable", ae.Retryable),
			)
			if ae.Unwrap() != nil {
				span.RecordError(ae.Unwrap())
			}
			span.SetStatus(codes.Error, ae.Code)
		}

		var metadata map[string]string
		if len(ae.Fields) > 0 {
			metadata = make(map[string]string, len(ae.Fields))
			for k, v := range ae.Fields {
				metadata[k] = fmt.Sprint(v)
			}
		}

		connectErr := connect.NewError(code, errors.New(ae.Message))
		if detail, detailErr := connect.NewErrorDetail(&commonv1.ErrorDetail{
			Code:      ae.Code,
			Retryable: ae.Retryable,
			Metadata:  metadata,
		}); detailErr == nil {
			connectErr.AddDetail(detail)
		}
		return connectErr
	}

	if ce, ok := errors.AsType[*connect.Error](err); ok {
		if we := telemetry.WideEventFromContext(ctx); we != nil {
			we.Set("error_code", ce.Code().String())
		}
		if span := trace.SpanFromContext(ctx); span.IsRecording() {
			span.SetStatus(codes.Error, ce.Code().String())
		}
		return ce
	}

	if errors.Is(err, context.Canceled) {
		return connect.NewError(connect.CodeCanceled, errors.New("request canceled"))
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	}

	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.Set("error_code", "internal_error")
		we.Set("internal_error", err.Error())
	}
	if span := trace.SpanFromContext(ctx); span.IsRecording() {
		span.RecordError(err)
		span.SetStatus(codes.Error, "internal_error")
	}

	connectErr := connect.NewError(connect.CodeInternal, errors.New("internal server error"))
	if detail, detailErr := connect.NewErrorDetail(&commonv1.ErrorDetail{
		Code:      "internal_error",
		Retryable: false,
	}); detailErr == nil {
		connectErr.AddDetail(detail)
	}
	return connectErr
}

// ExtractErrorDetail extracts the first common.v1.ErrorDetail payload from err if err is a *connect.Error.
func ExtractErrorDetail(err error) (*commonv1.ErrorDetail, bool) {
	ce, ok := errors.AsType[*connect.Error](err)
	if !ok {
		return nil, false
	}
	for _, detail := range ce.Details() {
		msg, valErr := detail.Value()
		if valErr != nil {
			continue
		}
		if ed, isED := msg.(*commonv1.ErrorDetail); isED {
			return ed, true
		}
	}
	return nil, false
}

func mapAppErrKind(kind apperr.Kind) connect.Code {
	switch kind {
	case apperr.KindInvalidInput:
		return connect.CodeInvalidArgument
	case apperr.KindUnauthenticated:
		return connect.CodeUnauthenticated
	case apperr.KindPermissionDenied, apperr.KindSoftLocked:
		return connect.CodePermissionDenied
	case apperr.KindNotFound:
		return connect.CodeNotFound
	case apperr.KindConflict:
		return connect.CodeAlreadyExists
	case apperr.KindRateLimited:
		return connect.CodeResourceExhausted
	case apperr.KindDependency:
		return connect.CodeUnavailable
	default:
		return connect.CodeInternal
	}
}
