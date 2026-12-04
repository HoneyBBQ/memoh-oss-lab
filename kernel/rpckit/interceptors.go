package rpckit

import (
	"context"
	"crypto/subtle"
	"net/http"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	internalTokenHeader       = "X-Memoh-Internal-Token"
	planeInternal             = "internal"
	credentialInternalToken   = "internal_token"
	codeUnannotatedProcedure  = "rpc.unannotated_procedure"
	codeInvalidInternalPolicy = "rpc.invalid_internal_policy"
	codeInvalidCustomerPolicy = "rpc.invalid_customer_policy"
	codeUnsupportedPlane      = "rpc.unsupported_plane"
	codeDeadlineRequired      = "rpc.deadline_required"
)

type (
	internalVerifiedKey struct{}
	preservedSpanKey    struct{}
	authInterceptor     struct {
		reg *ServiceRegistrar
	}
	internalServerInterceptor struct {
		expected []byte
	}
	preserveRecordingSpanInterceptor struct {
		inner connect.Interceptor
	}
)

// NewAuthInterceptor returns a Connect Interceptor enforcing complete-mediation 4-axis
// memoh.common.v1.service_auth / memoh.common.v1.method_auth rules and apperr -> ConnectError +
// memoh.common.v1.ErrorDetail translation across BOTH Unary and Streaming RPCs.
func NewAuthInterceptor(reg *ServiceRegistrar) connect.Interceptor {
	return &authInterceptor{reg: reg}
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

// NewMetricsOnlyOTelInterceptor constructs a ConnectRPC metrics-only OpenTelemetry interceptor
// initialized with otelconnect.WithoutTracing() while preserving any active recording trace.Span
// from the upstream edge HTTP handler so downstream apperr attributes and span events are never lost.
func NewMetricsOnlyOTelInterceptor(opts ...otelconnect.Option) (connect.Interceptor, error) {
	allOpts := make([]otelconnect.Option, 0, len(opts)+1)
	allOpts = append(allOpts, opts...)
	allOpts = append(allOpts, otelconnect.WithoutTracing())
	inner, err := otelconnect.NewInterceptor(allOpts...)
	if err != nil {
		return nil, err
	}
	return &preserveRecordingSpanInterceptor{inner: inner}, nil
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

func withInternalVerified(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalVerifiedKey{}, true)
}

func isInternalVerified(ctx context.Context) bool {
	ok, _ := ctx.Value(internalVerifiedKey{}).(bool)
	return ok
}

func (a *authInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := a.authorizeProcedure(ctx, req.Spec().Procedure); err != nil {
			return nil, err
		}
		if err := validateInboundMessage(req.Any()); err != nil {
			return nil, ToConnectError(ctx, err)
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
		if err := next(ctx, &hygieneStreamingHandlerConn{StreamingHandlerConn: conn}); err != nil {
			return ToConnectError(ctx, err)
		}
		return nil
	}
}

func (a *authInterceptor) authorizeProcedure(ctx context.Context, procedure string) error {
	rule, ok := a.reg.RuleForProcedure(procedure)
	if !ok || !isValidServicePlane(rule.Plane) || rule.Auth == commonv1.AuthRequirement_AUTH_REQUIREMENT_UNSPECIFIED {
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeUnannotatedProcedure, "procedure missing authorization policy"))
	}

	recordProcedureTelemetry(ctx, procedure, rule.Plane)

	switch rule.Plane {
	case commonv1.Plane_PLANE_INTERNAL:
		if rule.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED {
			return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeInvalidInternalPolicy, "internal procedure requires authentication"))
		}
		return authorizeInternalProcedure(ctx)
	case commonv1.Plane_PLANE_STAFF:
		return authorizeStaffProcedure(ctx, rule)
	case commonv1.Plane_PLANE_CUSTOMER:
		return authorizeCustomerProcedure(ctx, rule)
	case commonv1.Plane_PLANE_UNSPECIFIED:
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeUnannotatedProcedure, "procedure missing authorization policy"))
	default:
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeUnsupportedPlane, "unsupported authorization plane"))
	}
}

func recordProcedureTelemetry(ctx context.Context, procedure string, plane commonv1.Plane) {
	httpkit.RecordRoute(ctx, "", procedure)
	we := telemetry.WideEventFromContext(ctx)
	if we == nil {
		return
	}
	we.Set("rpc_procedure", procedure)
	we.Set("rpc_plane", plane.String())
	if plane != commonv1.Plane_PLANE_INTERNAL {
		return
	}
	span := trace.SpanFromContext(ctx)
	if !span.IsRecording() {
		return
	}
	we.SetRootSpan(span)
	attrs := []attribute.KeyValue{attribute.String(telemetry.AttrAuthPlane, planeInternal)}
	if reqID := httpkit.RequestMetaFromContext(ctx).RequestID; reqID != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrRequestID, reqID))
	}
	span.SetAttributes(attrs...)
}

func authorizeCustomerProcedure(ctx context.Context, rule MethodRule) error {
	if rule.Auth == commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC {
		return nil
	}
	if rule.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED {
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeUnannotatedProcedure, "procedure missing authorization policy"))
	}
	switch rule.Scope {
	case commonv1.AuthScope_AUTH_SCOPE_ACCOUNT:
		if err := authctx.AuthorizeAccount(ctx, rule.AllowMachine, rule.Permission); err != nil {
			return ToConnectError(ctx, err)
		}
		return nil
	case commonv1.AuthScope_AUTH_SCOPE_TEAM:
		if err := authctx.AuthorizeTeam(ctx, rule.AllowMachine, rule.Permission); err != nil {
			return ToConnectError(ctx, err)
		}
		return nil
	case commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED:
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeInvalidCustomerPolicy, "customer procedure requires explicit auth scope"))
	default:
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeInvalidCustomerPolicy, "unsupported customer auth scope"))
	}
}

func authorizeStaffProcedure(ctx context.Context, rule MethodRule) error {
	if rule.Auth == commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC {
		return nil
	}
	if rule.Auth != commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED {
		return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, codeUnannotatedProcedure, "procedure missing authorization policy"))
	}
	if err := authctx.AuthorizeStaff(ctx, rule.Permission); err != nil {
		return ToConnectError(ctx, err)
	}
	return nil
}

func authorizeInternalProcedure(ctx context.Context) error {
	if isInternalVerified(ctx) {
		return nil
	}
	return ToConnectError(ctx, apperr.New(apperr.KindPermissionDenied, authctx.CodeInternalOnly, "internal workload identity required"))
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

func (s *internalServerInterceptor) verifyCall(ctx context.Context, headers http.Header) (context.Context, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		return ctx, ToConnectError(ctx, apperr.New(apperr.KindInvalidInput, codeDeadlineRequired, "explicit deadline required on internal RPC"))
	}
	if len(s.expected) == 0 {
		return ctx, ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, authctx.CodeInvalidInternalToken, "internal workload secret is not configured"))
	}
	got := []byte(headers.Get(internalTokenHeader))
	if subtle.ConstantTimeCompare(got, s.expected) != 1 {
		return ctx, ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, authctx.CodeInvalidInternalToken, "invalid internal workload token"))
	}
	if we := telemetry.WideEventFromContext(ctx); we != nil {
		we.SetAuth(planeInternal, "", "")
		we.SetCredentialKind(credentialInternalToken)
	}
	return withInternalVerified(ctx), nil
}

func (p *preserveRecordingSpanInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	wrapped := p.inner.WrapUnary(func(innerCtx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		innerCtx = restorePreservedSpan(innerCtx)
		return next(innerCtx, req)
	})
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		return wrapped(stashRecordingSpan(ctx), req)
	}
}

func (p *preserveRecordingSpanInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return p.inner.WrapStreamingClient(next)
}

func (p *preserveRecordingSpanInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	wrapped := p.inner.WrapStreamingHandler(func(innerCtx context.Context, conn connect.StreamingHandlerConn) error {
		innerCtx = restorePreservedSpan(innerCtx)
		return next(innerCtx, conn)
	})
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		return wrapped(stashRecordingSpan(ctx), conn)
	}
}

func stashRecordingSpan(ctx context.Context) context.Context {
	if parentSpan := trace.SpanFromContext(ctx); parentSpan.IsRecording() {
		return context.WithValue(ctx, preservedSpanKey{}, parentSpan)
	}
	return ctx
}

func restorePreservedSpan(ctx context.Context) context.Context {
	if trace.SpanFromContext(ctx).IsRecording() {
		return ctx
	}
	if parentSpan, ok := ctx.Value(preservedSpanKey{}).(trace.Span); ok && parentSpan != nil && parentSpan.IsRecording() {
		return trace.ContextWithSpan(ctx, parentSpan)
	}
	return ctx
}
