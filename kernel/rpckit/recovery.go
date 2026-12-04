package rpckit

import (
	"context"

	"connectrpc.com/connect"
	"go.opentelemetry.io/otel/trace"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	rpcRecoveryCallerSkip = 2
	rpcOpServer           = "rpc.server"
	sanitizedInternalMsg  = "internal server error"
)

type recoveryInterceptor struct{}

// NewRecoveryInterceptor returns a Connect Interceptor that recovers unary and streaming handler panics
// (re-panicking http.ErrAbortHandler), records panic metrics/span/error-tracking telemetry, and returns
// a sanitized Internal *connect.Error carrying memoh.common.v1.ErrorDetail.
func NewRecoveryInterceptor() connect.Interceptor {
	return &recoveryInterceptor{}
}

func (r *recoveryInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (resp connect.AnyResponse, retErr error) { //nolint:nonamedreturns // Required to return sanitized error from deferred panic recovery.
		panicked := true
		defer func() {
			if !panicked {
				return
			}
			recovered := recover()
			if httpkit.IsAbortHandlerPanic(recovered) {
				panic(recovered)
			}
			resp = nil
			retErr = r.handlePanic(ctx, req.Spec().Procedure, recovered)
		}()

		resp, retErr = next(ctx, req)
		panicked = false
		return resp, retErr
	}
}

func (r *recoveryInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (r *recoveryInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) (retErr error) {
		panicked := true
		defer func() {
			if !panicked {
				return
			}
			recovered := recover()
			if httpkit.IsAbortHandlerPanic(recovered) {
				panic(recovered)
			}
			retErr = r.handlePanic(ctx, conn.Spec().Procedure, recovered)
		}()

		retErr = next(ctx, conn)
		panicked = false
		return retErr
	}
}

func (r *recoveryInterceptor) handlePanic(ctx context.Context, procedure string, recovered any) error {
	pcs := telemetry.CaptureCallers(rpcRecoveryCallerSkip)
	httpkit.RecordPanicTelemetry(ctx, rpcOpServer, procedure, "", recovered, pcs)
	return buildRecoveredConnectError(ctx)
}

func buildRecoveredConnectError(ctx context.Context) *connect.Error {
	markConnectErrorHandled(ctx)
	var traceID string
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		traceID = sc.TraceID().String()
	}
	reqID := httpkit.RequestMetaFromContext(ctx).RequestID
	env := apperr.Resolve(
		apperr.New(apperr.KindInternal, apperr.CodeInternalError, sanitizedInternalMsg),
		reqID,
		traceID,
	)
	return httpkit.BuildConnectErrorFromEnvelope(env)
}
