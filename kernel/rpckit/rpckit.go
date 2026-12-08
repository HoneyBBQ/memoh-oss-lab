// Package rpckit provides ConnectRPC service registration, complete-mediation auth interceptors,
// OpenTelemetry instrumentation, structured ErrorDetail translation, and internal workload clients/servers.
package rpckit

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"
	"go.opentelemetry.io/otel/trace"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const (
	rpcCodePrefix     = "rpc."
	retryAfterBase    = 10
	retryAfterBitSize = 64
	millisPerSecond   = 1000
)

// ServerConfig configures an optional internal ConnectRPC H2C listener and shared workload secret.
type ServerConfig struct {
	// Enabled controls whether the internal ConnectRPC H2C listener (:19090) is mounted and started.
	Enabled bool `json:"enabled,omitzero" doc:"Enable the internal ConnectRPC H2C listener (:19090); defaults to false in standalone OSS"`
	// HTTP configures the internal H2C HTTP server listener and timeouts.
	HTTP httpkit.ServerConfig `json:"http"`
	// SharedSecret holds the shared token required from internal callers.
	SharedSecret config.Secret `json:"shared_secret,omitzero"`
}

// DefaultServerConfig returns production-safe H2C ConnectRPC server defaults for addr (disabled by default).
func DefaultServerConfig(addr string) ServerConfig {
	return ServerConfig{
		Enabled: false,
		HTTP:    httpkit.DefaultServerConfig(addr),
	}
}

// ToConnectError translates *apperr.Error, *connect.Error, context signals, and unexpected Go errors into canonical
// *connect.Error values with full memoh.common.v1.ErrorDetail attached, recording telemetry without leaking internal causes.
func ToConnectError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if _, isPre := errors.AsType[*preInterceptorReceiveError](err); isPre {
		return err
	}
	markConnectErrorHandled(ctx)

	if ce, ok := errors.AsType[*connect.Error](err); ok && !ce.IsRemote() {
		return enrichConnectError(ctx, ce)
	}

	env := httpkit.ResolveAndRecordError(ctx, err)
	if env.RetryAfterSecondsHeader != "" {
		if info, ok := connect.CallInfoForServerContext(ctx); ok {
			info.ResponseHeader().Set(httpkit.HeaderRetryAfter, env.RetryAfterSecondsHeader)
		}
	}
	return httpkit.BuildConnectErrorFromEnvelope(env)
}

// ExtractErrorDetail extracts the first memoh.common.v1.ErrorDetail payload from err if err is a *connect.Error.
func ExtractErrorDetail(err error) (*commonv1.ErrorDetail, bool) {
	ce, ok := errors.AsType[*connect.Error](err)
	if !ok {
		return nil, false
	}
	for _, detail := range ce.Details() {
		msg, valErr := connectproto.UnmarshalErrorDetail(detail)
		if valErr != nil {
			continue
		}
		if ed, isED := msg.(*commonv1.ErrorDetail); isED {
			return ed, true
		}
	}
	return nil, false
}

// Validate enforces internal RPC HTTP listener configuration invariants when enabled.
func (c ServerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	return c.HTTP.Validate()
}

func enrichConnectError(ctx context.Context, ce *connect.Error) *connect.Error {
	var traceID string
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		traceID = sc.TraceID().String()
	}
	reqID := httpkit.RequestMetaFromContext(ctx).RequestID

	kind := kindFromConnectCode(ce.Code())
	if existing, ok := ExtractErrorDetail(ce); ok {
		if existing.GetRequestId() == "" {
			existing.RequestId = reqID
		}
		if existing.GetTraceId() == "" {
			existing.TraceId = traceID
		}
		if existing.GetKind() == "" {
			existing.Kind = kind.String()
		}
		if existing.GetHttpStatus() == 0 {
			existing.HttpStatus = int32(kind.HTTPStatus()) //nolint:gosec // G115: HTTP status codes are bounded in 100..599
		}
		httpkit.RecordErrorTelemetry(ctx, apperr.Envelope{
			Code:       existing.GetCode(),
			Kind:       kind,
			HTTPStatus: int(existing.GetHttpStatus()),
			Message:    ce.Message(),
			Retryable:  existing.GetRetryable(),
			RequestID:  existing.GetRequestId(),
			TraceID:    existing.GetTraceId(),
		}, ce.Unwrap())
		return ce
	}

	code := rpcCodePrefix + ce.Code().String()
	env := apperr.Envelope{
		Code:       code,
		Kind:       kind,
		HTTPStatus: kind.HTTPStatus(),
		Message:    ce.Message(),
		RequestID:  reqID,
		TraceID:    traceID,
	}
	applyServerRetryAfterHeader(ctx, &env)
	httpkit.RecordErrorTelemetry(ctx, env, ce.Unwrap())
	if detail, detailErr := connectproto.NewErrorDetail(httpkit.ToCommonErrorDetail(env)); detailErr == nil {
		ce = ce.WithDetail(detail)
	}
	return ce
}

func applyServerRetryAfterHeader(ctx context.Context, env *apperr.Envelope) {
	info, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return
	}
	rawRetry := strings.TrimSpace(info.ResponseHeader().Get(httpkit.HeaderRetryAfter))
	if rawRetry == "" {
		return
	}
	if secs, parseErr := strconv.ParseInt(rawRetry, retryAfterBase, retryAfterBitSize); parseErr == nil && secs > 0 {
		env.RetryAfterMs = secs * millisPerSecond
		env.RetryAfterSecondsHeader = rawRetry
		env.Retryable = true
	}
}

func kindFromConnectCode(code connect.Code) apperr.Kind {
	switch code {
	case connect.CodeInvalidArgument:
		return apperr.KindInvalidInput
	case connect.CodeUnauthenticated:
		return apperr.KindUnauthenticated
	case connect.CodePermissionDenied:
		return apperr.KindPermissionDenied
	case connect.CodeNotFound, connect.CodeUnimplemented:
		return apperr.KindNotFound
	case connect.CodeAlreadyExists:
		return apperr.KindConflict
	case connect.CodeFailedPrecondition:
		return apperr.KindPrecondition
	case connect.CodeResourceExhausted:
		return apperr.KindResourceExhausted
	case connect.CodeUnavailable:
		return apperr.KindDependency
	case connect.CodeCanceled:
		return apperr.KindCanceled
	case connect.CodeDeadlineExceeded:
		return apperr.KindTimeout
	default:
		return apperr.KindInternal
	}
}
