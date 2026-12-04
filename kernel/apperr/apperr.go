// Package apperr defines the transport-agnostic domain error contract and unified wire envelope resolver.
package apperr

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// StatusClientClosedRequest is the canonical HTTP status used for client-canceled requests.
	StatusClientClosedRequest = 499
	maxOriginFrames           = 16
	callerSkipDepth           = 3
)

// Canonical transport-neutral error codes produced by apperr.Resolve.
const (
	CodeInternalError       = "internal_error"
	CodePayloadTooLarge     = "http.payload_too_large"
	CodeRPCCanceled         = "rpc.canceled"
	CodeRPCDeadlineExceeded = "rpc.deadline_exceeded"

	codeInvalidInput       = "invalid_input"
	codeUnauthenticated    = "unauthenticated"
	codePermissionDenied   = "permission_denied"
	codeNotFound           = "not_found"
	codeConflict           = "conflict"
	codePrecondition       = "failed_precondition"
	codeRateLimited        = "rate_limited"
	codeResourceExhausted  = "resource_exhausted"
	codeSoftLocked         = "soft_locked"
	codeDependencyUnavail  = "dependency_unavailable"
	defaultInternalMessage = "internal server error"
	defaultFallbackMessage = "request failed"
)

// Supported domain error classification kinds.
const (
	// KindInternal represents an unexpected internal failure.
	KindInternal Kind = iota
	// KindInvalidInput represents malformed or out-of-range client input.
	KindInvalidInput
	// KindUnauthenticated represents missing or invalid authentication credentials.
	KindUnauthenticated
	// KindPermissionDenied represents an authenticated principal lacking required permissions.
	KindPermissionDenied
	// KindNotFound represents a missing or tenant-isolated resource.
	KindNotFound
	// KindConflict represents a state conflict or uniqueness violation.
	KindConflict
	// KindPrecondition represents a failed state precondition or invariant violation.
	KindPrecondition
	// KindRateLimited represents temporary request throttling with optional Retry-After.
	KindRateLimited
	// KindResourceExhausted represents an exhausted quota or capacity limit.
	KindResourceExhausted
	// KindSoftLocked represents a temporary write-restricted or read-only tenant state.
	KindSoftLocked
	// KindDependency represents an upstream dependency outage or transient failure.
	KindDependency
	// KindCanceled represents a caller-canceled operation.
	KindCanceled
	// KindTimeout represents an exceeded operation deadline.
	KindTimeout
)

// Kind classifies domain errors without coupling services to HTTP or RPC status codes.
type Kind uint8

// FieldViolation identifies a single invalid input field on a rejected request.
type FieldViolation struct {
	// Field is the dot-separated request field path.
	Field string `json:"field"`
	// Code is a machine-readable validation failure token.
	Code string `json:"code"`
	// Description is a safe human-readable validation message.
	Description string `json:"description"`
}

// Error is a structured domain error with a safe client-facing message and an unexported cause.
type Error struct {
	// Kind classifies the error for HTTP/RPC status mapping.
	Kind Kind
	// Code is the stable machine-readable domain error identifier.
	Code string
	// Message is the safe client-facing error summary.
	Message string
	// Retryable indicates whether the caller may safely retry the operation.
	Retryable bool
	// RetryAfter advises the minimum wait duration before retrying.
	RetryAfter time.Duration
	// Fields holds structured diagnostic key-value metadata.
	Fields map[string]any
	// Violations lists per-field validation errors.
	Violations []FieldViolation
	cause      error
	pcs        [maxOriginFrames]uintptr
	pcLen      uint8
}

// Envelope is the transport-independent canonical representation shared by HTTP ProblemDetail and ConnectRPC ErrorDetail.
type Envelope struct {
	// Code is the machine-readable error code.
	Code string
	// Kind is the semantic error classification.
	Kind Kind
	// HTTPStatus is the mapped HTTP status code.
	HTTPStatus int
	// Message is the safe client-facing message.
	Message string
	// Retryable indicates whether the operation is retryable.
	Retryable bool
	// RetryAfterMs is the retry delay in milliseconds.
	RetryAfterMs int64
	// RetryAfterSecondsHeader is the formatted HTTP Retry-After header value in whole seconds.
	RetryAfterSecondsHeader string
	// RequestID correlates the error with the inbound request identifier.
	RequestID string
	// TraceID correlates the error with the distributed trace identifier.
	TraceID string
	// FieldViolations lists per-field validation details.
	FieldViolations []FieldViolation
	// Metadata carries stringified diagnostic fields.
	Metadata map[string]string
	// InternalError holds the redacted internal cause text for server-side logging only.
	InternalError string
}

// String returns the canonical snake_case wire name for the error Kind.
func (k Kind) String() string {
	switch k {
	case KindInvalidInput:
		return codeInvalidInput
	case KindUnauthenticated:
		return codeUnauthenticated
	case KindPermissionDenied:
		return codePermissionDenied
	case KindNotFound:
		return codeNotFound
	case KindConflict:
		return codeConflict
	case KindPrecondition:
		return codePrecondition
	case KindRateLimited:
		return codeRateLimited
	case KindResourceExhausted:
		return codeResourceExhausted
	case KindSoftLocked:
		return codeSoftLocked
	case KindDependency:
		return "dependency"
	case KindCanceled:
		return "canceled"
	case KindTimeout:
		return "timeout"
	default:
		return "internal"
	}
}

// HTTPStatus maps a domain Kind to its canonical HTTP status code.
func (k Kind) HTTPStatus() int {
	switch k {
	case KindInvalidInput:
		return http.StatusBadRequest
	case KindUnauthenticated:
		return http.StatusUnauthorized
	case KindPermissionDenied:
		return http.StatusForbidden
	case KindNotFound:
		return http.StatusNotFound
	case KindConflict, KindPrecondition:
		return http.StatusConflict
	case KindRateLimited, KindResourceExhausted:
		return http.StatusTooManyRequests
	case KindSoftLocked:
		return http.StatusPaymentRequired
	case KindDependency:
		return http.StatusServiceUnavailable
	case KindCanceled:
		return StatusClientClosedRequest
	case KindTimeout:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}

// New constructs a new client-safe domain Error.
func New(kind Kind, code, safeMessage string) *Error {
	err := &Error{
		Kind:    kind,
		Code:    code,
		Message: safeMessage,
	}
	if shouldCaptureOriginPCs(kind) {
		err.captureOriginPCs()
	}
	return err
}

// Wrap attaches an internal cause to a client-safe domain Error without exposing cause text in Message.
func Wrap(cause error, kind Kind, code, safeMessage string) *Error {
	err := &Error{
		Kind:    kind,
		Code:    code,
		Message: safeMessage,
		cause:   cause,
	}
	if existing, ok := errors.AsType[*Error](cause); ok && existing.pcLen > 0 {
		err.pcs = existing.pcs
		err.pcLen = existing.pcLen
		return err
	}
	if shouldCaptureOriginPCs(kind) {
		err.captureOriginPCs()
	}
	return err
}

// OriginPCs returns a copy of the captured program counters where an internal or dependency error originated.
func (e *Error) OriginPCs() []uintptr {
	if e == nil || e.pcLen == 0 {
		return nil
	}
	n := min(int(e.pcLen), len(e.pcs))
	return slices.Clone(e.pcs[:n])
}

// Error implements the standard error interface.
func (e *Error) Error() string {
	if e.cause != nil {
		return e.Code + ": " + e.Message + " (" + e.cause.Error() + ")"
	}
	return e.Code + ": " + e.Message
}

// Unwrap returns the underlying internal error for logging and errors.Is/AsType checks.
func (e *Error) Unwrap() error {
	return e.cause
}

// WithRetryable returns a copy marked retryable or non-retryable.
func (e *Error) WithRetryable(retryable bool) *Error {
	cp := *e
	cp.Fields = maps.Clone(e.Fields)
	cp.Violations = slices.Clone(e.Violations)
	cp.Retryable = retryable
	return &cp
}

// WithRetryAfter returns a copy carrying a backoff duration; positive durations mark the error retryable.
func (e *Error) WithRetryAfter(d time.Duration) *Error {
	cp := *e
	cp.Fields = maps.Clone(e.Fields)
	cp.Violations = slices.Clone(e.Violations)
	if d > 0 {
		cp.RetryAfter = d
		cp.Retryable = true
	} else {
		cp.RetryAfter = 0
	}
	return &cp
}

// WithField returns a copy with an additional structured diagnostic field.
func (e *Error) WithField(key string, val any) *Error {
	cp := *e
	cp.Fields = maps.Clone(e.Fields)
	cp.Violations = slices.Clone(e.Violations)
	if cp.Fields == nil {
		cp.Fields = make(map[string]any, 1)
	}
	cp.Fields[key] = val
	return &cp
}

// WithViolation returns a copy with one structured field violation appended.
func (e *Error) WithViolation(field, code, description string) *Error {
	return e.WithViolations(FieldViolation{
		Field:       field,
		Code:        code,
		Description: description,
	})
}

// WithViolations returns a copy with structured field violations appended.
func (e *Error) WithViolations(violations ...FieldViolation) *Error {
	cp := *e
	cp.Fields = maps.Clone(e.Fields)
	cp.Violations = append(slices.Clone(e.Violations), violations...)
	return &cp
}

// Resolve converts any error into a sanitized canonical Envelope populated with request and trace identifiers.
func Resolve(err error, requestID, traceID string) Envelope {
	reqID := strings.TrimSpace(requestID)
	trID := strings.TrimSpace(traceID)
	if err == nil {
		return Envelope{
			Code:       CodeInternalError,
			Kind:       KindInternal,
			HTTPStatus: http.StatusInternalServerError,
			Message:    defaultInternalMessage,
			RequestID:  reqID,
			TraceID:    trID,
		}
	}

	if ae, ok := errors.AsType[*Error](err); ok {
		return resolveAppError(ae, reqID, trID)
	}

	if _, isMaxBytes := errors.AsType[*http.MaxBytesError](err); isMaxBytes {
		return Envelope{
			Code:       CodePayloadTooLarge,
			Kind:       KindResourceExhausted,
			HTTPStatus: http.StatusRequestEntityTooLarge,
			Message:    "request body exceeds maximum allowed size",
			RequestID:  reqID,
			TraceID:    trID,
		}
	}

	if errors.Is(err, context.Canceled) {
		return Envelope{
			Code:       CodeRPCCanceled,
			Kind:       KindCanceled,
			HTTPStatus: StatusClientClosedRequest,
			Message:    "request canceled",
			RequestID:  reqID,
			TraceID:    trID,
		}
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return Envelope{
			Code:       CodeRPCDeadlineExceeded,
			Kind:       KindTimeout,
			HTTPStatus: http.StatusGatewayTimeout,
			Message:    "deadline exceeded",
			RequestID:  reqID,
			TraceID:    trID,
		}
	}

	return Envelope{
		Code:          CodeInternalError,
		Kind:          KindInternal,
		HTTPStatus:    http.StatusInternalServerError,
		Message:       defaultInternalMessage,
		RequestID:     reqID,
		TraceID:       trID,
		InternalError: err.Error(),
	}
}

// FormatStackFrames formats captured program counters into a newline-delimited stack trace string.
func FormatStackFrames(pcs []uintptr) string {
	if len(pcs) == 0 {
		return ""
	}
	frames := runtime.CallersFrames(pcs)
	var sb strings.Builder
	for {
		frame, more := frames.Next()
		if frame.Function != "" {
			if sb.Len() > 0 {
				sb.WriteByte('\n')
			}
			sb.WriteString(frame.Function)
			sb.WriteString("\n\t")
			sb.WriteString(frame.File)
			sb.WriteByte(':')
			sb.WriteString(strconv.Itoa(frame.Line))
		}
		if !more {
			break
		}
	}
	return sb.String()
}

func shouldCaptureOriginPCs(kind Kind) bool {
	return kind == KindInternal || kind == KindDependency
}

func (e *Error) captureOriginPCs() {
	n := min(runtime.Callers(callerSkipDepth, e.pcs[:]), maxOriginFrames)
	e.pcLen = uint8(n) //nolint:gosec // G115: n is bounded by maxOriginFrames (16)
}

func resolveAppError(ae *Error, reqID, trID string) Envelope {
	status := ae.Kind.HTTPStatus()
	code := strings.TrimSpace(ae.Code)
	if code == "" {
		code = defaultCodeForKind(ae.Kind)
	}
	msg := strings.TrimSpace(ae.Message)
	if msg == "" {
		msg = defaultMessageForKind(ae.Kind)
	}
	retryAfterMs, retryAfterHdr := formatRetryAfter(ae.RetryAfter)
	var meta map[string]string
	if len(ae.Fields) > 0 {
		meta = make(map[string]string, len(ae.Fields))
		for k, v := range ae.Fields {
			meta[k] = fmt.Sprint(v)
		}
	}
	var internalErr string
	if cause := ae.Unwrap(); cause != nil {
		internalErr = cause.Error()
	}
	return Envelope{
		Code:                    code,
		Kind:                    ae.Kind,
		HTTPStatus:              status,
		Message:                 msg,
		Retryable:               ae.Retryable || retryAfterMs > 0,
		RetryAfterMs:            retryAfterMs,
		RetryAfterSecondsHeader: retryAfterHdr,
		RequestID:               reqID,
		TraceID:                 trID,
		FieldViolations:         slices.Clone(ae.Violations),
		Metadata:                meta,
		InternalError:           internalErr,
	}
}

func formatRetryAfter(d time.Duration) (int64, string) {
	if d <= 0 {
		return 0, ""
	}
	ms := max(int64((d+time.Millisecond-1)/time.Millisecond), 1)
	secs := max(int64((d+time.Second-1)/time.Second), 1)
	return ms, strconv.FormatInt(secs, 10)
}

func defaultCodeForKind(k Kind) string {
	switch k {
	case KindInvalidInput:
		return codeInvalidInput
	case KindUnauthenticated:
		return codeUnauthenticated
	case KindPermissionDenied:
		return codePermissionDenied
	case KindNotFound:
		return codeNotFound
	case KindConflict:
		return codeConflict
	case KindPrecondition:
		return codePrecondition
	case KindRateLimited:
		return codeRateLimited
	case KindResourceExhausted:
		return codeResourceExhausted
	case KindSoftLocked:
		return codeSoftLocked
	case KindDependency:
		return codeDependencyUnavail
	case KindCanceled:
		return CodeRPCCanceled
	case KindTimeout:
		return CodeRPCDeadlineExceeded
	default:
		return CodeInternalError
	}
}

func defaultMessageForKind(k Kind) string {
	if k == KindInternal {
		return defaultInternalMessage
	}
	if text := http.StatusText(k.HTTPStatus()); text != "" {
		return strings.ToLower(text)
	}
	return defaultFallbackMessage
}
