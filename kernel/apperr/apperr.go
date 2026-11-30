// Package apperr defines the transport-agnostic domain error contract.
package apperr

import (
	"maps"
	"net/http"
)

// Kind classifies domain errors without coupling services to HTTP or RPC status codes.
type Kind uint8

// Supported domain error classification kinds.
const (
	KindInternal Kind = iota
	KindInvalidInput
	KindUnauthenticated
	KindPermissionDenied
	KindNotFound
	KindConflict
	KindRateLimited
	KindSoftLocked
	KindDependency
)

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
	case KindConflict:
		return http.StatusConflict
	case KindRateLimited:
		return http.StatusTooManyRequests
	case KindSoftLocked:
		return http.StatusPaymentRequired
	case KindDependency:
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

// Error is a structured domain error with a safe client-facing message and an unexported cause.
type Error struct {
	Kind      Kind
	Code      string
	Message   string
	Retryable bool
	Fields    map[string]any
	cause     error
}

// New constructs a new client-safe domain Error.
func New(kind Kind, code, safeMessage string) *Error {
	return &Error{
		Kind:    kind,
		Code:    code,
		Message: safeMessage,
	}
}

// Wrap attaches an internal cause to a client-safe domain Error without exposing cause text in Message.
func Wrap(cause error, kind Kind, code, safeMessage string) *Error {
	return &Error{
		Kind:    kind,
		Code:    code,
		Message: safeMessage,
		cause:   cause,
	}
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

// WithRetryable returns a shallow copy marked retryable or non-retryable.
func (e *Error) WithRetryable(retryable bool) *Error {
	cp := *e
	cp.Retryable = retryable
	return &cp
}

// WithField returns a copy with an additional structured diagnostic field.
func (e *Error) WithField(key string, val any) *Error {
	cp := *e
	cp.Fields = maps.Clone(e.Fields)
	if cp.Fields == nil {
		cp.Fields = make(map[string]any, 1)
	}
	cp.Fields[key] = val
	return &cp
}
