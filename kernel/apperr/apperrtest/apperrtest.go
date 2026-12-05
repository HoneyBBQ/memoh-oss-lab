// Package apperrtest provides concise assertion helpers for structured apperr.Error checks in tests.
package apperrtest

import (
	"errors"
	"testing"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

// RequireError asserts that err unwraps to *apperr.Error matching wantKind and (when non-empty) wantCode,
// returning the matched *apperr.Error for further inspection.
func RequireError(tb testing.TB, err error, wantKind apperr.Kind, wantCode string) *apperr.Error {
	tb.Helper()
	if err == nil {
		tb.Fatalf("apperrtest: expected *apperr.Error (kind=%s code=%q), got nil", wantKind, wantCode)
	}
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok {
		tb.Fatalf("apperrtest: expected *apperr.Error (kind=%s code=%q), got %T (%v)", wantKind, wantCode, err, err)
	}
	if ae.Kind != wantKind {
		tb.Fatalf("apperrtest: error Kind = %s, want %s (code=%q msg=%q)", ae.Kind, wantKind, ae.Code, ae.Message)
	}
	if wantCode != "" && ae.Code != wantCode {
		tb.Fatalf("apperrtest: error Code = %q, want %q (kind=%s msg=%q)", ae.Code, wantCode, ae.Kind, ae.Message)
	}
	return ae
}

// RequireCode asserts that err unwraps to *apperr.Error with Code equal to wantCode,
// returning the matched *apperr.Error for further inspection.
func RequireCode(tb testing.TB, err error, wantCode string) *apperr.Error {
	tb.Helper()
	if err == nil {
		tb.Fatalf("apperrtest: expected *apperr.Error (code=%q), got nil", wantCode)
	}
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok {
		tb.Fatalf("apperrtest: expected *apperr.Error (code=%q), got %T (%v)", wantCode, err, err)
	}
	if ae.Code != wantCode {
		tb.Fatalf("apperrtest: error Code = %q, want %q (kind=%s msg=%q)", ae.Code, wantCode, ae.Kind, ae.Message)
	}
	return ae
}

// RequireKind asserts that err unwraps to *apperr.Error with Kind equal to wantKind,
// returning the matched *apperr.Error for further inspection.
func RequireKind(tb testing.TB, err error, wantKind apperr.Kind) *apperr.Error {
	tb.Helper()
	if err == nil {
		tb.Fatalf("apperrtest: expected *apperr.Error (kind=%s), got nil", wantKind)
	}
	ae, ok := errors.AsType[*apperr.Error](err)
	if !ok {
		tb.Fatalf("apperrtest: expected *apperr.Error (kind=%s), got %T (%v)", wantKind, err, err)
	}
	if ae.Kind != wantKind {
		tb.Fatalf("apperrtest: error Kind = %s, want %s (code=%q msg=%q)", ae.Kind, wantKind, ae.Code, ae.Message)
	}
	return ae
}
