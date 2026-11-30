package apperr_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

func TestAppErrWrapAndAsType(t *testing.T) {
	t.Parallel()

	rootCause := errors.New("pq: duplicate key value violates unique constraint")
	err := apperr.Wrap(rootCause, apperr.KindConflict, "iam.email_taken", "email already registered").
		WithField("field", "email").
		WithRetryable(false)

	if !errors.Is(err, rootCause) {
		t.Fatalf("expected errors.Is to match wrapped cause")
	}

	got, ok := errors.AsType[*apperr.Error](err)
	if !ok {
		t.Fatalf("expected errors.AsType[*apperr.Error] to succeed")
	}
	if got.Kind.HTTPStatus() != http.StatusConflict {
		t.Fatalf("got status %d, want 409", got.Kind.HTTPStatus())
	}
	if got.Message != "email already registered" {
		t.Fatalf("Message leaked internal details: %q", got.Message)
	}
	if got.Fields["field"] != "email" {
		t.Fatalf("missing structured field: %#v", got.Fields)
	}
}
