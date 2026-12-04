package store

import (
	"errors"
	"testing"

	"github.com/jackc/pgerrcode"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

func TestTranslateError(t *testing.T) {
	t.Parallel()

	if New() == nil {
		t.Fatal("expected non-nil Store")
	}
	if err := translateError(nil); err != nil {
		t.Fatalf("expected nil for nil error, got %v", err)
	}

	if ae, ok := errors.AsType[*apperr.Error](translateError(pgx.ErrNoRows)); !ok || ae.Code != public.CodeNotFound {
		t.Fatalf("expected %s for ErrNoRows, got %v", public.CodeNotFound, ae)
	}

	uniqueErr := &pgconn.PgError{Code: pgerrcode.UniqueViolation}
	if ae, ok := errors.AsType[*apperr.Error](translateError(uniqueErr)); !ok || ae.Code != public.CodeConflict {
		t.Fatalf("expected %s for UniqueViolation, got %v", public.CodeConflict, ae)
	}

	genericErr := errors.New("connection reset")
	if ae, ok := errors.AsType[*apperr.Error](translateError(genericErr)); !ok || ae.Code != public.CodeStoreFailed {
		t.Fatalf("expected %s for generic error, got %v", public.CodeStoreFailed, ae)
	}
}
