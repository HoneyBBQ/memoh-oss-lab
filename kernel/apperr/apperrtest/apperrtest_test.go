package apperrtest_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
)

func TestRequireErrorMatchesWrappedAppErr(t *testing.T) {
	t.Parallel()

	raw := apperr.Wrap(errors.New("cause"), apperr.KindConflict, "item.duplicate", "already exists")
	wrapped := fmt.Errorf("service: %w", raw)

	got := apperrtest.RequireError(t, wrapped, apperr.KindConflict, "item.duplicate")
	if got.Message != "already exists" {
		t.Fatalf("Message = %q, want already exists", got.Message)
	}

	gotAnyCode := apperrtest.RequireError(t, wrapped, apperr.KindConflict, "")
	if gotAnyCode.Code != "item.duplicate" {
		t.Fatalf("Code = %q, want item.duplicate", gotAnyCode.Code)
	}
}
