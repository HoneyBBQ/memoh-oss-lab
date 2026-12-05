package apperrtest_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
)

type fatalSignal struct {
	msg string
}

type spyTB struct {
	testing.TB
	helperCalls int
}

func (s *spyTB) Helper() {
	s.helperCalls++
}

func (s *spyTB) Fatalf(format string, args ...any) {
	panic(fatalSignal{msg: fmt.Sprintf(format, args...)})
}

func expectFatal(t *testing.T, fn func(spy *spyTB), wantSubstr string) {
	t.Helper()
	spy := &spyTB{TB: t}
	var got string
	func() {
		defer func() {
			if r := recover(); r != nil {
				sig, ok := r.(fatalSignal)
				if !ok {
					panic(r)
				}
				got = sig.msg
			}
		}()
		fn(spy)
	}()
	if spy.helperCalls == 0 {
		t.Fatal("expected assertion helper to call tb.Helper()")
	}
	if got == "" {
		t.Fatalf("expected tb.Fatalf containing %q, but assertion succeeded", wantSubstr)
	}
	if !strings.Contains(got, wantSubstr) {
		t.Fatalf("Fatalf message = %q, want substring %q", got, wantSubstr)
	}
}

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

	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireError(spy, nil, apperr.KindConflict, "item.duplicate")
	}, "got nil")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireError(spy, errors.New("plain"), apperr.KindConflict, "item.duplicate")
	}, "expected *apperr.Error")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireError(spy, wrapped, apperr.KindNotFound, "item.duplicate")
	}, "error Kind = conflict, want not_found")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireError(spy, wrapped, apperr.KindConflict, "item.other")
	}, `error Code = "item.duplicate", want "item.other"`)
}

func TestRequireCode(t *testing.T) {
	t.Parallel()

	raw := apperr.New(apperr.KindPermissionDenied, "auth.forbidden", "denied")
	wrapped := fmt.Errorf("handler: %w", raw)

	got := apperrtest.RequireCode(t, wrapped, "auth.forbidden")
	if got.Kind != apperr.KindPermissionDenied || got.Message != "denied" {
		t.Fatalf("RequireCode returned unexpected error: %+v", got)
	}

	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireCode(spy, nil, "auth.forbidden")
	}, "got nil")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireCode(spy, errors.New("plain"), "auth.forbidden")
	}, "expected *apperr.Error")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireCode(spy, wrapped, "auth.other")
	}, `error Code = "auth.forbidden", want "auth.other"`)
}

func TestRequireKind(t *testing.T) {
	t.Parallel()

	raw := apperr.New(apperr.KindInvalidInput, "input.bad", "invalid field")
	wrapped := fmt.Errorf("handler: %w", raw)

	got := apperrtest.RequireKind(t, wrapped, apperr.KindInvalidInput)
	if got.Code != "input.bad" || got.Message != "invalid field" {
		t.Fatalf("RequireKind returned unexpected error: %+v", got)
	}

	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireKind(spy, nil, apperr.KindInvalidInput)
	}, "got nil")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireKind(spy, errors.New("plain"), apperr.KindInvalidInput)
	}, "expected *apperr.Error")
	expectFatal(t, func(spy *spyTB) {
		_ = apperrtest.RequireKind(spy, wrapped, apperr.KindConflict)
	}, "error Kind = invalid_input, want conflict")
}
