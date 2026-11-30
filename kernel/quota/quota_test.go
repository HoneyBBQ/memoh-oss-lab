package quota_test

import (
	"context"
	"errors"
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/quota"
)

func TestUnlimitedGuardAndNoopMeterAllowAllOperations(t *testing.T) {
	t.Parallel()

	guard := quota.UnlimitedGuard()
	meter := quota.NoopMeter()
	subjectID := uuid.NewV7()

	if err := guard.CheckAllowance(t.Context(), quota.AllowanceInput{
		SubjectID: subjectID,
		Resource:  "team.create",
		Quantity:  1,
	}); err != nil {
		t.Fatalf("UnlimitedGuard.CheckAllowance unexpected error: %v", err)
	}

	if err := meter.RecordUsage(t.Context(), quota.UsageInput{
		SubjectID: subjectID,
		Metric:    "tokens.output",
		Quantity:  256,
	}); err != nil {
		t.Fatalf("NoopMeter.RecordUsage unexpected error: %v", err)
	}
}

func TestGuardFuncAndMeterFuncAdapters(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("limit reached")
	var gotAllowance quota.AllowanceInput
	guard := quota.GuardFunc(func(_ context.Context, in quota.AllowanceInput) error {
		gotAllowance = in
		return wantErr
	})

	subjectID := uuid.NewV7()
	err := guard.CheckAllowance(t.Context(), quota.AllowanceInput{
		SubjectID: subjectID,
		Resource:  "seat.allocate",
		Quantity:  3,
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("CheckAllowance err = %v, want %v", err, wantErr)
	}
	if gotAllowance.SubjectID != subjectID || gotAllowance.Resource != "seat.allocate" || gotAllowance.Quantity != 3 {
		t.Fatalf("unexpected AllowanceInput: %+v", gotAllowance)
	}

	var gotUsage quota.UsageInput
	meter := quota.MeterFunc(func(_ context.Context, in quota.UsageInput) error {
		gotUsage = in
		return nil
	})
	if err := meter.RecordUsage(t.Context(), quota.UsageInput{
		SubjectID: subjectID,
		Metric:    "requests.count",
		Quantity:  10,
	}); err != nil {
		t.Fatalf("RecordUsage unexpected error: %v", err)
	}
	if gotUsage.SubjectID != subjectID || gotUsage.Metric != "requests.count" || gotUsage.Quantity != 10 {
		t.Fatalf("unexpected UsageInput: %+v", gotUsage)
	}
}
