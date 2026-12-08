package admin_test

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
)

func TestAdmissionSettingsLifecycleValidationAuditAndCacheSync(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clock := shared.NewClock(func() time.Time { return now })
	st := iamtest.NewMemStore()
	adminReader := dbtest.FakeGlobalReader()
	adminWriter := dbtest.NewFakeTransactor()
	pub := &eventstest.FakePublisher{}
	auditor := &authctxtest.FakeTxAdminAuditor{}
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	admission := shared.NewAdmissionResolver(shared.AdmissionResolverDeps{
		Configured: public.AdmissionInviteOnly,
		Repo:       st.Settings,
		Reader:     adminReader,
		Clock:      clock,
	})

	svc := admin.New(admin.Deps{
		AdminReader:    adminReader,
		AdminWriter:    adminWriter,
		SettingsRepo:   st.Settings,
		Admission:      admission,
		SecurityEvents: st.SecurityEvents,
		Auditor:        auditor,
		Security:       security,
		Clock:          clock,
		Settings:       shared.CustomerSettings{AdmissionMode: public.AdmissionInviteOnly},
	})

	staffID := uuid.NewV7()
	ctx := authctxtest.WithStaff(t.Context(), staffID, public.StaffOps, public.StaffPermissions(public.StaffOps)...)

	// 0. Service-layer staff plane isolation: unauthenticated (401) and customer (403) contexts are rejected on both read and write.
	custCtx := authctxtest.WithCustomer(t.Context(), uuid.NewV7(), uuid.NewV7())
	for _, tc := range []struct {
		ctx  context.Context
		kind apperr.Kind
		code string
	}{
		{t.Context(), apperr.KindUnauthenticated, authctx.CodeUnauthenticated},
		{custCtx, apperr.KindPermissionDenied, authctx.CodeStaffRequired},
	} {
		_, err := svc.GetAdmissionSettings(tc.ctx)
		_ = apperrtest.RequireError(t, err, tc.kind, tc.code)
		_, err = svc.UpdateAdmissionSettings(tc.ctx, public.UpdateAdmissionSettingsInput{
			StaffID:       staffID,
			AdmissionMode: public.AdmissionWaitlist,
			Reason:        "valid reason",
		})
		_ = apperrtest.RequireError(t, err, tc.kind, tc.code)
	}
	_, err := svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       uuid.NewV7(),
		AdmissionMode: public.AdmissionWaitlist,
		Reason:        "mismatched actor staff id",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	// 1. Default unpersisted state returns configured mode with overridden=false.
	initial, err := svc.GetAdmissionSettings(ctx)
	if err != nil {
		t.Fatalf("GetAdmissionSettings(initial) failed: %v", err)
	}
	if initial.EffectiveMode != public.AdmissionInviteOnly || initial.ConfiguredMode != public.AdmissionInviteOnly || initial.Overridden || initial.OverrideMode != nil {
		t.Fatalf("unexpected initial admission settings: %+v", initial)
	}

	// 2. Reject invalid mode, missing reason, and ambiguous clear_override + admission_mode.
	_, err = svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       staffID,
		AdmissionMode: public.AdmissionMode("BOGUS"),
		Reason:        "valid reason",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	_, err = svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       staffID,
		AdmissionMode: public.AdmissionWaitlist,
		ClearOverride: true,
		Reason:        "valid reason",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	_, err = svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       staffID,
		AdmissionMode: public.AdmissionWaitlist,
		Reason:        "no",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)

	// 3. Persist WAITLIST override: audited via AdminAuditor + iam_auth_security_events and immediately reflected in AdmissionResolver.
	updated, err := svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       staffID,
		AdmissionMode: public.AdmissionWaitlist,
		Reason:        "Traffic spike waitlist gate",
	})
	if err != nil {
		t.Fatalf("UpdateAdmissionSettings(WAITLIST) failed: %v", err)
	}
	if updated.EffectiveMode != public.AdmissionWaitlist || !updated.Overridden || updated.OverrideMode == nil || *updated.OverrideMode != public.AdmissionWaitlist {
		t.Fatalf("unexpected updated admission settings: %+v", updated)
	}
	if updated.UpdatedByStaffID == nil || *updated.UpdatedByStaffID != staffID {
		t.Fatalf("UpdatedByStaffID = %v, want %s", updated.UpdatedByStaffID, staffID)
	}
	if got := admission.EffectiveMode(ctx); got != public.AdmissionWaitlist {
		t.Fatalf("admission.EffectiveMode() = %q, want WAITLIST", got)
	}
	txAudits := auditor.TxInputs()
	if len(txAudits) != 1 || txAudits[0].Action != shared.AuditStaffAdmissionSettingsUpdate || txAudits[0].TargetType != shared.AuditTargetUpperIAMSettings {
		t.Fatalf("unexpected staff audit records: %+v", txAudits)
	}

	// 4. Clear override reverts effective mode back to configured default while preserving actor/timestamp provenance.
	now = now.Add(time.Minute)
	cleared, err := svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       staffID,
		ClearOverride: true,
		Reason:        "Return to config default",
	})
	if err != nil {
		t.Fatalf("UpdateAdmissionSettings(clear) failed: %v", err)
	}
	if cleared.EffectiveMode != public.AdmissionInviteOnly || cleared.Overridden || cleared.OverrideMode != nil {
		t.Fatalf("unexpected cleared admission settings: %+v", cleared)
	}
	if cleared.UpdatedByStaffID == nil || *cleared.UpdatedByStaffID != staffID || !cleared.UpdatedAt.Equal(now) {
		t.Fatalf("expected clear provenance to be retained: %+v", cleared)
	}
	if got := admission.EffectiveMode(ctx); got != public.AdmissionInviteOnly {
		t.Fatalf("admission.EffectiveMode() after clear = %q, want INVITE_ONLY", got)
	}
}
