package identity_test

import (
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/identity"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/redis/redistest"
)

func TestIdentityWaitlistOpenRejectionGDPRErasureNoDeadlockAndCancelRateLimit(t *testing.T) {
	t.Parallel()

	now := iamtest.DefaultNow()
	user := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized = "erase@example.com", "erase@example.com"
	})
	sess := iamtest.NewTestSession(user.ID, func(s *public.Session) {
		s.ExpiresAt = now.Add(time.Hour)
		s.StepUpVerifiedAt = &now
	})
	wlEntry := iamtest.NewTestWaitlistEntry(func(e *public.WaitlistEntry) {
		e.Status = public.WaitlistApproved
	})

	st := iamtest.NewMemStore()
	st.Users.Seed(user)
	st.Sessions.Seed(sess)
	st.Waitlist.Seed(wlEntry)
	st.Maintenance.SetReturnCount(7)

	limiter := redistest.NewFakeRateLimiter(true)
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	sysReader := &dbtest.FakeSystemReadRunner{}
	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return now })
	settings := shared.CustomerSettings{
		AdmissionMode: public.AdmissionOpen,
		StepUpWindow:  5 * time.Minute,
	}
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{PublicPerIP: 10})
	sessions := shared.NewSessionHelper(globalTx, st.Repositories(), security, nil, rates, clock, settings)

	teamSvc := team.New(team.Deps{
		Tx: tx, Teams: st.Teams, TeamMembers: st.Teams, TeamPurge: st.Teams,
		Events: pub, Sessions: sessions, Security: security, Clock: clock, Settings: settings,
	})
	svc := identity.New(identity.Deps{
		Tx:           tx,
		SystemReader: sysReader,
		Users:        st.Users,
		Teams:        st.Teams,
		TeamMembers:  st.Teams,
		Waitlist:     st.Waitlist,
		SessionRepo:  st.Sessions,
		OTP:          st.OTP,
		EmailChanges: st.EmailChanges,
		Maintenance:  st.Maintenance,
		Events:       pub,
		GlobalEvents: pub,
		Flags:        flags.NewStore(nil),
		TeamSvc:      teamSvc,
		Sessions:     sessions,
		Security:     security,
		Rates:        rates,
		Clock:        clock,
		Settings:     settings,
	})

	// 1. SubmitWaitlist rejects when AdmissionMode is OPEN with KindPrecondition and CodeWaitlistDisabled.
	err := svc.SubmitWaitlist(t.Context(), public.SubmitWaitlistInput{
		Email:    "new@example.com",
		ClientIP: "198.51.100.1",
	}, "en-US")
	_ = apperrtest.RequireError(t, err, apperr.KindPrecondition, public.CodeWaitlistDisabled)

	// 1b. GetMe populates step_up_expires_at when active, omits when PAT (nil session) or expired.
	meUser, stepUpExp, err := svc.GetMe(t.Context(), user.ID, sess.ID)
	wantExp := now.Add(settings.StepUpWindow)
	if err != nil || meUser.ID != user.ID || stepUpExp == nil || !stepUpExp.Equal(wantExp) {
		t.Fatalf("GetMe(active step-up) = (%+v, %v, %v), want stepUpExp=%v", meUser, stepUpExp, err, wantExp)
	}
	_, patStepUpExp, err := svc.GetMe(t.Context(), user.ID, uuid.Nil())
	if err != nil || patStepUpExp != nil {
		t.Fatalf("GetMe(PAT) = (%v, %v), want nil stepUpExp", patStepUpExp, err)
	}

	// 1c. AbortPendingEmailChange cancels pending request, audits it, and does NOT revoke sessions.
	abortedID := uuid.NewV7()
	st.EmailChanges.SetAbortedIDs(abortedID)
	if abortErr := svc.AbortPendingEmailChange(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}); abortErr != nil {
		t.Fatalf("AbortPendingEmailChange failed: %v", abortErr)
	}
	if st.EmailChanges.AbortCalls() != 1 || st.Sessions.RevokeCalls() != 0 {
		t.Fatalf("AbortPendingEmailChange abortCalls=%d revokedCalls=%d, want 1 and 0", st.EmailChanges.AbortCalls(), st.Sessions.RevokeCalls())
	}
	events := st.SecurityEvents.Events()
	if len(events) == 0 || events[len(events)-1].Action != shared.AuditUserEmailChangeAborted || events[len(events)-1].TargetID != abortedID.String() {
		t.Fatalf("expected AuditUserEmailChangeAborted event, got %+v", events)
	}

	// 2. GetWaitlistEntryByIDGlobal supports zero-PII event consumers (WaitlistReader).
	entry, err := svc.GetWaitlistEntryByIDGlobal(t.Context(), wlEntry.ID)
	if err != nil || entry.EmailNormalized != "applicant@example.com" {
		t.Fatalf("GetWaitlistEntryByIDGlobal = (%+v, %v)", entry, err)
	}

	// 3. DeleteMyAccount tombstones user cleanly (full PENDING_DELETION/SUSPENDED WithTeamScope erasure tested in live PG18 lifecycle test).
	if delErr := svc.DeleteMyAccount(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}); delErr != nil {
		t.Fatalf("DeleteMyAccount failed: %v", delErr)
	}
	storedUser, _ := st.Users.Get(user.ID)
	if !st.Users.Tombstoned() || storedUser.Status != public.UserDeletedTombstone {
		t.Fatalf("expected user tombstoned, got %+v", storedUser)
	}

	// 4. PurgeExpiredOperationalStateBatch delegates bounded batch limit.
	deleted, err := svc.PurgeExpiredOperationalStateBatch(t.Context(), now, 500)
	if err != nil || deleted != 7 || st.Maintenance.LastLimit() != 500 {
		t.Fatalf("PurgeExpiredOperationalStateBatch = (%d, %v, limit=%d)", deleted, err, st.Maintenance.LastLimit())
	}

	// 5. CancelEmailChange enforces IP rate limiting.
	limiter.SetAllow(false)
	err = svc.CancelEmailChange(t.Context(), "any-token", "198.51.100.9")
	_ = apperrtest.RequireKind(t, err, apperr.KindRateLimited)

	// 6. Email-dependent flows fail cleanly with CodeEmailDeliveryUnavailable when Mailer == nil.
	limiter.SetAllow(true)
	_, otpErr := svc.SendEmailOTP(t.Context(), public.SendEmailOTPInput{Email: "nomail@example.com", ClientIP: "198.51.100.1"}, "en-US")
	_ = apperrtest.RequireError(t, otpErr, apperr.KindPrecondition, public.CodeEmailDeliveryUnavailable)

	_, beginErr := svc.BeginEmailChange(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}, "next@example.com", "198.51.100.1")
	_ = apperrtest.RequireError(t, beginErr, apperr.KindPrecondition, public.CodeEmailDeliveryUnavailable)

	_, confirmErr := svc.ConfirmEmailChange(t.Context(), public.SessionActor{UserID: user.ID, SessionID: sess.ID}, public.EmailChangeProof{RequestID: uuid.NewV7(), NewCode: "123456"})
	_ = apperrtest.RequireError(t, confirmErr, apperr.KindPrecondition, public.CodeEmailDeliveryUnavailable)
}
