package admin_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

type customGovRoleContributor struct{}

func (customGovRoleContributor) ExtraTeamPermissions(public.Role) []authctx.Permission { return nil }

func (customGovRoleContributor) ExtraStaffPermissions(public.StaffRole) []authctx.Permission {
	return nil
}

func (customGovRoleContributor) ExtraAccountPermissions() []authctx.Permission { return nil }

func (customGovRoleContributor) SuspendedLifelinePermissions() []authctx.Permission { return nil }

func (customGovRoleContributor) ExtraStaffRoles() []iamspi.StaffRoleSpec {
	return []iamspi.StaffRoleSpec{
		{
			Name:        "JUNIOR_ADMIN",
			Priority:    60,
			Permissions: []authctx.Permission{authctx.StaffReadOnly, public.PermStaffWrite, public.PermStaffGovernanceWrite},
		},
	}
}

func TestAdminFailClosedAuditorZeroPIIWaitlistEventAndPagination(t *testing.T) {
	t.Parallel()

	now := iamtest.DefaultNow()
	entryID := uuid.NewV7()
	staffID := uuid.NewV7()

	st := iamtest.NewMemStore()
	st.Waitlist.Seed(
		iamtest.NewTestWaitlistEntry(func(e *public.WaitlistEntry) {
			e.EmailNormalized = "b@example.com"
			e.CreatedAt = now.Add(-time.Minute)
		}),
		iamtest.NewTestWaitlistEntry(func(e *public.WaitlistEntry) {
			e.EmailNormalized = "a@example.com"
			e.CreatedAt = now.Add(-2 * time.Minute)
		}),
	)
	st.Users.Seed(
		iamtest.NewTestUser(func(u *public.User) {
			u.Email = "u2@example.com"
			u.EmailNormalized = "u2@example.com"
			u.CreatedAt = now.Add(-time.Minute)
		}),
		iamtest.NewTestUser(func(u *public.User) {
			u.Email = "u1@example.com"
			u.EmailNormalized = "u1@example.com"
			u.CreatedAt = now.Add(-2 * time.Minute)
		}),
	)

	pub := &eventstest.FakePublisher{}
	adminWriter := dbtest.NewFakeTransactor()
	clock := shared.NewClock(func() time.Time { return now })
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	policy := shared.NewPolicy(nil, public.EnvLive)

	// 1. DecideWaitlistEntry must reject unauthenticated callers and fail closed when StaffAuditor == nil.
	staffCtx := authctxtest.WithStaff(t.Context(), staffID, public.StaffOps, public.StaffPermissions(public.StaffOps)...)
	unwiredSvc := admin.New(admin.Deps{
		AdminReader:  dbtest.FakeGlobalReader(),
		AdminWriter:  adminWriter,
		Users:        st.Users,
		Waitlist:     st.Waitlist,
		GlobalEvents: pub,
		Auditor:      nil,
		Security:     security,
		Policy:       policy,
		Clock:        clock,
	})
	_, unauthErr := unwiredSvc.DecideWaitlistEntry(t.Context(), public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  staffID,
		Approved: true,
		Reason:   "approved",
	})
	_ = apperrtest.RequireCode(t, unauthErr, authctx.CodeUnauthenticated)
	_, err := unwiredSvc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  staffID,
		Approved: true,
		Reason:   "approved",
	})
	if err == nil || st.Waitlist.DecideCalls() != 0 {
		t.Fatalf("expected fail-closed error when auditor is nil, got err=%v calls=%d", err, st.Waitlist.DecideCalls())
	}

	// 2. With auditor wired: DecideWaitlistEntry succeeds on AdminWriter and publishes zero-PII WaitlistApprovedV1.
	auditor := &authctxtest.FakeAdminAuditor{}
	svc := admin.New(admin.Deps{
		AdminReader:  dbtest.FakeGlobalReader(),
		AdminWriter:  adminWriter,
		Users:        st.Users,
		Waitlist:     st.Waitlist,
		GlobalEvents: pub,
		Auditor:      auditor,
		Security:     security,
		Policy:       policy,
		Clock:        clock,
	})
	decided, err := svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  staffID,
		Approved: true,
		Reason:   "verified customer",
	})
	if err != nil || decided.Status != public.WaitlistApproved || auditor.ScopeCalls() != 1 {
		t.Fatalf("DecideWaitlistEntry failed: decided=%+v auditorCalls=%d err=%v", decided, auditor.ScopeCalls(), err)
	}
	envs := pub.Events
	if len(envs) != 1 || envs[0].Type != public.EventWaitlistApprovedV1 {
		t.Fatalf("expected 1 WaitlistApprovedV1 event, got %+v", envs)
	}
	payload, ok := envs[0].Data.(public.WaitlistApprovedV1)
	if !ok || payload.EntryID != entryID {
		t.Fatalf("expected zero-PII WaitlistApprovedV1 with EntryID=%s, got %+v", entryID, envs[0].Data)
	}

	// 2b. DecideWaitlistEntry delegates reason validation to authctx.RequireAuditReason -> auth.invalid_audit_reason.
	for _, badReason := range []string{"", "   ", "ok"} {
		_, reasonErr := svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
			EntryID:  entryID,
			StaffID:  staffID,
			Approved: true,
			Reason:   badReason,
		})
		_ = apperrtest.RequireError(t, reasonErr, apperr.KindInvalidInput, authctx.CodeInvalidAuditReason)
	}

	// 3. ListWaitlistEntries rejects unauthenticated/non-staff callers, whitespace page_token, and supports keyset cursors without WORM staff audit writes.
	_, err = svc.ListWaitlistEntries(t.Context(), public.ListWaitlistInput{Limit: 1})
	_ = apperrtest.RequireCode(t, err, authctx.CodeUnauthenticated)
	_, err = svc.ListWaitlistEntries(staffCtx, public.ListWaitlistInput{PageToken: "   "})
	_ = apperrtest.RequireKind(t, err, apperr.KindInvalidInput)
	wPage1, err := svc.ListWaitlistEntries(staffCtx, public.ListWaitlistInput{Limit: 1})
	if err != nil || len(wPage1.Items) != 1 || wPage1.NextPageToken == "" {
		t.Fatalf("ListWaitlistEntries page1 = (%d items, token=%q, err=%v)", len(wPage1.Items), wPage1.NextPageToken, err)
	}
	wPage2, err := svc.ListWaitlistEntries(staffCtx, public.ListWaitlistInput{Limit: 1, PageToken: wPage1.NextPageToken})
	if err != nil || len(wPage2.Items) != 1 || wPage2.NextPageToken != "" {
		t.Fatalf("ListWaitlistEntries page2 = (%d items, token=%q, err=%v)", len(wPage2.Items), wPage2.NextPageToken, err)
	}

	// 4. ListUsers validates staff identity, status enum, time range, and keyset cursor without WORM audit writes.
	_, err = svc.ListUsers(t.Context(), ports.AdminListUsersInput{Limit: 1})
	_ = apperrtest.RequireCode(t, err, authctx.CodeUnauthenticated)
	_, err = svc.ListUsers(staffCtx, ports.AdminListUsersInput{Statuses: []string{"INVALID"}})
	_ = apperrtest.RequireKind(t, err, apperr.KindInvalidInput)
	uPage1, err := svc.ListUsers(staffCtx, ports.AdminListUsersInput{Limit: 1})
	if err != nil || len(uPage1.Users) != 1 || uPage1.NextCursor == "" {
		t.Fatalf("ListUsers page1 = (%d items, token=%q, err=%v)", len(uPage1.Users), uPage1.NextCursor, err)
	}
	uPage2, err := svc.ListUsers(staffCtx, ports.AdminListUsersInput{Limit: 1, Cursor: uPage1.NextCursor})
	if err != nil || len(uPage2.Users) != 1 || uPage2.NextCursor != "" {
		t.Fatalf("ListUsers page2 = (%d items, token=%q, err=%v)", len(uPage2.Users), uPage2.NextCursor, err)
	}
	if auditor.ScopeCalls() != 1 {
		t.Fatalf("expected routine staff reads to emit 0 additional WORM audit records (total=1 from DecideWaitlistEntry), got %d", auditor.ScopeCalls())
	}
}

func TestStaffGovernancePrivilegeIsolationDominanceLastSuperadminAndNegativeLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	super1 := iamtest.NewTestStaffUser(func(u *public.StaffUser) {
		u.Email = "sa1@memoh.ai"
		u.DisplayName = "SA One"
		u.Role = public.StaffSuperadmin
		u.CreatedAt, u.UpdatedAt = now, now
	})
	super2ID := uuid.NewV7()
	ops := iamtest.NewTestStaffUser(func(u *public.StaffUser) {
		u.Email = "ops@memoh.ai"
		u.DisplayName = "Ops One"
		u.Role = public.StaffOps
		u.CreatedAt, u.UpdatedAt = now, now
	})
	junior := iamtest.NewTestStaffUser(func(u *public.StaffUser) {
		u.Email = "jr@memoh.ai"
		u.DisplayName = "Junior Admin"
		u.Role = "JUNIOR_ADMIN"
		u.CreatedAt, u.UpdatedAt = now, now
	})

	st := iamtest.NewMemStore()
	st.Staff.Seed(super1, ops, junior)
	auditor := &authctxtest.FakeAdminAuditor{}
	adminWriter := dbtest.NewFakeTransactor()
	clock := shared.NewClock(func() time.Time { return now })
	security := shared.NewSecurityRecorder(st.SecurityEvents, nil, nil, nil, nil, clock)
	policy := shared.NewPolicy([]iamspi.PermissionContributor{customGovRoleContributor{}}, public.EnvLive)

	svc := admin.New(admin.Deps{
		AdminReader:    dbtest.FakeGlobalReader(),
		AdminWriter:    adminWriter,
		Users:          st.Users,
		SecurityEvents: st.SecurityEvents,
		Teams:          st.Teams,
		TeamMembers:    st.Teams,
		Waitlist:       st.Waitlist,
		SessionRepo:    st.Sessions,
		Staff:          st.Staff,
		Auditor:        auditor,
		Security:       security,
		Policy:         policy,
		Clock:          clock,
	})

	opsCtx := authctxtest.WithStaff(t.Context(), ops.ID, public.StaffOps, public.StaffPermissions(public.StaffOps)...)
	super1Ctx := authctxtest.WithStaff(t.Context(), super1.ID, public.StaffSuperadmin, public.StaffPermissions(public.StaffSuperadmin)...)
	super2Ctx := authctxtest.WithStaff(t.Context(), super2ID, public.StaffSuperadmin, public.StaffPermissions(public.StaffSuperadmin)...)
	juniorCtx := authctxtest.WithStaff(t.Context(), junior.ID, "JUNIOR_ADMIN", policy.StaffPermissions("JUNIOR_ADMIN")...)

	// 1. C2 Service-layer guard: OPS denied 403 on all 4 governance ops even without RPC interceptor.
	_, err := svc.UpdateStaffUserStatus(opsCtx, super1.ID, public.StaffStatusDisabled, "ops attempt")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, authctx.CodeForbidden)
	_, err = svc.CreateStaffUser(opsCtx, ports.AdminCreateStaffUserInput{Email: "x@memoh.ai", Role: public.StaffReadOnly, Reason: "ops attempt"})
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, authctx.CodeForbidden)
	_, err = svc.UpdateStaffUserRole(opsCtx, ops.ID, public.StaffSuperadmin, "ops escalate")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, authctx.CodeForbidden)
	_, err = svc.RevokeStaffSessions(opsCtx, super1.ID, "ops revoke")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, authctx.CodeForbidden)

	// 2. Role Dominance: JUNIOR_ADMIN (priority 60) cannot mutate SUPERADMIN (priority 100) or assign SUPERADMIN.
	_, err = svc.UpdateStaffUserStatus(juniorCtx, super1.ID, public.StaffStatusDisabled, "dominance check")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.UpdateStaffUserRole(juniorCtx, super1.ID, public.StaffOps, "dominance check")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.UpdateStaffUserRole(juniorCtx, ops.ID, public.StaffSuperadmin, "dominance promote")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.CreateStaffUser(juniorCtx, ports.AdminCreateStaffUserInput{Email: "up@memoh.ai", Role: public.StaffSuperadmin, Reason: "dominance create"})
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.RevokeStaffSessions(juniorCtx, super1.ID, "dominance revoke")
	_ = apperrtest.RequireError(t, err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)

	// 3. Self-mutation protection: SUPERADMIN cannot disable or demote themselves.
	_, err = svc.UpdateStaffUserStatus(super1Ctx, super1.ID, public.StaffStatusDisabled, "self disable")
	_ = apperrtest.RequireError(t, err, apperr.KindPrecondition, public.CodeStaffSelfMutationForbidden)
	_, err = svc.UpdateStaffUserRole(super1Ctx, super1.ID, public.StaffOps, "self demote")
	_ = apperrtest.RequireError(t, err, apperr.KindPrecondition, public.CodeStaffSelfMutationForbidden)

	// 4. Last-active-SUPERADMIN conservation: another caller with SUPERADMIN rank CANNOT disable or demote the sole active SUPERADMIN!
	_, err = svc.UpdateStaffUserStatus(super2Ctx, super1.ID, public.StaffStatusDisabled, "disable last superadmin")
	_ = apperrtest.RequireError(t, err, apperr.KindPrecondition, public.CodeLastSuperadminProtected)
	_, err = svc.UpdateStaffUserRole(super2Ctx, super1.ID, public.StaffOps, "demote last superadmin")
	_ = apperrtest.RequireError(t, err, apperr.KindPrecondition, public.CodeLastSuperadminProtected)

	// 5. CreateStaffUser: validates partial OIDC, creates second SUPERADMIN, rejects duplicate email.
	_, err = svc.CreateStaffUser(super1Ctx, ports.AdminCreateStaffUserInput{
		Email: "partial@memoh.ai", Role: public.StaffOps, OIDCIssuer: "https://idp.example.com", Reason: "bad oidc",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)

	createdSA, err := svc.CreateStaffUser(super1Ctx, ports.AdminCreateStaffUserInput{
		Email: "SA2@memoh.ai", DisplayName: "SA Two", Role: public.StaffSuperadmin, Reason: "add backup superadmin",
	})
	if err != nil || createdSA.Email != "sa2@memoh.ai" || createdSA.Role != public.StaffSuperadmin || createdSA.Status != public.StaffStatusActive {
		t.Fatalf("CreateStaffUser failed: %+v err=%v", createdSA, err)
	}
	_, err = svc.CreateStaffUser(super1Ctx, ports.AdminCreateStaffUserInput{
		Email: "sa2@memoh.ai", Role: public.StaffOps, Reason: "dup email",
	})
	_ = apperrtest.RequireError(t, err, apperr.KindConflict, public.CodeStaffIdentityConflict)

	// 6. With 2 active SUPERADMINs: disabling & demoting the second SUPERADMIN succeeds, and disabling revokes sessions.
	demoted, err := svc.UpdateStaffUserRole(super1Ctx, createdSA.ID, public.StaffOps, "rotate duties")
	if err != nil || demoted.Role != public.StaffOps {
		t.Fatalf("UpdateStaffUserRole failed: %+v err=%v", demoted, err)
	}
	promoted, err := svc.UpdateStaffUserRole(super1Ctx, createdSA.ID, public.StaffSuperadmin, "re-promote")
	if err != nil || promoted.Role != public.StaffSuperadmin {
		t.Fatalf("re-promote failed: %+v err=%v", promoted, err)
	}
	disabled, err := svc.UpdateStaffUserStatus(super1Ctx, createdSA.ID, public.StaffStatusDisabled, "offboard sa2")
	if err != nil || disabled.Status != public.StaffStatusDisabled || st.Staff.RevokedCalls(createdSA.ID) != 1 {
		t.Fatalf("disable second superadmin failed: %+v revokes=%d err=%v", disabled, st.Staff.RevokedCalls(createdSA.ID), err)
	}

	// 7. RevokeStaffSessions succeeds for lower/equal rank target and emits canonical stf_... target_id in security event.
	revokedCount, err := svc.RevokeStaffSessions(super1Ctx, ops.ID, "incident response")
	if err != nil || revokedCount != 2 {
		t.Fatalf("RevokeStaffSessions = (%d, %v), want (2, nil)", revokedCount, err)
	}
	events := st.SecurityEvents.Events()
	lastEvt := events[len(events)-1]
	if lastEvt.Action != shared.AuditStaffAccountRevokeSessions || lastEvt.TargetID != public.FormatStaffID(ops.ID) {
		t.Fatalf("expected canonical stf_ TargetID in security event, got %+v", lastEvt)
	}

	// 8. Fail-closed auditor blocks governance mutations before DB access.
	unwiredSvc := admin.New(admin.Deps{
		AdminReader: dbtest.FakeGlobalReader(), AdminWriter: adminWriter, Staff: st.Staff, Auditor: nil, Policy: policy, Clock: clock,
	})
	_, err = unwiredSvc.RevokeStaffSessions(super1Ctx, ops.ID, "no auditor")
	if err == nil {
		t.Fatal("expected nil auditor to fail closed on RevokeStaffSessions")
	}

	// 9. Negative limit returns 400 (KindInvalidInput / pagination.invalid_limit) on all admin list endpoints.
	_, err = svc.ListUsers(super1Ctx, ports.AdminListUsersInput{Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListTeams(super1Ctx, ports.AdminListTeamsInput{Limit: -5})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListWaitlistEntries(super1Ctx, public.ListWaitlistInput{Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListAuthSecurityEvents(super1Ctx, ports.AdminListAuthSecurityEventsInput{Limit: -2})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListStaffUsers(super1Ctx, ports.AdminListStaffUsersInput{Limit: -3})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.SearchTeamsAdmin(t.Context(), "acme", -1)
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
}

func TestAdminWritesUseSameTxStaffAudit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	super := iamtest.NewTestStaffUser(func(u *public.StaffUser) {
		u.Email = "sa@memoh.ai"
		u.DisplayName = "SA"
		u.Role = public.StaffSuperadmin
		u.CreatedAt, u.UpdatedAt = now, now
	})
	entryID := uuid.NewV7()

	st := iamtest.NewMemStore()
	st.Staff.Seed(super)
	pub := &eventstest.FakePublisher{}
	txAud := &authctxtest.FakeTxAdminAuditor{}
	adminWriter := dbtest.NewFakeTransactor()
	clock := shared.NewClock(func() time.Time { return now })
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	policy := shared.NewPolicy(nil, public.EnvLive)

	svc := admin.New(admin.Deps{
		AdminReader:  dbtest.FakeGlobalReader(),
		AdminWriter:  adminWriter,
		Users:        st.Users,
		Teams:        st.Teams,
		Waitlist:     st.Waitlist,
		Staff:        st.Staff,
		GlobalEvents: pub,
		Auditor:      txAud,
		Security:     security,
		Policy:       policy,
		Clock:        clock,
	})

	staffCtx := authctxtest.WithStaff(t.Context(), super.ID, public.StaffSuperadmin, public.StaffPermissions(public.StaffSuperadmin)...)

	// 1. Governance write commits audit record inside the same GlobalTx without calling WithAdminAuditScope.
	created, err := svc.CreateStaffUser(staffCtx, ports.AdminCreateStaffUserInput{
		Email:  "new-ops@memoh.ai",
		Role:   public.StaffOps,
		Reason: "provision ops operator",
	})
	if err != nil {
		t.Fatalf("CreateStaffUser failed: %v", err)
	}
	txInputs := txAud.TxInputs()
	if txAud.ScopeCalls() != 0 || len(txInputs) != 1 || txInputs[0].Action != shared.AuditStaffUserCreate {
		t.Fatalf("expected 1 same-tx audit record and 0 scope calls, got scope=%d tx=%+v", txAud.ScopeCalls(), txInputs)
	}

	// 2. Ops write (DecideWaitlistEntry) also commits audit record inside the same GlobalTx.
	if _, decideErr := svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  super.ID,
		Approved: true,
		Reason:   "approved waitlist applicant",
	}); decideErr != nil {
		t.Fatalf("DecideWaitlistEntry failed: %v", decideErr)
	}
	txInputs = txAud.TxInputs()
	if txAud.ScopeCalls() != 0 || len(txInputs) != 2 || txInputs[1].Action != shared.AuditStaffWaitlistApprove {
		t.Fatalf("expected 2 same-tx audit records, got scope=%d tx=%+v", txAud.ScopeCalls(), txInputs)
	}

	// 3. When the mutation itself fails inside the tx, RecordStaffAuditGlobalTx is skipped and failure audit fires best-effort.
	_, err = svc.CreateStaffUser(staffCtx, ports.AdminCreateStaffUserInput{
		Email:  created.Email,
		Role:   public.StaffOps,
		Reason: "duplicate staff email check",
	})
	if err == nil {
		t.Fatal("expected duplicate staff email error")
	}
	failInputs := txAud.FailureInputs()
	if txAud.TxCalls() != 2 || len(failInputs) != 1 || failInputs[0].Action != shared.AuditStaffUserCreate {
		t.Fatalf("expected failure best-effort audit without tx record, got tx=%d fail=%+v", txAud.TxCalls(), failInputs)
	}

	// 4. When same-tx audit persistence fails, the whole transaction error propagates.
	txAud.TxErr = errors.New("audit insert failed")
	if _, revErr := svc.RevokeStaffSessions(staffCtx, created.ID, "audit failure rollback check"); !errors.Is(revErr, txAud.TxErr) {
		t.Fatalf("expected audit failure error %v, got %v", txAud.TxErr, revErr)
	}
	if txAud.FailureCalls() != 1 {
		t.Fatalf("audit persistence failure must not trigger duplicate failure best-effort record, got %d", txAud.FailureCalls())
	}
}

func TestAdminDirectoryListByIDsDeduplicatesAndDropsZeroIDs(t *testing.T) {
	t.Parallel()

	u1 := iamtest.NewTestUser(func(u *public.User) { u.Email, u.EmailNormalized = "u1@example.com", "u1@example.com" })
	u2 := iamtest.NewTestUser(func(u *public.User) { u.Email, u.EmailNormalized = "u2@example.com", "u2@example.com" })
	s1 := iamtest.NewTestStaffUser(func(u *public.StaffUser) { u.Email = "s1@memoh.ai" })
	s2 := iamtest.NewTestStaffUser(func(u *public.StaffUser) { u.Email = "s2@memoh.ai" })

	st := iamtest.NewMemStore()
	st.Users.Seed(u1, u2)
	st.Staff.Seed(s1, s2)

	svc := admin.New(admin.Deps{
		SystemReader: &dbtest.FakeSystemReadRunner{},
		Users:        st.Users,
		Staff:        st.Staff,
	})

	// Empty and all-zero inputs short-circuit without hitting repositories.
	emptyUsers, err := svc.ListUsersByIDsGlobal(t.Context(), []public.UserID{{}, {}})
	if err != nil || len(emptyUsers) != 0 || st.Users.ListByIDsCalls() != 0 {
		t.Fatalf("all-zero ListUsersByIDsGlobal = (%+v, %v, calls=%d), want empty and 0 repo calls", emptyUsers, err, st.Users.ListByIDsCalls())
	}
	emptyStaff, err := svc.ListStaffUsersByIDsGlobal(t.Context(), []uuid.UUID{uuid.Nil(), uuid.Nil()})
	if err != nil || len(emptyStaff) != 0 || st.Staff.ListByIDsCalls() != 0 {
		t.Fatalf("all-zero ListStaffUsersByIDsGlobal = (%+v, %v, calls=%d), want empty and 0 repo calls", emptyStaff, err, st.Staff.ListByIDsCalls())
	}

	// Duplicate and zero IDs are collapsed in stable order before querying persistence.
	gotUsers, err := svc.ListUsersByIDsGlobal(t.Context(), []public.UserID{u1.ID, {}, u2.ID, u1.ID, u2.ID})
	if err != nil || len(gotUsers) != 2 || gotUsers[u1.ID].Email != "u1@example.com" || gotUsers[u2.ID].Email != "u2@example.com" {
		t.Fatalf("ListUsersByIDsGlobal = (%+v, %v)", gotUsers, err)
	}
	if !slices.Equal(st.Users.LastListByIDs(), []public.UserID{u1.ID, u2.ID}) {
		t.Fatalf("ListUsersByIDs received %v, want deduplicated [%s %s]", st.Users.LastListByIDs(), u1.ID, u2.ID)
	}

	gotStaff, err := svc.ListStaffUsersByIDsGlobal(t.Context(), []uuid.UUID{s1.ID, uuid.Nil(), s2.ID, s1.ID, s2.ID})
	if err != nil || len(gotStaff) != 2 || gotStaff[s1.ID].Email != "s1@memoh.ai" || gotStaff[s2.ID].Email != "s2@memoh.ai" {
		t.Fatalf("ListStaffUsersByIDsGlobal = (%+v, %v)", gotStaff, err)
	}
	if !slices.Equal(st.Staff.LastListByIDs(), []uuid.UUID{s1.ID, s2.ID}) {
		t.Fatalf("ListStaffUsersByIDs received %v, want deduplicated [%s %s]", st.Staff.LastListByIDs(), s1.ID, s2.ID)
	}
}

func TestNoviceOSSUserDirectoryFallbackPreservesStaffAndTeamIsolation(t *testing.T) {
	t.Parallel()

	u1 := iamtest.NewTestUser(func(u *public.User) { u.Email, u.EmailNormalized = "novice@example.com", "novice@example.com" })
	s1 := iamtest.NewTestStaffUser(func(u *public.StaffUser) { u.Email = "staff@memoh.ai" })

	st := iamtest.NewMemStore()
	st.Users.Seed(u1)
	st.Staff.Seed(s1)

	// Novice OSS topology: only GlobalTx (role_app_tenant) is wired; SystemReader and AdminReader are nil.
	svc := admin.New(admin.Deps{
		GlobalTx: &dbtest.FakeGlobalTransactor{},
		Users:    st.Users,
		Staff:    st.Staff,
		Teams:    st.Teams,
	})

	ctx := t.Context()
	gotUser, err := svc.GetUserByIDGlobal(ctx, u1.ID)
	if err != nil || gotUser.ID != u1.ID {
		t.Fatalf("GetUserByIDGlobal via GlobalTx fallback = (%+v, %v), want user %s", gotUser, err, u1.ID)
	}
	gotUsers, err := svc.ListUsersByIDsGlobal(ctx, []public.UserID{u1.ID})
	if err != nil || gotUsers[u1.ID].Email != "novice@example.com" {
		t.Fatalf("ListUsersByIDsGlobal via GlobalTx fallback = (%+v, %v)", gotUsers, err)
	}

	// Staff and cross-tenant team queries MUST still fail closed without SystemReader/AdminReader.
	if _, staffErr := svc.GetStaffUserByIDGlobal(ctx, s1.ID); staffErr == nil || !strings.Contains(staffErr.Error(), "not configured") {
		t.Fatalf("expected GetStaffUserByIDGlobal not configured, got err=%v", staffErr)
	}
	if _, staffListErr := svc.ListStaffUsersByIDsGlobal(ctx, []uuid.UUID{s1.ID}); staffListErr == nil || !strings.Contains(staffListErr.Error(), "not configured") {
		t.Fatalf("expected ListStaffUsersByIDsGlobal not configured, got err=%v", staffListErr)
	}
	if _, teamErr := svc.SearchTeamsAdmin(ctx, "workspace", 10); teamErr == nil || !strings.Contains(teamErr.Error(), "not configured") {
		t.Fatalf("expected SearchTeamsAdmin not configured, got err=%v", teamErr)
	}
}

func TestAdminPaginationAndFilterHardening(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	st := iamtest.NewMemStore()
	u1 := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized, u.DisplayName = "a@example.com", "a@example.com", "Alice"
	})
	u2 := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized, u.DisplayName = "b@example.com", "b@example.com", "Bob"
	})
	st.Users.Seed(u1, u2)
	tm1 := public.Team{ID: public.NewTeamID(), Slug: "t1", DisplayName: "Team 1", CreatedBy: u1.ID, Status: public.TeamActive, CreatedAt: now, UpdatedAt: now}
	tm2 := public.Team{ID: public.NewTeamID(), Slug: "t2", DisplayName: "Team 2", CreatedBy: u1.ID, Status: public.TeamActive, CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute)}
	st.Teams.SeedTeam(tm1)
	st.Teams.SeedMember(public.TeamMember{TeamID: tm1.ID, UserID: u1.ID, Role: public.RoleOwner, JoinedAt: now, Email: u1.Email, DisplayName: u1.DisplayName, UserStatus: u1.Status})
	st.Teams.SeedMember(public.TeamMember{TeamID: tm1.ID, UserID: u2.ID, Role: public.RoleMember, JoinedAt: now.Add(time.Second), Email: u2.Email, DisplayName: u2.DisplayName, UserStatus: u2.Status})
	st.Teams.SeedTeam(tm2)
	st.Teams.SeedMember(public.TeamMember{TeamID: tm2.ID, UserID: u1.ID, Role: public.RoleOwner, JoinedAt: now.Add(2 * time.Second), Email: u1.Email, DisplayName: u1.DisplayName, UserStatus: u1.Status})
	st.Waitlist.Seed(public.WaitlistEntry{ID: uuid.NewV7(), EmailNormalized: "w@example.com", DisplayName: "Waiter", Status: public.WaitlistWaiting, CreatedAt: now, UpdatedAt: now})
	_ = st.SecurityEvents.InsertAuthSecurityEvent(t.Context(), nil, ports.AuthSecurityEvent{
		ID: uuid.NewV7(), OccurredAt: now, ActorType: "customer", Action: "iam.user.login", TargetType: "user", TargetID: u1.ID.UUID().String(), Outcome: "denied",
		RequestID: "req_sec_test_1", TraceID: "00112233445566778899aabbccddeeff",
	})

	svc := admin.New(admin.Deps{
		AdminReader:    dbtest.FakeGlobalReader(),
		Users:          st.Users,
		SecurityEvents: st.SecurityEvents,
		Teams:          st.Teams,
		TeamMembers:    st.Teams,
		Waitlist:       st.Waitlist,
		Clock:          shared.NewClock(func() time.Time { return now }),
	})
	staffCtx := authctxtest.WithStaff(t.Context(), uuid.NewV7(), public.StaffOps, public.StaffPermissions(public.StaffOps)...)

	// ListTeamMembers paginates across 2 pages and rejects unknown team.
	m1, err := svc.ListTeamMembers(staffCtx, ports.AdminListTeamMembersInput{TeamID: tm1.ID, Limit: 1})
	if err != nil || len(m1.Items) != 1 || m1.NextPageToken == "" {
		t.Fatalf("ListTeamMembers p1 = (%d, %q, %v)", len(m1.Items), m1.NextPageToken, err)
	}
	m2, err := svc.ListTeamMembers(staffCtx, ports.AdminListTeamMembersInput{TeamID: tm1.ID, Limit: 1, PageToken: m1.NextPageToken})
	if err != nil || len(m2.Items) != 1 || m2.NextPageToken != "" || m2.Items[0].UserID == m1.Items[0].UserID {
		t.Fatalf("ListTeamMembers p2 = (%+v, %v)", m2, err)
	}
	_, err = svc.ListTeamMembers(staffCtx, ports.AdminListTeamMembersInput{TeamID: public.NewTeamID(), Limit: 10})
	_ = apperrtest.RequireCode(t, err, public.CodeTeamNotFound)

	// ListUserTeams paginates across 2 pages and rejects unknown user.
	ut1, err := svc.ListUserTeams(staffCtx, ports.AdminListUserTeamsInput{UserID: u1.ID, Limit: 1})
	if err != nil || len(ut1.Items) != 1 || ut1.NextPageToken == "" {
		t.Fatalf("ListUserTeams p1 = (%d, %q, %v)", len(ut1.Items), ut1.NextPageToken, err)
	}
	ut2, err := svc.ListUserTeams(staffCtx, ports.AdminListUserTeamsInput{UserID: u1.ID, Limit: 1, PageToken: ut1.NextPageToken})
	if err != nil || len(ut2.Items) != 1 || ut2.NextPageToken != "" || ut2.Items[0].Team.ID == ut1.Items[0].Team.ID {
		t.Fatalf("ListUserTeams p2 = (%+v, %v)", ut2, err)
	}
	_, err = svc.ListUserTeams(staffCtx, ports.AdminListUserTeamsInput{UserID: public.NewUserID(), Limit: 10})
	_ = apperrtest.RequireCode(t, err, public.CodeUserNotFound)

	// ListAuthSecurityEvents accepts "denied", matches bare UUID rows via usr_* TargetID, filters by request_id/trace_id, and rejects blank actions / whitespace cursor.
	secRes, err := svc.ListAuthSecurityEvents(staffCtx, ports.AdminListAuthSecurityEventsInput{
		Outcomes:   []string{"denied"},
		TargetType: "USER",
		TargetID:   u1.ID.String(),
		RequestID:  "  req_sec_test_1  ",
		TraceID:    " 00112233445566778899aabbccddeeff ",
	})
	if err != nil || len(secRes.Events) != 1 || secRes.Events[0].Outcome != "denied" ||
		secRes.Events[0].RequestID != "req_sec_test_1" || secRes.Events[0].TraceID != "00112233445566778899aabbccddeeff" {
		t.Fatalf("ListAuthSecurityEvents(denied + usr_ target_id + request/trace) = (%+v, %v)", secRes, err)
	}
	_, err = svc.ListAuthSecurityEvents(staffCtx, ports.AdminListAuthSecurityEventsInput{Actions: []string{""}})
	_ = apperrtest.RequireViolation(t, err, "actions", apperr.ViolationRequired)
	_, err = svc.ListAuthSecurityEvents(staffCtx, ports.AdminListAuthSecurityEventsInput{Cursor: "   "})
	_ = apperrtest.RequireViolation(t, err, "page_token", apperr.ViolationInvalidFormat)

	// ListWaitlistEntries trims whitespace-only query.
	wlRes, err := svc.ListWaitlistEntries(staffCtx, public.ListWaitlistInput{Query: "   "})
	if err != nil || len(wlRes.Items) != 1 {
		t.Fatalf("ListWaitlistEntries(whitespace query) = (%+v, %v)", wlRes, err)
	}
}

func TestWaitlistRejectionCooldownAndPermanentBlock(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	staffID := uuid.NewV7()
	entryID := uuid.NewV7()
	st := iamtest.NewMemStore()
	st.Waitlist.Seed(public.WaitlistEntry{
		ID: entryID, EmailNormalized: "spammer@example.com", DisplayName: "Applicant",
		Locale: "en-US", Status: public.WaitlistWaiting, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	})
	pub := &eventstest.FakePublisher{}
	auditor := &authctxtest.FakeAdminAuditor{}
	clock := shared.NewClock(func() time.Time { return now })
	svc := admin.New(admin.Deps{
		AdminReader:  dbtest.FakeGlobalReader(),
		AdminWriter:  dbtest.NewFakeTransactor(),
		Waitlist:     st.Waitlist,
		GlobalEvents: pub,
		Auditor:      auditor,
		Security:     shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock),
		Policy:       shared.NewPolicy(nil, public.EnvLive),
		Clock:        clock,
	})
	staffCtx := authctxtest.WithStaff(t.Context(), staffID, public.StaffOps, public.StaffPermissions(public.StaffOps)...)

	// 1. Default cooldown (nil CooldownHours, Permanent=false) applies 168 hours.
	decided, err := svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID: entryID, StaffID: staffID, Approved: false, Reason: "defer one week",
	})
	if err != nil || decided.Status != public.WaitlistRejected || decided.PermanentBlock ||
		decided.CooldownUntil == nil || !decided.CooldownUntil.Equal(now.Add(168*time.Hour)) {
		t.Fatalf("default rejection = (%+v, %v), want 168h cooldown", decided, err)
	}
	inputs := auditor.Inputs()
	if got := inputs[len(inputs)-1].Metadata; got["permanent"] != false ||
		got["cooldown_hours"] != public.DefaultWaitlistCooldownHours ||
		got["cooldown_until"] != now.Add(168*time.Hour).UTC().Format(time.RFC3339) {
		t.Fatalf("unexpected default rejection audit metadata: %+v", got)
	}

	// 2. Explicit custom cooldown (24h) and zero cooldown (0h = immediate re-apply).
	decided, err = svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID: entryID, StaffID: staffID, Approved: false, Reason: "short cooldown", CooldownHours: new(int32(24)),
	})
	if err != nil || decided.PermanentBlock || decided.CooldownUntil == nil || !decided.CooldownUntil.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("24h rejection = (%+v, %v)", decided, err)
	}
	decided, err = svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID: entryID, StaffID: staffID, Approved: false, Reason: "allow immediate retry", CooldownHours: new(int32(0)),
	})
	if err != nil || decided.PermanentBlock || decided.CooldownUntil != nil {
		t.Fatalf("0h rejection = (%+v, %v), want nil cooldown", decided, err)
	}

	// 3. Upgrade rejected entry to permanent block.
	decided, err = svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID: entryID, StaffID: staffID, Approved: false, Reason: "confirmed spam abuse", Permanent: true,
	})
	if err != nil || decided.Status != public.WaitlistRejected || !decided.PermanentBlock || decided.CooldownUntil != nil {
		t.Fatalf("permanent rejection = (%+v, %v)", decided, err)
	}
	inputs = auditor.Inputs()
	if got := inputs[len(inputs)-1].Metadata; got["permanent"] != true || got["cooldown_hours"] != nil {
		t.Fatalf("unexpected permanent rejection audit metadata: %+v", got)
	}

	// 4. Staff approval unbans a permanently blocked entry and emits WaitlistApprovedV1.
	decided, err = svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID: entryID, StaffID: staffID, Approved: true, Reason: "appeal verified",
	})
	if err != nil || decided.Status != public.WaitlistApproved || decided.PermanentBlock || decided.CooldownUntil != nil {
		t.Fatalf("unban approval = (%+v, %v)", decided, err)
	}
	if len(pub.Events) != 1 || pub.Events[0].Type != public.EventWaitlistApprovedV1 {
		t.Fatalf("expected 1 WaitlistApprovedV1 event after unban approval, got %+v", pub.Events)
	}

	// 5. Invalid rejection/approval combinations fail fast without writing audit records.
	callsBefore := auditor.ScopeCalls()
	for _, tc := range []struct {
		name string
		in   public.DecideWaitlistInput
	}{
		{"permanent_with_cooldown", public.DecideWaitlistInput{EntryID: entryID, StaffID: staffID, Reason: "invalid mix", Permanent: true, CooldownHours: new(int32(24))}},
		{"permanent_with_zero_cooldown", public.DecideWaitlistInput{EntryID: entryID, StaffID: staffID, Reason: "invalid mix", Permanent: true, CooldownHours: new(int32(0))}},
		{"negative_cooldown", public.DecideWaitlistInput{EntryID: entryID, StaffID: staffID, Reason: "negative hours", CooldownHours: new(int32(-1))}},
		{"cooldown_above_max", public.DecideWaitlistInput{EntryID: entryID, StaffID: staffID, Reason: "excessive hours", CooldownHours: new(public.MaxWaitlistCooldownHours + 1)}},
		{"approved_with_permanent", public.DecideWaitlistInput{EntryID: entryID, StaffID: staffID, Approved: true, Reason: "bad approve", Permanent: true}},
		{"approved_with_cooldown", public.DecideWaitlistInput{EntryID: entryID, StaffID: staffID, Approved: true, Reason: "bad approve", CooldownHours: new(int32(12))}},
		{"mismatched_staff_id", public.DecideWaitlistInput{EntryID: entryID, StaffID: uuid.NewV7(), Reason: "wrong actor"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, invErr := svc.DecideWaitlistEntry(staffCtx, tc.in)
			_ = apperrtest.RequireKind(t, invErr, apperr.KindInvalidInput)
		})
	}
	if auditor.ScopeCalls() != callsBefore {
		t.Fatalf("invalid inputs must not invoke auditor: got %d, want %d", auditor.ScopeCalls(), callsBefore)
	}
}
