package admin_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/admin"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

var _ authctx.TxAdminAuditor = (*fakeTxAdminAuditor)(nil)

type fakeAdminReader struct {
	db.GlobalReader
}

type fakeAdminAuditor struct {
	calls int
}

type fakeAdminWaitlist struct {
	ports.WaitlistRepository
	entries     []public.WaitlistEntry
	decideCalls int
}

type fakeAdminUsers struct {
	ports.UserRepository
	users  []public.User
	events []ports.AuthSecurityEvent
}

type fakeAdminCeremonies struct {
	ports.CeremonyRepository
	staff         map[uuid.UUID]public.StaffUser
	oidcByKey     map[string]uuid.UUID
	lockedGov     int
	revokedByUser map[uuid.UUID]int
}

type fakeAdminTeams struct {
	ports.TeamRepository
}

type fakeTxAdminAuditor struct {
	withScopeCalls int
	txRecords      []authctx.AdminAuditInput
	failRecords    []authctx.AdminAuditInput
	failCauses     []error
	failTxErr      error
}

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

func (f *fakeAdminAuditor) WithAdminAuditScope(ctx context.Context, _ authctx.AdminAuditInput, fn func(context.Context) error) error {
	f.calls++
	return fn(ctx)
}

func (f *fakeAdminWaitlist) DecideWaitlistEntry(_ context.Context, _ db.GlobalTx, d ports.WaitlistDecision) (public.WaitlistEntry, error) {
	f.decideCalls++
	return public.WaitlistEntry{
		ID:              d.EntryID,
		EmailNormalized: "secret-applicant@example.com",
		Locale:          "en-US",
		Status:          public.WaitlistApproved,
		DecisionReason:  d.Reason,
	}, nil
}

func (f *fakeAdminWaitlist) ListWaitlistEntries(_ context.Context, _ db.GlobalReader, filter ports.ListWaitlistFilter) ([]public.WaitlistEntry, error) {
	var out []public.WaitlistEntry
	for _, e := range f.entries {
		if filter.CursorTs != nil && !e.CreatedAt.Before(*filter.CursorTs) {
			continue
		}
		out = append(out, e)
		if int32(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeAdminUsers) ListUsers(_ context.Context, _ db.GlobalReader, filter ports.ListUsersFilter) ([]public.User, error) {
	var out []public.User
	for _, u := range f.users {
		if filter.CursorTs != nil && !u.CreatedAt.Before(*filter.CursorTs) {
			continue
		}
		out = append(out, u)
		if int32(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeAdminUsers) InsertAuthSecurityEvent(_ context.Context, _ db.GlobalExec, evt ports.AuthSecurityEvent) error {
	f.events = append(f.events, evt)
	return nil
}

func (f *fakeAdminCeremonies) LockStaffGovernance(context.Context, db.GlobalTx) error {
	f.lockedGov++
	return nil
}

func (f *fakeAdminCeremonies) LockStaffUserByID(_ context.Context, _ db.GlobalTx, staffID uuid.UUID) (public.StaffUser, error) {
	u, ok := f.staff[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	return u, nil
}

func (f *fakeAdminCeremonies) CountActiveStaffByRole(_ context.Context, _ db.GlobalTx, role string) (int64, error) {
	var n int64
	for _, u := range f.staff {
		if u.Role == role && u.Status == public.StaffStatusActive {
			n++
		}
	}
	return n, nil
}

func (f *fakeAdminCeremonies) InsertStaffUser(_ context.Context, _ db.GlobalTx, user public.StaffUser, issuer, subject string) (public.StaffUser, error) {
	if f.staff == nil {
		f.staff = make(map[uuid.UUID]public.StaffUser)
	}
	if f.oidcByKey == nil {
		f.oidcByKey = make(map[string]uuid.UUID)
	}
	for _, existing := range f.staff {
		if strings.EqualFold(existing.Email, user.Email) {
			return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff email is already in use")
		}
	}
	key := issuer + "\x00" + subject
	if _, dup := f.oidcByKey[key]; dup {
		return public.StaffUser{}, apperr.New(apperr.KindConflict, public.CodeStaffIdentityConflict, "staff OIDC identity is already in use")
	}
	f.staff[user.ID] = user
	f.oidcByKey[key] = user.ID
	return user, nil
}

func (f *fakeAdminCeremonies) UpdateStaffUserStatus(_ context.Context, _ db.GlobalTx, staffID uuid.UUID, status string, at time.Time) (public.StaffUser, error) {
	u, ok := f.staff[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	u.Status = status
	u.UpdatedAt = at
	f.staff[staffID] = u
	return u, nil
}

func (f *fakeAdminCeremonies) UpdateStaffUserRole(_ context.Context, _ db.GlobalTx, staffID uuid.UUID, role string, at time.Time) (public.StaffUser, error) {
	u, ok := f.staff[staffID]
	if !ok {
		return public.StaffUser{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "staff user not found")
	}
	u.Role = role
	u.UpdatedAt = at
	f.staff[staffID] = u
	return u, nil
}

func (f *fakeAdminCeremonies) RevokeAllStaffSessions(_ context.Context, _ db.GlobalTx, staffID uuid.UUID, _ time.Time) ([][]byte, error) {
	if f.revokedByUser == nil {
		f.revokedByUser = make(map[uuid.UUID]int)
	}
	f.revokedByUser[staffID]++
	return [][]byte{{1}, {2}}, nil
}

func TestAdminFailClosedAuditorZeroPIIWaitlistEventAndPagination(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	entryID := uuid.NewV7()
	staffID := uuid.NewV7()

	wl := &fakeAdminWaitlist{
		entries: []public.WaitlistEntry{
			{ID: uuid.NewV7(), EmailNormalized: "b@example.com", Status: public.WaitlistWaiting, CreatedAt: now.Add(-time.Minute)},
			{ID: uuid.NewV7(), EmailNormalized: "a@example.com", Status: public.WaitlistWaiting, CreatedAt: now.Add(-2 * time.Minute)},
		},
	}
	users := &fakeAdminUsers{
		users: []public.User{
			{ID: public.NewUserID(), Email: "u2@example.com", Status: public.UserActive, CreatedAt: now.Add(-time.Minute)},
			{ID: public.NewUserID(), Email: "u1@example.com", Status: public.UserActive, CreatedAt: now.Add(-2 * time.Minute)},
		},
	}
	pub := &eventstest.FakePublisher{}
	adminWriter := dbtest.NewFakeTransactor()
	clock := shared.NewClock(func() time.Time { return now })
	security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
	policy := shared.NewPolicy(nil, public.EnvLive)

	// 1. P1-13: DecideWaitlistEntry MUST fail closed when StaffAuditor == nil!
	unwiredSvc := admin.New(admin.Deps{
		AdminReader:  fakeAdminReader{},
		AdminWriter:  adminWriter,
		Users:        users,
		Waitlist:     wl,
		GlobalEvents: pub,
		Auditor:      nil,
		Security:     security,
		Policy:       policy,
		Clock:        clock,
	})
	_, err := unwiredSvc.DecideWaitlistEntry(t.Context(), public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  staffID,
		Approved: true,
		Reason:   "approved",
	})
	if err == nil || wl.decideCalls != 0 {
		t.Fatalf("P1-13: expected fail-closed error when auditor is nil, got err=%v calls=%d", err, wl.decideCalls)
	}

	// 2. With auditor wired: DecideWaitlistEntry succeeds on AdminWriter and publishes zero-PII WaitlistApprovedV1 (P1-09).
	auditor := &fakeAdminAuditor{}
	svc := admin.New(admin.Deps{
		AdminReader:  fakeAdminReader{},
		AdminWriter:  adminWriter,
		Users:        users,
		Waitlist:     wl,
		GlobalEvents: pub,
		Auditor:      auditor,
		Security:     security,
		Policy:       policy,
		Clock:        clock,
	})
	decided, err := svc.DecideWaitlistEntry(t.Context(), public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  staffID,
		Approved: true,
		Reason:   "verified customer",
	})
	if err != nil || decided.Status != public.WaitlistApproved || auditor.calls != 1 {
		t.Fatalf("DecideWaitlistEntry failed: decided=%+v auditorCalls=%d err=%v", decided, auditor.calls, err)
	}
	envs := pub.Events
	if len(envs) != 1 || envs[0].Type != public.EventWaitlistApprovedV1 {
		t.Fatalf("expected 1 WaitlistApprovedV1 event, got %+v", envs)
	}
	payload, ok := envs[0].Data.(public.WaitlistApprovedV1)
	if !ok || payload.EntryID != entryID {
		t.Fatalf("P1-09: expected zero-PII WaitlistApprovedV1 with EntryID=%s, got %+v", entryID, envs[0].Data)
	}

	// 2b. DecideWaitlistEntry delegates reason validation to authctx.RequireAuditReason -> auth.invalid_audit_reason.
	for _, badReason := range []string{"", "   ", "ok"} {
		_, reasonErr := svc.DecideWaitlistEntry(t.Context(), public.DecideWaitlistInput{
			EntryID:  entryID,
			StaffID:  staffID,
			Approved: true,
			Reason:   badReason,
		})
		ae, ok := errors.AsType[*apperr.Error](reasonErr)
		if !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != authctx.CodeInvalidAuditReason {
			t.Fatalf("DecideWaitlistEntry(reason=%q) = %v, want KindInvalidInput / %s", badReason, reasonErr, authctx.CodeInvalidAuditReason)
		}
	}

	// 3. ListWaitlistEntries rejects legacy Offset != 0 and supports keyset cursors.
	_, err = svc.ListWaitlistEntries(t.Context(), public.ListWaitlistInput{Offset: 5, Reason: "audit"})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput {
		t.Fatalf("expected legacy offset to be rejected, got %v", err)
	}
	wPage1, err := svc.ListWaitlistEntries(t.Context(), public.ListWaitlistInput{Limit: 1, Reason: "audit"})
	if err != nil || len(wPage1.Items) != 1 || wPage1.NextPageToken == "" {
		t.Fatalf("ListWaitlistEntries page1 = (%d items, token=%q, err=%v)", len(wPage1.Items), wPage1.NextPageToken, err)
	}
	wPage2, err := svc.ListWaitlistEntries(t.Context(), public.ListWaitlistInput{Limit: 1, PageToken: wPage1.NextPageToken, Reason: "audit"})
	if err != nil || len(wPage2.Items) != 1 || wPage2.NextPageToken != "" {
		t.Fatalf("ListWaitlistEntries page2 = (%d items, token=%q, err=%v)", len(wPage2.Items), wPage2.NextPageToken, err)
	}

	// 4. ListUsers validates status enum, time range, and keyset cursor.
	_, err = svc.ListUsers(t.Context(), ports.AdminListUsersInput{Statuses: []string{"INVALID"}, Reason: "audit"})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput {
		t.Fatalf("expected invalid user status error, got %v", err)
	}
	uPage1, err := svc.ListUsers(t.Context(), ports.AdminListUsersInput{Limit: 1, Reason: "audit"})
	if err != nil || len(uPage1.Users) != 1 || uPage1.NextCursor == "" {
		t.Fatalf("ListUsers page1 = (%d items, token=%q, err=%v)", len(uPage1.Users), uPage1.NextCursor, err)
	}
	uPage2, err := svc.ListUsers(t.Context(), ports.AdminListUsersInput{Limit: 1, Cursor: uPage1.NextCursor, Reason: "audit"})
	if err != nil || len(uPage2.Users) != 1 || uPage2.NextCursor != "" {
		t.Fatalf("ListUsers page2 = (%d items, token=%q, err=%v)", len(uPage2.Users), uPage2.NextCursor, err)
	}
}

func TestStaffGovernancePrivilegeIsolationDominanceLastSuperadminAndNegativeLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	super1ID := uuid.NewV7()
	super2ID := uuid.NewV7()
	opsID := uuid.NewV7()
	juniorID := uuid.NewV7()

	cer := &fakeAdminCeremonies{
		staff: map[uuid.UUID]public.StaffUser{
			super1ID: {ID: super1ID, Email: "sa1@memoh.ai", DisplayName: "SA One", Role: public.StaffSuperadmin, Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now},
			opsID:    {ID: opsID, Email: "ops@memoh.ai", DisplayName: "Ops One", Role: public.StaffOps, Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now},
			juniorID: {ID: juniorID, Email: "jr@memoh.ai", DisplayName: "Junior Admin", Role: "JUNIOR_ADMIN", Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now},
		},
	}
	users := &fakeAdminUsers{}
	auditor := &fakeAdminAuditor{}
	adminWriter := dbtest.NewFakeTransactor()
	clock := shared.NewClock(func() time.Time { return now })
	security := shared.NewSecurityRecorder(users, nil, nil, nil, nil, clock)
	policy := shared.NewPolicy([]iamspi.PermissionContributor{customGovRoleContributor{}}, public.EnvLive)

	svc := admin.New(admin.Deps{
		AdminReader: fakeAdminReader{},
		AdminWriter: adminWriter,
		Users:       users,
		Teams:       &fakeAdminTeams{},
		Waitlist:    &fakeAdminWaitlist{},
		Ceremonies:  cer,
		Auditor:     auditor,
		Security:    security,
		Policy:      policy,
		Clock:       clock,
	})

	opsCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     opsID,
		StaffRole:   public.StaffOps,
		Permissions: public.StaffPermissions(public.StaffOps),
	})
	super1Ctx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     super1ID,
		StaffRole:   public.StaffSuperadmin,
		Permissions: public.StaffPermissions(public.StaffSuperadmin),
	})
	super2Ctx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     super2ID,
		StaffRole:   public.StaffSuperadmin,
		Permissions: public.StaffPermissions(public.StaffSuperadmin),
	})
	juniorCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     juniorID,
		StaffRole:   "JUNIOR_ADMIN",
		Permissions: policy.StaffPermissions("JUNIOR_ADMIN"),
	})

	assertErr := func(name string, err error, wantKind apperr.Kind, wantCode string) {
		t.Helper()
		ae, ok := errors.AsType[*apperr.Error](err)
		if !ok || ae.Kind != wantKind || ae.Code != wantCode {
			t.Fatalf("%s: got err=%v, want kind=%v code=%q", name, err, wantKind, wantCode)
		}
	}

	// 1. C2 Service-layer guard: OPS denied 403 on all 4 governance ops even without RPC interceptor.
	_, err := svc.UpdateStaffUserStatus(opsCtx, super1ID, public.StaffStatusDisabled, "ops attempt")
	assertErr("OPS UpdateStaffUserStatus", err, apperr.KindPermissionDenied, authctx.CodeForbidden)
	_, err = svc.CreateStaffUser(opsCtx, ports.AdminCreateStaffUserInput{Email: "x@memoh.ai", Role: public.StaffReadOnly, Reason: "ops attempt"})
	assertErr("OPS CreateStaffUser", err, apperr.KindPermissionDenied, authctx.CodeForbidden)
	_, err = svc.UpdateStaffUserRole(opsCtx, opsID, public.StaffSuperadmin, "ops escalate")
	assertErr("OPS UpdateStaffUserRole", err, apperr.KindPermissionDenied, authctx.CodeForbidden)
	_, err = svc.RevokeStaffSessions(opsCtx, super1ID, "ops revoke")
	assertErr("OPS RevokeStaffSessions", err, apperr.KindPermissionDenied, authctx.CodeForbidden)

	// 2. Role Dominance: JUNIOR_ADMIN (priority 60) cannot mutate SUPERADMIN (priority 100) or assign SUPERADMIN.
	_, err = svc.UpdateStaffUserStatus(juniorCtx, super1ID, public.StaffStatusDisabled, "dominance check")
	assertErr("Junior disable superadmin", err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.UpdateStaffUserRole(juniorCtx, super1ID, public.StaffOps, "dominance check")
	assertErr("Junior demote superadmin", err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.UpdateStaffUserRole(juniorCtx, opsID, public.StaffSuperadmin, "dominance promote")
	assertErr("Junior promote to superadmin", err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.CreateStaffUser(juniorCtx, ports.AdminCreateStaffUserInput{Email: "up@memoh.ai", Role: public.StaffSuperadmin, Reason: "dominance create"})
	assertErr("Junior create superadmin", err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)
	_, err = svc.RevokeStaffSessions(juniorCtx, super1ID, "dominance revoke")
	assertErr("Junior revoke superadmin sessions", err, apperr.KindPermissionDenied, public.CodeStaffRoleDominance)

	// 3. Self-mutation protection: SUPERADMIN cannot disable or demote themselves.
	_, err = svc.UpdateStaffUserStatus(super1Ctx, super1ID, public.StaffStatusDisabled, "self disable")
	assertErr("Self disable", err, apperr.KindPrecondition, public.CodeStaffSelfMutationForbidden)
	_, err = svc.UpdateStaffUserRole(super1Ctx, super1ID, public.StaffOps, "self demote")
	assertErr("Self demote", err, apperr.KindPrecondition, public.CodeStaffSelfMutationForbidden)

	// 4. Last-active-SUPERADMIN conservation: another caller with SUPERADMIN rank CANNOT disable or demote the sole active SUPERADMIN!
	_, err = svc.UpdateStaffUserStatus(super2Ctx, super1ID, public.StaffStatusDisabled, "disable last superadmin")
	assertErr("Disable last superadmin", err, apperr.KindPrecondition, public.CodeLastSuperadminProtected)
	_, err = svc.UpdateStaffUserRole(super2Ctx, super1ID, public.StaffOps, "demote last superadmin")
	assertErr("Demote last superadmin", err, apperr.KindPrecondition, public.CodeLastSuperadminProtected)

	// 5. CreateStaffUser: validates partial OIDC, creates second SUPERADMIN, rejects duplicate email.
	_, err = svc.CreateStaffUser(super1Ctx, ports.AdminCreateStaffUserInput{
		Email: "partial@memoh.ai", Role: public.StaffOps, OIDCIssuer: "https://idp.example.com", Reason: "bad oidc",
	})
	assertErr("Partial OIDC rejected", err, apperr.KindInvalidInput, public.CodeInvalidInput)

	createdSA, err := svc.CreateStaffUser(super1Ctx, ports.AdminCreateStaffUserInput{
		Email: "SA2@memoh.ai", DisplayName: "SA Two", Role: public.StaffSuperadmin, Reason: "add backup superadmin",
	})
	if err != nil || createdSA.Email != "sa2@memoh.ai" || createdSA.Role != public.StaffSuperadmin || createdSA.Status != public.StaffStatusActive {
		t.Fatalf("CreateStaffUser failed: %+v err=%v", createdSA, err)
	}
	_, err = svc.CreateStaffUser(super1Ctx, ports.AdminCreateStaffUserInput{
		Email: "sa2@memoh.ai", Role: public.StaffOps, Reason: "dup email",
	})
	assertErr("Duplicate staff email", err, apperr.KindConflict, public.CodeStaffIdentityConflict)

	// 6. With 2 active SUPERADMINs: disabling & demoting the second SUPERADMIN succeeds, and disabling revokes sessions.
	demoted, err := svc.UpdateStaffUserRole(super1Ctx, createdSA.ID, public.StaffOps, "rotate duties")
	if err != nil || demoted.Role != public.StaffOps {
		t.Fatalf("UpdateStaffUserRole failed: %+v err=%v", demoted, err)
	}
	// Promote back to SUPERADMIN, then disable!
	promoted, err := svc.UpdateStaffUserRole(super1Ctx, createdSA.ID, public.StaffSuperadmin, "re-promote")
	if err != nil || promoted.Role != public.StaffSuperadmin {
		t.Fatalf("re-promote failed: %+v err=%v", promoted, err)
	}
	disabled, err := svc.UpdateStaffUserStatus(super1Ctx, createdSA.ID, public.StaffStatusDisabled, "offboard sa2")
	if err != nil || disabled.Status != public.StaffStatusDisabled || cer.revokedByUser[createdSA.ID] != 1 {
		t.Fatalf("disable second superadmin failed: %+v revokes=%d err=%v", disabled, cer.revokedByUser[createdSA.ID], err)
	}

	// 7. RevokeStaffSessions succeeds for lower/equal rank target and emits canonical stf_... target_id in security event.
	revokedCount, err := svc.RevokeStaffSessions(super1Ctx, opsID, "incident response")
	if err != nil || revokedCount != 2 {
		t.Fatalf("RevokeStaffSessions = (%d, %v), want (2, nil)", revokedCount, err)
	}
	lastEvt := users.events[len(users.events)-1]
	if lastEvt.Action != shared.AuditStaffAccountRevokeSessions || lastEvt.TargetID != public.FormatStaffID(opsID) {
		t.Fatalf("expected canonical stf_ TargetID in security event, got %+v", lastEvt)
	}

	// 8. Fail-closed auditor blocks governance mutations before DB access.
	unwiredSvc := admin.New(admin.Deps{
		AdminReader: fakeAdminReader{}, AdminWriter: adminWriter, Ceremonies: cer, Auditor: nil, Policy: policy, Clock: clock,
	})
	_, err = unwiredSvc.RevokeStaffSessions(super1Ctx, opsID, "no auditor")
	if err == nil {
		t.Fatal("expected nil auditor to fail closed on RevokeStaffSessions")
	}

	// 9. Negative limit returns 400 (KindInvalidInput / pagination.invalid_limit) on all admin list endpoints.
	_, err = svc.ListUsers(t.Context(), ports.AdminListUsersInput{Limit: -1, Reason: "audit"})
	assertErr("ListUsers negative limit", err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListTeams(t.Context(), ports.AdminListTeamsInput{Limit: -5, Reason: "audit"})
	assertErr("ListTeams negative limit", err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListWaitlistEntries(t.Context(), public.ListWaitlistInput{Limit: -1, Reason: "audit"})
	assertErr("ListWaitlistEntries negative limit", err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListAuthSecurityEvents(t.Context(), ports.AdminListAuthSecurityEventsInput{Limit: -2, Reason: "audit"})
	assertErr("ListAuthSecurityEvents negative limit", err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListStaffUsers(t.Context(), ports.AdminListStaffUsersInput{Limit: -3, Reason: "audit"})
	assertErr("ListStaffUsers negative limit", err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.SearchTeamsAdmin(t.Context(), "acme", -1)
	assertErr("SearchTeamsAdmin negative limit", err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
}

func (f *fakeTxAdminAuditor) WithAdminAuditScope(ctx context.Context, _ authctx.AdminAuditInput, fn func(context.Context) error) error {
	f.withScopeCalls++
	return fn(ctx)
}

func (f *fakeTxAdminAuditor) RecordStaffAuditGlobalTx(_ context.Context, _ db.GlobalTx, in authctx.AdminAuditInput) (authctx.AdminAuditReceipt, error) {
	f.txRecords = append(f.txRecords, in)
	if f.failTxErr != nil {
		return authctx.AdminAuditReceipt{}, f.failTxErr
	}
	return authctx.AdminAuditReceipt{
		EventID:    uuid.NewV7(),
		Action:     in.Action,
		OccurredAt: time.Now().UTC(),
		Durable:    true,
	}, nil
}

func (f *fakeTxAdminAuditor) RecordStaffAuditFailureBestEffort(_ context.Context, in authctx.AdminAuditInput, cause error) {
	f.failRecords = append(f.failRecords, in)
	f.failCauses = append(f.failCauses, cause)
}

func TestAdminWritesUseSameTxStaffAudit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	superID := uuid.NewV7()
	entryID := uuid.NewV7()

	cer := &fakeAdminCeremonies{
		staff: map[uuid.UUID]public.StaffUser{
			superID: {ID: superID, Email: "sa@memoh.ai", DisplayName: "SA", Role: public.StaffSuperadmin, Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now},
		},
	}
	users := &fakeAdminUsers{}
	wl := &fakeAdminWaitlist{}
	pub := &eventstest.FakePublisher{}
	txAud := &fakeTxAdminAuditor{}
	adminWriter := dbtest.NewFakeTransactor()
	clock := shared.NewClock(func() time.Time { return now })
	security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
	policy := shared.NewPolicy(nil, public.EnvLive)

	svc := admin.New(admin.Deps{
		AdminReader:  fakeAdminReader{},
		AdminWriter:  adminWriter,
		Users:        users,
		Teams:        &fakeAdminTeams{},
		Waitlist:     wl,
		Ceremonies:   cer,
		GlobalEvents: pub,
		Auditor:      txAud,
		Security:     security,
		Policy:       policy,
		Clock:        clock,
	})

	staffCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     superID,
		StaffRole:   public.StaffSuperadmin,
		Permissions: public.StaffPermissions(public.StaffSuperadmin),
	})

	// 1. Governance write commits audit record inside the same GlobalTx without calling WithAdminAuditScope.
	created, err := svc.CreateStaffUser(staffCtx, ports.AdminCreateStaffUserInput{
		Email:  "new-ops@memoh.ai",
		Role:   public.StaffOps,
		Reason: "provision ops operator",
	})
	if err != nil {
		t.Fatalf("CreateStaffUser failed: %v", err)
	}
	if txAud.withScopeCalls != 0 || len(txAud.txRecords) != 1 || txAud.txRecords[0].Action != shared.AuditStaffUserCreate {
		t.Fatalf("expected 1 same-tx audit record and 0 scope calls, got scope=%d tx=%+v", txAud.withScopeCalls, txAud.txRecords)
	}

	// 2. Ops write (DecideWaitlistEntry) also commits audit record inside the same GlobalTx.
	if _, decideErr := svc.DecideWaitlistEntry(staffCtx, public.DecideWaitlistInput{
		EntryID:  entryID,
		StaffID:  superID,
		Approved: true,
		Reason:   "approved waitlist applicant",
	}); decideErr != nil {
		t.Fatalf("DecideWaitlistEntry failed: %v", decideErr)
	}
	if txAud.withScopeCalls != 0 || len(txAud.txRecords) != 2 || txAud.txRecords[1].Action != shared.AuditStaffWaitlistApprove {
		t.Fatalf("expected 2 same-tx audit records, got scope=%d tx=%+v", txAud.withScopeCalls, txAud.txRecords)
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
	if len(txAud.txRecords) != 2 || len(txAud.failRecords) != 1 || txAud.failRecords[0].Action != shared.AuditStaffUserCreate {
		t.Fatalf("expected failure best-effort audit without tx record, got tx=%d fail=%+v", len(txAud.txRecords), txAud.failRecords)
	}

	// 4. When same-tx audit persistence fails, the whole transaction error propagates.
	txAud.failTxErr = errors.New("audit insert failed")
	if _, revErr := svc.RevokeStaffSessions(staffCtx, created.ID, "audit failure rollback check"); !errors.Is(revErr, txAud.failTxErr) {
		t.Fatalf("expected audit failure error %v, got %v", txAud.failTxErr, revErr)
	}
	if len(txAud.failRecords) != 1 {
		t.Fatalf("audit persistence failure must not trigger duplicate failure best-effort record, got %d", len(txAud.failRecords))
	}
}
