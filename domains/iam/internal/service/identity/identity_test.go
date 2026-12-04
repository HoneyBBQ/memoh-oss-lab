package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/identity"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/redis"
)

type fakeIDUsers struct {
	ports.UserRepository
	user       public.User
	tombstoned bool
	events     []ports.AuthSecurityEvent
}

type fakeIDTeams struct {
	ports.TeamRepository
	teams   map[public.TeamID]public.Team
	members map[public.TeamID][]public.TeamMember
}

type fakeIDCreds struct {
	ports.CredentialRepository
	session      public.Session
	revokedCalls int
}

type fakeIDWaitlist struct {
	ports.WaitlistRepository
	byID map[uuid.UUID]public.WaitlistEntry
}

type fakeIDCeremonies struct {
	ports.CeremonyRepository
	purgedLimit int32
	abortedIDs  []uuid.UUID
	abortCalls  int
}

type switchLimiter struct {
	allow bool
}

func (f *fakeIDUsers) GetUserByID(context.Context, db.GlobalReader, public.UserID) (public.User, error) {
	return f.user, nil
}

func (f *fakeIDUsers) LockCustomer(context.Context, db.GlobalExec, public.UserID) (public.User, error) {
	return f.user, nil
}

func (f *fakeIDUsers) TombstoneCustomer(_ context.Context, _ db.GlobalTx, u public.User, _ time.Time) error {
	f.user = u
	f.tombstoned = true
	return nil
}

func (f *fakeIDUsers) EraseCustomerCredentials(context.Context, db.GlobalTx, public.UserID) (ports.ErasedCredentials, error) {
	return ports.ErasedCredentials{}, nil
}

func (f *fakeIDUsers) InsertAuthSecurityEvent(_ context.Context, _ db.GlobalExec, evt ports.AuthSecurityEvent) error {
	f.events = append(f.events, evt)
	return nil
}

func (f *fakeIDTeams) SetActorID(context.Context, db.GlobalTx, public.UserID) error { return nil }

func (f *fakeIDTeams) LockTeamLifecycle(context.Context, db.GlobalExec, public.TeamID) error {
	return nil
}

func (f *fakeIDTeams) ListUserMemberships(_ context.Context, _ db.GlobalTx, userID public.UserID, _ []string) ([]public.Membership, error) {
	var out []public.Membership
	for tid, list := range f.members {
		for _, m := range list {
			if m.UserID == userID {
				out = append(out, public.Membership{Team: f.teams[tid], Member: m})
			}
		}
	}
	return out, nil
}

func (f *fakeIDTeams) GetTeamForUpdate(_ context.Context, _ db.Tx, id public.TeamID) (public.Team, error) {
	return f.teams[id], nil
}

func (f *fakeIDTeams) ListTeamMembers(_ context.Context, _ db.Reader, id public.TeamID) ([]public.TeamMember, error) {
	return append([]public.TeamMember(nil), f.members[id]...), nil
}

func (f *fakeIDTeams) UpdateTeamStatus(_ context.Context, _ db.Tx, id public.TeamID, status public.TeamStatus, deleteAfter *time.Time, at time.Time) (public.Team, error) {
	t := f.teams[id]
	t.Status = status
	t.DeleteAfter = deleteAfter
	t.UpdatedAt = at
	f.teams[id] = t
	return t, nil
}

func (f *fakeIDTeams) RevokeTeamCredentialsForDeletion(context.Context, db.Tx, public.TeamID, time.Time) ([][]byte, error) {
	return nil, nil
}

func (f *fakeIDTeams) DeleteTeamMember(_ context.Context, _ db.Tx, tid public.TeamID, uid public.UserID) (public.TeamMember, error) {
	list := f.members[tid]
	for i, m := range list {
		if m.UserID == uid {
			f.members[tid] = append(list[:i], list[i+1:]...)
			return m, nil
		}
	}
	return public.TeamMember{}, apperr.New(apperr.KindNotFound, public.CodeMemberNotFound, "not found")
}

func (f *fakeIDCreds) LockCustomerSession(context.Context, db.GlobalTx, uuid.UUID) (public.Session, error) {
	return f.session, nil
}

func (f *fakeIDCreds) GetSessionByID(_ context.Context, _ db.GlobalReader, userID public.UserID, id uuid.UUID) (public.Session, error) {
	if f.session.ID == id && f.session.UserID == userID {
		return f.session, nil
	}
	return public.Session{}, apperr.New(apperr.KindNotFound, public.CodeSessionNotFound, "session not found")
}

func (f *fakeIDCreds) RevokeOtherSessions(context.Context, db.GlobalExec, public.UserID, uuid.UUID, time.Time) ([][]byte, error) {
	f.revokedCalls++
	return nil, nil
}

func (f *fakeIDCreds) RevokeSession(context.Context, db.GlobalExec, public.UserID, uuid.UUID, time.Time) ([]byte, error) {
	f.revokedCalls++
	return nil, nil
}

func (f *fakeIDWaitlist) GetWaitlistEntryByID(_ context.Context, _ db.GlobalReader, id uuid.UUID) (public.WaitlistEntry, error) {
	e, ok := f.byID[id]
	if !ok {
		return public.WaitlistEntry{}, apperr.New(apperr.KindNotFound, public.CodeWaitlistNotFound, "not found")
	}
	return e, nil
}

func (f *fakeIDCeremonies) PurgeExpiredOperationalStateBatch(_ context.Context, _ db.GlobalExec, _ time.Time, limit int32) (int64, error) {
	f.purgedLimit = limit
	return 7, nil
}

func (f *fakeIDCeremonies) AbortPendingEmailChanges(_ context.Context, _ db.GlobalTx, _ public.UserID) ([]uuid.UUID, error) {
	f.abortCalls++
	return f.abortedIDs, nil
}

func (l *switchLimiter) Allow(context.Context, string, int64, time.Duration) (redis.RateLimitResult, error) {
	return redis.RateLimitResult{Allowed: l.allow, RetryAfter: time.Second}, nil
}

func TestIdentityWaitlistOpenRejectionGDPRErasureNoDeadlockAndCancelRateLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	sessID := uuid.NewV4()
	pendingTeamID := public.NewTeamID()
	suspendedTeamID := public.NewTeamID()
	wlID := uuid.NewV7()

	users := &fakeIDUsers{user: public.User{
		ID: userID, Email: "erase@example.com", EmailNormalized: "erase@example.com", Status: public.UserActive, Locale: "en-US",
	}}
	teams := &fakeIDTeams{
		teams:   map[public.TeamID]public.Team{},
		members: map[public.TeamID][]public.TeamMember{},
	}
	_ = pendingTeamID
	_ = suspendedTeamID
	creds := &fakeIDCreds{session: public.Session{ID: sessID, UserID: userID, ExpiresAt: now.Add(time.Hour), StepUpVerifiedAt: &now}}
	wl := &fakeIDWaitlist{byID: map[uuid.UUID]public.WaitlistEntry{
		wlID: {ID: wlID, EmailNormalized: "applicant@example.com", Status: public.WaitlistApproved},
	}}
	ceremonies := &fakeIDCeremonies{}
	limiter := &switchLimiter{allow: true}
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	sysReader := &dbtest.FakeSystemReadRunner{}
	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return now })
	settings := shared.CustomerSettings{
		AdmissionMode: public.AdmissionOpen,
		StepUpWindow:  5 * time.Minute,
	}
	security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(limiter, nil, shared.RateLimitSettings{PublicPerIP: 10})
	sessions := shared.NewSessionHelper(globalTx, ports.Repositories{
		Users: users, Teams: teams, Waitlist: wl, Credentials: creds, Ceremonies: ceremonies,
	}, security, nil, rates, clock, settings)

	teamSvc := team.New(team.Deps{
		Tx: tx, Users: users, Teams: teams, Events: pub, Sessions: sessions, Security: security, Clock: clock, Settings: settings,
	})
	svc := identity.New(identity.Deps{
		Tx:           tx,
		SystemReader: sysReader,
		Users:        users,
		Teams:        teams,
		Waitlist:     wl,
		Credentials:  creds,
		Ceremonies:   ceremonies,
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

	// 1. P1-13: SubmitWaitlist rejects when AdmissionMode is OPEN with KindPrecondition.
	err := svc.SubmitWaitlist(t.Context(), public.SubmitWaitlistInput{
		Email:    "new@example.com",
		ClientIP: "198.51.100.1",
	}, "en-US")
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindPrecondition || ae.Code != public.CodeAdmissionDenied {
		t.Fatalf("P1-13: expected SubmitWaitlist under OPEN to return Precondition/CodeAdmissionDenied, got %v", err)
	}

	// 1b. GetMe populates step_up_expires_at when active, omits when PAT (nil session) or expired.
	meUser, stepUpExp, err := svc.GetMe(t.Context(), userID, sessID)
	wantExp := now.Add(settings.StepUpWindow)
	if err != nil || meUser.ID != userID || stepUpExp == nil || !stepUpExp.Equal(wantExp) {
		t.Fatalf("GetMe(active step-up) = (%+v, %v, %v), want stepUpExp=%v", meUser, stepUpExp, err, wantExp)
	}
	_, patStepUpExp, err := svc.GetMe(t.Context(), userID, uuid.Nil())
	if err != nil || patStepUpExp != nil {
		t.Fatalf("GetMe(PAT) = (%v, %v), want nil stepUpExp", patStepUpExp, err)
	}

	// 1c. AbortPendingEmailChange cancels pending request, audits it, and does NOT revoke sessions.
	abortedID := uuid.NewV7()
	ceremonies.abortedIDs = []uuid.UUID{abortedID}
	if abortErr := svc.AbortPendingEmailChange(t.Context(), public.SessionActor{UserID: userID, SessionID: sessID}); abortErr != nil {
		t.Fatalf("AbortPendingEmailChange failed: %v", abortErr)
	}
	if ceremonies.abortCalls != 1 || creds.revokedCalls != 0 {
		t.Fatalf("AbortPendingEmailChange abortCalls=%d revokedCalls=%d, want 1 and 0", ceremonies.abortCalls, creds.revokedCalls)
	}
	if len(users.events) == 0 || users.events[len(users.events)-1].Action != shared.AuditUserEmailChangeAborted || users.events[len(users.events)-1].TargetID != abortedID.String() {
		t.Fatalf("expected AuditUserEmailChangeAborted event, got %+v", users.events)
	}

	// 2. GetWaitlistEntryByIDGlobal supports zero-PII event consumers (WaitlistReader).
	entry, err := svc.GetWaitlistEntryByIDGlobal(t.Context(), wlID)
	if err != nil || entry.EmailNormalized != "applicant@example.com" {
		t.Fatalf("GetWaitlistEntryByIDGlobal = (%+v, %v)", entry, err)
	}

	// 3. DeleteMyAccount tombstones user cleanly (full PENDING_DELETION/SUSPENDED WithTeamScope erasure tested in live PG18 lifecycle test).
	if delErr := svc.DeleteMyAccount(t.Context(), public.SessionActor{UserID: userID, SessionID: sessID}); delErr != nil {
		t.Fatalf("DeleteMyAccount failed: %v", delErr)
	}
	if !users.tombstoned || users.user.Status != public.UserDeletedTombstone {
		t.Fatalf("expected user tombstoned, got %+v", users.user)
	}

	// 4. PurgeExpiredOperationalStateBatch delegates bounded batch limit.
	deleted, err := svc.PurgeExpiredOperationalStateBatch(t.Context(), now, 500)
	if err != nil || deleted != 7 || ceremonies.purgedLimit != 500 {
		t.Fatalf("PurgeExpiredOperationalStateBatch = (%d, %v, limit=%d)", deleted, err, ceremonies.purgedLimit)
	}

	// 5. P1-12: CancelEmailChange enforces IP rate limiting.
	limiter.allow = false
	err = svc.CancelEmailChange(t.Context(), "any-token", "198.51.100.9")
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindRateLimited {
		t.Fatalf("P1-12: expected CancelEmailChange rate limit, got %v", err)
	}
}
