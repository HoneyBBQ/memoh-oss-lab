package team_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/redis"
)

type fakeTeamUsers struct {
	ports.UserRepository
	users map[public.UserID]public.User
}

type fakeTeamRepo struct {
	ports.TeamRepository
	teams       map[public.TeamID]public.Team
	members     map[public.TeamID][]public.TeamMember
	lastMembers ports.ListTeamMembersFilter
}

type fakeInvRepo struct {
	ports.InvitationRepository
	items   []public.TeamInvitation
	digests map[uuid.UUID][]byte
}

type fakeLimiter struct{}

type fakeDefaultMailer struct {
	prepared []notif.DefaultEmailMessage
	enqueued []notif.DefaultEmailMessage
}

func (f *fakeTeamUsers) GetUserByID(_ context.Context, _ db.GlobalReader, id public.UserID) (public.User, error) {
	u, ok := f.users[id]
	if !ok {
		return public.User{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "not found")
	}
	return u, nil
}

func (f *fakeTeamUsers) LockCustomer(ctx context.Context, _ db.GlobalExec, id public.UserID) (public.User, error) {
	return f.GetUserByID(ctx, nil, id)
}

func (f *fakeTeamUsers) GetUserByNormalizedEmail(_ context.Context, _ db.GlobalReader, email string) (public.User, error) {
	for _, u := range f.users {
		if u.EmailNormalized == email {
			return u, nil
		}
	}
	return public.User{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "not found")
}

func (f *fakeTeamUsers) InsertAuthSecurityEvent(_ context.Context, _ db.GlobalExec, _ ports.AuthSecurityEvent) error {
	return nil
}

func (f *fakeTeamRepo) LockTeamOwner(context.Context, db.GlobalExec, public.UserID) error { return nil }

func (f *fakeTeamRepo) LockTeamLifecycle(context.Context, db.GlobalExec, public.TeamID) error {
	return nil
}

func (f *fakeTeamRepo) SetActorID(context.Context, db.GlobalTx, public.UserID) error { return nil }

func (f *fakeTeamRepo) InsertTeam(_ context.Context, _ db.Tx, t public.Team) (public.Team, error) {
	if f.teams == nil {
		f.teams = make(map[public.TeamID]public.Team)
	}
	f.teams[t.ID] = t
	return t, nil
}

func (f *fakeTeamRepo) InsertTeamMember(_ context.Context, _ db.Tx, m public.TeamMember) (public.TeamMember, error) {
	if f.members == nil {
		f.members = make(map[public.TeamID][]public.TeamMember)
	}
	f.members[m.TeamID] = append(f.members[m.TeamID], m)
	return m, nil
}

func (f *fakeTeamRepo) GetTeamByID(_ context.Context, _ db.Reader, id public.TeamID) (public.Team, error) {
	t, ok := f.teams[id]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "not found")
	}
	return t, nil
}

func (f *fakeTeamRepo) GetTeamForUpdate(ctx context.Context, tx db.Tx, id public.TeamID) (public.Team, error) {
	return f.GetTeamByID(ctx, tx, id)
}

func (f *fakeTeamRepo) GetTeamMember(_ context.Context, _ db.Reader, teamID public.TeamID, userID public.UserID) (public.TeamMember, error) {
	for _, m := range f.members[teamID] {
		if m.UserID == userID {
			return m, nil
		}
	}
	return public.TeamMember{}, apperr.New(apperr.KindNotFound, public.CodeMemberNotFound, "not found")
}

func (f *fakeTeamRepo) ListTeamMembers(_ context.Context, _ db.Reader, teamID public.TeamID) ([]public.TeamMember, error) {
	return append([]public.TeamMember(nil), f.members[teamID]...), nil
}

func (f *fakeTeamRepo) ListTeamMembersPaginated(_ context.Context, _ db.Reader, filter ports.ListTeamMembersFilter) ([]public.TeamMember, error) {
	f.lastMembers = filter
	var out []public.TeamMember
	for _, m := range f.members[filter.TeamID] {
		if filter.CursorTs != nil && !m.JoinedAt.After(*filter.CursorTs) && (!m.JoinedAt.Equal(*filter.CursorTs) || m.UserID.UUID().String() <= filter.CursorUserID.String()) {
			continue
		}
		out = append(out, m)
		if int32(len(out)) >= filter.Limit {
			break
		}
	}
	return out, nil
}

func (f *fakeTeamRepo) UpdateTeamStatus(_ context.Context, _ db.Tx, id public.TeamID, status public.TeamStatus, deleteAfter *time.Time, at time.Time) (public.Team, error) {
	t := f.teams[id]
	t.Status = status
	t.DeleteAfter = deleteAfter
	t.UpdatedAt = at
	f.teams[id] = t
	return t, nil
}

func (f *fakeTeamRepo) UpdateTeamMemberRole(_ context.Context, _ db.Tx, teamID public.TeamID, userID public.UserID, role public.Role) (public.TeamMember, error) {
	for i, m := range f.members[teamID] {
		if m.UserID == userID {
			f.members[teamID][i].Role = role
			return f.members[teamID][i], nil
		}
	}
	return public.TeamMember{}, apperr.New(apperr.KindNotFound, public.CodeMemberNotFound, "not found")
}

func (f *fakeTeamRepo) ListTeamsByIDs(_ context.Context, _ db.GlobalReader, ids []public.TeamID) ([]public.Team, error) {
	var out []public.Team
	for _, id := range ids {
		if t, ok := f.teams[id]; ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func (f *fakeTeamRepo) ListUserMemberships(_ context.Context, _ db.GlobalTx, userID public.UserID, statuses []string) ([]public.Membership, error) {
	var out []public.Membership
	for tid, members := range f.members {
		t := f.teams[tid]
		if len(statuses) > 0 && !slices.Contains(statuses, string(t.Status)) {
			continue
		}
		for _, m := range members {
			if m.UserID == userID {
				out = append(out, public.Membership{Team: t, Member: m})
			}
		}
	}
	return out, nil
}

func (f *fakeTeamRepo) ListOwnedActiveTeamIDsInTx(_ context.Context, _ db.Reader, userID public.UserID, ownerRoles []string) ([]public.TeamID, error) {
	var out []public.TeamID
	for tid, members := range f.members {
		t := f.teams[tid]
		if t.Status == public.TeamDeleted {
			continue
		}
		for _, m := range members {
			if m.UserID == userID && slices.Contains(ownerRoles, string(m.Role)) {
				out = append(out, tid)
			}
		}
	}
	return out, nil
}

func (f *fakeInvRepo) HasActivePendingTeamInvitation(_ context.Context, _ db.Reader, teamID public.TeamID, normalizedEmail string, now time.Time) (bool, error) {
	for _, inv := range f.items {
		if inv.TeamID == teamID && strings.EqualFold(inv.EmailNormalized, normalizedEmail) && inv.Status == public.InvitationPending && inv.ExpiresAt.After(now) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeInvRepo) InsertTeamInvitation(_ context.Context, _ db.Tx, inv public.TeamInvitation, digest []byte) (public.TeamInvitation, error) {
	if f.digests == nil {
		f.digests = make(map[uuid.UUID][]byte)
	}
	f.items = append(f.items, inv)
	f.digests[inv.ID] = append([]byte(nil), digest...)
	return inv, nil
}

func (f *fakeInvRepo) GetTeamInvitationByIDForUpdate(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error) {
	for _, inv := range f.items {
		if inv.TeamID == teamID && inv.ID == id {
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, "not found")
}

func (f *fakeInvRepo) RotatePendingTeamInvitation(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID, newDigest []byte, newExpiresAt time.Time) (public.TeamInvitation, error) {
	for i, inv := range f.items {
		if inv.TeamID == teamID && inv.ID == id && inv.Status == public.InvitationPending {
			inv.ExpiresAt = newExpiresAt
			f.items[i] = inv
			f.digests[id] = append([]byte(nil), newDigest...)
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, "not found")
}

func (f *fakeInvRepo) RevokeTeamInvitation(_ context.Context, _ db.Tx, teamID public.TeamID, id uuid.UUID) (public.TeamInvitation, error) {
	for i, inv := range f.items {
		if inv.TeamID == teamID && inv.ID == id && inv.Status == public.InvitationPending {
			inv.Status = public.InvitationRevoked
			f.items[i] = inv
			return inv, nil
		}
	}
	return public.TeamInvitation{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, "not found")
}

func (f *fakeInvRepo) ListTeamInvitations(_ context.Context, _ db.Reader, filter ports.ListTeamInvitationsFilter) ([]public.TeamInvitation, error) {
	var out []public.TeamInvitation
	for _, inv := range f.items {
		if inv.TeamID == filter.TeamID {
			out = append(out, inv)
		}
	}
	if int32(len(out)) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

func (fakeLimiter) Allow(context.Context, string, int64, time.Duration) (redis.RateLimitResult, error) {
	return redis.RateLimitResult{Allowed: true, Remaining: 10}, nil
}

func (m *fakeDefaultMailer) EnqueueDefault(_ context.Context, msg notif.DefaultEmailMessage) error {
	m.enqueued = append(m.enqueued, msg)
	return nil
}

func (m *fakeDefaultMailer) PrepareDefault(_ context.Context, msg notif.DefaultEmailMessage) (jobs.BatchItem, error) {
	m.prepared = append(m.prepared, msg)
	return jobs.BatchItem{}, nil
}

func TestSingleTxSPIMiddlewareAndPATScopeEnforcementAndPagination(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	ownerID := public.NewUserID()
	memberID := public.NewUserID()

	users := &fakeTeamUsers{users: map[public.UserID]public.User{
		ownerID:  {ID: ownerID, Email: "owner@example.com", EmailNormalized: "owner@example.com", DisplayName: "Owner", Status: public.UserActive, Locale: "en-US"},
		memberID: {ID: memberID, Email: "member@example.com", EmailNormalized: "member@example.com", DisplayName: "Member", Status: public.UserActive, Locale: "en-US"},
	}}
	teams := &fakeTeamRepo{}
	invs := &fakeInvRepo{}
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	sysReader := &dbtest.FakeSystemReadRunner{}
	pub := &eventstest.FakePublisher{}
	enq := jobstest.NewFakeEnqueuer(jobs.NewRegistry())

	// Verify SPI CreateTeam/TransferOwnership/DeleteTeam receive active tx ScopedReader/Reader
	// and pre-fetched owned team IDs in the SAME transaction without nested tx errors.
	var (
		createScopeSeen    bool
		createOwnedTeamIDs []public.TeamID
		transferScopeSeen  bool
		transferToOwnerIDs []public.TeamID
		deleteReaderSeen   bool
	)
	mw := iamspi.TeamAdmissionMiddlewares{
		CreateTeam: []iamspi.CreateTeamMiddleware{
			func(ctx context.Context, scope db.ScopedReader, _ public.UserID, ownedTeamIDs []public.TeamID, next func(context.Context) error) error {
				createScopeSeen = scope != nil
				createOwnedTeamIDs = ownedTeamIDs
				return next(ctx)
			},
		},
		TransferOwnership: []iamspi.TransferOwnershipMiddleware{
			func(ctx context.Context, scope db.ScopedReader, _ public.TeamID, _, _ public.UserID, toOwnerTeamIDs []public.TeamID, next func(context.Context) error) error {
				transferScopeSeen = scope != nil
				transferToOwnerIDs = toOwnerTeamIDs
				return next(ctx)
			},
		},
		DeleteTeam: []iamspi.DeleteTeamMiddleware{
			func(ctx context.Context, r db.Reader, _ public.TeamID, _ public.UserID, next func(context.Context) error) error {
				deleteReaderSeen = r != nil
				return next(ctx)
			},
		},
	}

	clock := shared.NewClock(func() time.Time { return now })
	policy := shared.NewPolicy(nil, public.EnvLive)
	settings := shared.CustomerSettings{TeamDeletionGrace: 7 * 24 * time.Hour}
	security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(fakeLimiter{}, nil, shared.RateLimitSettings{Invite: 10})
	sessions := shared.NewSessionHelper(globalTx, ports.Repositories{Users: users, Teams: teams}, security, nil, rates, clock, settings)

	svc := team.New(team.Deps{
		Tx:           tx,
		SystemReader: sysReader,
		Users:        users,
		Teams:        teams,
		Invitations:  invs,
		Events:       pub,
		Jobs:         enq,
		Flags:        flags.NewStore(nil),
		DefaultMail:  &fakeDefaultMailer{},
		Middlewares:  mw,
		Sessions:     sessions,
		Security:     security,
		Rates:        rates,
		Policy:       policy,
		Clock:        clock,
		Settings:     settings,
	})

	created, err := svc.CreateTeam(t.Context(), public.CreateTeamInput{
		OwnerID:     ownerID,
		Slug:        "alpha-team",
		DisplayName: "Alpha Team",
	})
	if err != nil {
		t.Fatalf("CreateTeam failed: %v", err)
	}
	if !createScopeSeen {
		t.Fatal("expected SPI CreateTeamMiddleware to receive active tx db.ScopedReader")
	}
	if len(createOwnedTeamIDs) != 0 {
		t.Fatalf("expected 0 pre-existing owned teams on first CreateTeam, got %v", createOwnedTeamIDs)
	}

	// Add second member directly to test pagination and transfer.
	teams.members[created.Team.ID] = append(teams.members[created.Team.ID], public.TeamMember{
		TeamID:   created.Team.ID,
		UserID:   memberID,
		Role:     public.RoleAdmin,
		JoinedAt: now.Add(time.Minute),
	})

	// P0-12: Machine PAT held by OWNER without PermInvitationManage must be rejected on CreateInvitation!
	patCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialPAT,
		ActorID:        ownerID.UUID(),
		TeamID:         created.Team.ID.UUID(),
		Permissions:    []authctx.Permission{public.PermTeamRead},
	})
	_, err = svc.CreateInvitation(patCtx, public.CreateInvitationInput{
		TeamID:  created.Team.ID,
		ActorID: ownerID,
		Email:   "newbie@example.com",
		Role:    public.RoleMember,
	})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindPermissionDenied {
		t.Fatalf("P0-12: expected PAT without PermInvitationManage to be denied, got %v", err)
	}

	// Pagination on ListTeamMembers (limit=1 returns page 1 + cursor, page 2 returns remaining item).
	page1, err := svc.ListTeamMembers(t.Context(), public.ListTeamMembersInput{
		TeamID:  created.Team.ID,
		ActorID: ownerID,
		Limit:   1,
	})
	if err != nil || len(page1.Items) != 1 || page1.NextPageToken == "" {
		t.Fatalf("ListTeamMembers page1 = (%d items, token=%q, err=%v)", len(page1.Items), page1.NextPageToken, err)
	}
	page2, err := svc.ListTeamMembers(t.Context(), public.ListTeamMembersInput{
		TeamID:    created.Team.ID,
		ActorID:   ownerID,
		Limit:     1,
		PageToken: page1.NextPageToken,
	})
	if err != nil || len(page2.Items) != 1 || page2.NextPageToken != "" {
		t.Fatalf("ListTeamMembers page2 = (%d items, token=%q, err=%v)", len(page2.Items), page2.NextPageToken, err)
	}
	// Invalid cursor returns KindInvalidInput.
	_, err = svc.ListTeamMembers(t.Context(), public.ListTeamMembersInput{
		TeamID:    created.Team.ID,
		ActorID:   ownerID,
		PageToken: "not-a-valid-cursor",
	})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput {
		t.Fatalf("expected invalid page_token to return KindInvalidInput, got %v", err)
	}

	// Batch TeamReader ListTeamsByIDsGlobal.
	batch, err := svc.ListTeamsByIDsGlobal(t.Context(), []public.TeamID{created.Team.ID, created.Team.ID})
	if err != nil || len(batch) != 1 || batch[created.Team.ID].Slug != "alpha-team" {
		t.Fatalf("ListTeamsByIDsGlobal = (%+v, %v)", batch, err)
	}

	// DEV-02: Authenticated customer session with empty SessionID must ALWAYS fail closed on step-up actions.
	emptySessCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialSession,
		ActorID:        ownerID.UUID(),
		TeamID:         created.Team.ID.UUID(),
		SessionID:      "",
		Permissions:    public.PermissionsForRole(public.RoleOwner),
	})
	if _, emptyErr := svc.TransferOwnership(emptySessCtx, public.TeamMemberInput{
		TeamID:  created.Team.ID,
		ActorID: ownerID,
		UserID:  memberID,
	}); !hasTeamErrCode(emptyErr, public.CodeTeamForbidden) {
		t.Fatalf("DEV-02: expected TransferOwnership with empty SessionID to fail closed with %s, got %v", public.CodeTeamForbidden, emptyErr)
	}
	if _, emptyErr := svc.ScheduleTeamDeletion(emptySessCtx, public.TeamActor{
		TeamID:  created.Team.ID,
		ActorID: ownerID,
	}); !hasTeamErrCode(emptyErr, public.CodeTeamForbidden) {
		t.Fatalf("DEV-02: expected ScheduleTeamDeletion with empty SessionID to fail closed with %s, got %v", public.CodeTeamForbidden, emptyErr)
	}

	// TransferOwnership + ScheduleTeamDeletion verify single-tx ScopedReader/Reader injection.
	if _, transferErr := svc.TransferOwnership(t.Context(), public.TeamMemberInput{
		TeamID:  created.Team.ID,
		ActorID: ownerID,
		UserID:  memberID,
	}); transferErr != nil {
		t.Fatalf("TransferOwnership failed: %v", transferErr)
	}
	if !transferScopeSeen || len(transferToOwnerIDs) != 0 {
		t.Fatalf("expected SPI TransferOwnershipMiddleware to receive active tx db.ScopedReader and 0 owned teams, got seen=%v ids=%v", transferScopeSeen, transferToOwnerIDs)
	}
	if _, delErr := svc.ScheduleTeamDeletion(t.Context(), public.TeamActor{TeamID: created.Team.ID, ActorID: memberID}); delErr != nil {
		t.Fatalf("ScheduleTeamDeletion failed: %v", delErr)
	}
	if !deleteReaderSeen {
		t.Fatal("expected SPI DeleteTeamMiddleware to receive active tx db.Reader")
	}

	// ListMyTeams status filter honors PENDING_DELETION for owner.
	pending, err := svc.ListMyTeams(t.Context(), memberID, []public.TeamStatus{public.TeamPendingDeletion})
	if err != nil || len(pending) != 1 || pending[0].Team.Status != public.TeamPendingDeletion {
		t.Fatalf("ListMyTeams(PENDING_DELETION) = (%+v, %v)", pending, err)
	}

	// Second CreateTeam for memberID passes the already-owned PENDING_DELETION team ID into CreateTeamMiddleware.
	if _, err := svc.CreateTeam(t.Context(), public.CreateTeamInput{
		OwnerID:     memberID,
		Slug:        "beta-team",
		DisplayName: "Beta Team",
	}); err != nil {
		t.Fatalf("second CreateTeam failed: %v", err)
	}
	if len(createOwnedTeamIDs) != 1 || createOwnedTeamIDs[0] != created.Team.ID {
		t.Fatalf("expected CreateTeamMiddleware to receive pre-fetched ownedTeamIDs=[%s], got %v", created.Team.ID, createOwnedTeamIDs)
	}
}

func hasTeamErrCode(err error, code string) bool {
	ae, ok := errors.AsType[*apperr.Error](err)
	return ok && ae.Code == code
}

func TestInvitationDedupResendGetCurrentTeamRoleAndNegativeLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	curTime := now
	ownerID := public.NewUserID()
	users := &fakeTeamUsers{users: map[public.UserID]public.User{
		ownerID: {ID: ownerID, Email: "owner@example.com", EmailNormalized: "owner@example.com", DisplayName: "Owner", Status: public.UserActive, Locale: "en-US"},
	}}
	teams := &fakeTeamRepo{}
	invs := &fakeInvRepo{}
	mailer := &fakeDefaultMailer{}
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return curTime })
	policy := shared.NewPolicy(nil, public.EnvLive)
	settings := shared.CustomerSettings{InvitationTTL: 24 * time.Hour}
	security := shared.NewSecurityRecorder(users, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(fakeLimiter{}, nil, shared.RateLimitSettings{Invite: 20})
	sessions := shared.NewSessionHelper(globalTx, ports.Repositories{Users: users, Teams: teams}, security, nil, rates, clock, settings)

	svc := team.New(team.Deps{
		Tx: tx, Users: users, Teams: teams, Invitations: invs, Events: pub, DefaultMail: mailer,
		Sessions: sessions, Security: security, Rates: rates, Policy: policy, Clock: clock, Settings: settings,
	})

	created, err := svc.CreateTeam(t.Context(), public.CreateTeamInput{OwnerID: ownerID, Slug: "gamma", DisplayName: "Gamma"})
	if err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}
	teamID := created.Team.ID

	// 1. GetCurrentTeam resolves caller's role for session/PAT and empty role for Team API key.
	ownerCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane: authctx.PlaneCustomer, CredentialKind: authctx.CredentialSession,
		ActorID: ownerID.UUID(), TeamID: teamID.UUID(), Permissions: public.PermissionsForRole(public.RoleOwner),
	})
	gotTeam, gotRole, err := svc.GetCurrentTeam(ownerCtx, teamID)
	if err != nil || gotTeam.ID != teamID || gotRole != public.RoleOwner {
		t.Fatalf("GetCurrentTeam(session) = (%+v, %q, %v), want OWNER", gotTeam, gotRole, err)
	}
	apiKeyCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane: authctx.PlaneMachine, CredentialKind: authctx.CredentialTeamAPIKey,
		TeamID: teamID.UUID(), Permissions: []authctx.Permission{public.PermTeamRead},
	})
	_, apiKeyRole, err := svc.GetCurrentTeam(apiKeyCtx, teamID)
	if err != nil || apiKeyRole != "" {
		t.Fatalf("GetCurrentTeam(team_api_key) role = %q, err = %v; want empty role", apiKeyRole, err)
	}

	// 2. P1-6: Duplicate simultaneous PENDING invitation returns 409 Conflict (iam.invitation_already_pending).
	inv1, err := svc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID:  teamID,
		ActorID: ownerID,
		Email:   "Guest@Example.com",
		Role:    public.RoleMember,
	})
	if err != nil {
		t.Fatalf("first CreateInvitation failed: %v", err)
	}
	origDigest := append([]byte(nil), invs.digests[inv1.ID]...)
	_, dupErr := svc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID:  teamID,
		ActorID: ownerID,
		Email:   "guest@example.com",
		Role:    public.RoleAdmin,
	})
	if ae, ok := errors.AsType[*apperr.Error](dupErr); !ok || ae.Kind != apperr.KindConflict || ae.Code != public.CodeInvitationAlreadyPending {
		t.Fatalf("expected Conflict/%s on duplicate pending invite, got %v", public.CodeInvitationAlreadyPending, dupErr)
	}

	// 3. ResendInvitation rotates token digest, extends expiry, and uses a distinct dedup key.
	curTime = now.Add(2 * time.Hour)
	resent, err := svc.ResendInvitation(ownerCtx, public.ResendInvitationInput{
		TeamID:       teamID,
		ActorID:      ownerID,
		InvitationID: inv1.ID,
	})
	if err != nil {
		t.Fatalf("ResendInvitation failed: %v", err)
	}
	if resent.ID != inv1.ID || !resent.ExpiresAt.After(inv1.ExpiresAt) || bytes.Equal(origDigest, invs.digests[inv1.ID]) {
		t.Fatalf("ResendInvitation did not rotate token & extend expiry: before=%+v after=%+v", inv1, resent)
	}
	if len(mailer.enqueued) != 2 || mailer.enqueued[0].DedupKey == mailer.enqueued[1].DedupKey {
		t.Fatalf("expected distinct dedup keys for initial and resent invites, got %+v", mailer.enqueued)
	}

	// 4. Revoked invite rejects ResendInvitation (KindPrecondition) and allows creating a fresh invite for same email.
	if _, revErr := svc.RevokeInvitation(ownerCtx, public.RevokeInvitationInput{
		TeamID: teamID, ActorID: ownerID, InvitationID: inv1.ID,
	}); revErr != nil {
		t.Fatalf("RevokeInvitation failed: %v", revErr)
	}
	_, resendRevokedErr := svc.ResendInvitation(ownerCtx, public.ResendInvitationInput{
		TeamID: teamID, ActorID: ownerID, InvitationID: inv1.ID,
	})
	if ae, ok := errors.AsType[*apperr.Error](resendRevokedErr); !ok || ae.Kind != apperr.KindPrecondition || ae.Code != public.CodeInviteNotPending {
		t.Fatalf("expected Precondition/%s resending revoked invite, got %v", public.CodeInviteNotPending, resendRevokedErr)
	}
	if _, reinvErr := svc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID: teamID, ActorID: ownerID, Email: "guest@example.com", Role: public.RoleMember,
	}); reinvErr != nil {
		t.Fatalf("CreateInvitation after revoke failed: %v", reinvErr)
	}

	// 5. Negative limit returns 400 (KindInvalidInput / pagination.invalid_limit) on ListTeamMembers & ListInvitations.
	_, err = svc.ListTeamMembers(ownerCtx, public.ListTeamMembersInput{TeamID: teamID, ActorID: ownerID, Limit: -1})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidLimit {
		t.Fatalf("ListTeamMembers(-1) = %v, want InvalidInput/%s", err, pagination.CodeInvalidLimit)
	}
	_, err = svc.ListInvitations(ownerCtx, public.ListTeamInvitationsInput{TeamID: teamID, ActorID: ownerID, Limit: -5})
	if ae, ok := errors.AsType[*apperr.Error](err); !ok || ae.Kind != apperr.KindInvalidInput || ae.Code != pagination.CodeInvalidLimit {
		t.Fatalf("ListInvitations(-5) = %v, want InvalidInput/%s", err, pagination.CodeInvalidLimit)
	}
}
