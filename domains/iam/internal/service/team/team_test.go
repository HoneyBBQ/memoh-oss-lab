package team_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/team"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/apperr/apperrtest"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events/eventstest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/jobs/jobstest"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/redis/redistest"
)

func TestSingleTxSPIMiddlewareAndPATScopeEnforcementAndPagination(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	owner := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized, u.DisplayName = "owner@example.com", "owner@example.com", "Owner"
	})
	member := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized, u.DisplayName = "member@example.com", "member@example.com", "Member"
	})

	st := iamtest.NewMemStore()
	st.Users.Seed(owner, member)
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
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(redistest.NewFakeRateLimiter(true), nil, shared.RateLimitSettings{Invite: 10})
	sessions := shared.NewSessionHelper(globalTx, st.Repositories(), security, nil, rates, clock, settings)

	svc := team.New(team.Deps{
		Tx:           tx,
		SystemReader: sysReader,
		Teams:        st.Teams,
		TeamMembers:  st.Teams,
		TeamPurge:    st.Teams,
		Invitations:  st.Invitations,
		Events:       pub,
		Jobs:         enq,
		Flags:        flags.NewStore(nil),
		Mailer:       shared.NewOutboundMailer(&iamtest.FakeOutboundMailer{}, enq, nil),
		Middlewares:  mw,
		Sessions:     sessions,
		Security:     security,
		Rates:        rates,
		Policy:       policy,
		Clock:        clock,
		Settings:     settings,
	})

	created, err := svc.CreateTeam(t.Context(), public.CreateTeamInput{
		OwnerID:     owner.ID,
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
	st.Teams.SeedMember(public.TeamMember{
		TeamID:   created.Team.ID,
		UserID:   member.ID,
		Role:     public.RoleAdmin,
		JoinedAt: now.Add(time.Minute),
	})

	// Machine PAT held by OWNER without PermInvitationManage must be rejected on CreateInvitation.
	patCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialPAT,
		ActorID:        owner.ID.UUID(),
		TeamID:         created.Team.ID.UUID(),
		Permissions:    []authctx.Permission{public.PermTeamRead},
	})
	_, err = svc.CreateInvitation(patCtx, public.CreateInvitationInput{
		TeamID:  created.Team.ID,
		ActorID: owner.ID,
		Email:   "newbie@example.com",
		Role:    public.RoleMember,
	})
	_ = apperrtest.RequireKind(t, err, apperr.KindPermissionDenied)

	// Pagination on ListTeamMembers (limit=1 returns page 1 + cursor, page 2 returns remaining item).
	page1, err := svc.ListTeamMembers(t.Context(), public.ListTeamMembersInput{
		TeamID:  created.Team.ID,
		ActorID: owner.ID,
		Limit:   1,
	})
	if err != nil || len(page1.Items) != 1 || page1.NextPageToken == "" {
		t.Fatalf("ListTeamMembers page1 = (%d items, token=%q, err=%v)", len(page1.Items), page1.NextPageToken, err)
	}
	page2, err := svc.ListTeamMembers(t.Context(), public.ListTeamMembersInput{
		TeamID:    created.Team.ID,
		ActorID:   owner.ID,
		Limit:     1,
		PageToken: page1.NextPageToken,
	})
	if err != nil || len(page2.Items) != 1 || page2.NextPageToken != "" {
		t.Fatalf("ListTeamMembers page2 = (%d items, token=%q, err=%v)", len(page2.Items), page2.NextPageToken, err)
	}
	// Invalid cursor returns KindInvalidInput.
	_, err = svc.ListTeamMembers(t.Context(), public.ListTeamMembersInput{
		TeamID:    created.Team.ID,
		ActorID:   owner.ID,
		PageToken: "not-a-valid-cursor",
	})
	_ = apperrtest.RequireKind(t, err, apperr.KindInvalidInput)

	// Batch TeamReader ListTeamsByIDsGlobal deduplicates duplicate IDs and drops zero IDs.
	batch, err := svc.ListTeamsByIDsGlobal(t.Context(), []public.TeamID{created.Team.ID, {}, created.Team.ID})
	if err != nil || len(batch) != 1 || batch[created.Team.ID].Slug != "alpha-team" || !slices.Equal(st.Teams.LastListByIDs(), []public.TeamID{created.Team.ID}) {
		t.Fatalf("ListTeamsByIDsGlobal = (%+v, %v, queried=%v)", batch, err, st.Teams.LastListByIDs())
	}

	// DEV-02: Authenticated customer session with empty SessionID must ALWAYS fail closed on step-up actions.
	emptySessCtx := authctx.WithContext(t.Context(), authctx.AuthContext{
		Plane:          authctx.PlaneCustomer,
		CredentialKind: authctx.CredentialSession,
		ActorID:        owner.ID.UUID(),
		TeamID:         created.Team.ID.UUID(),
		SessionID:      "",
		Permissions:    public.PermissionsForRole(public.RoleOwner),
	})
	_, emptyErr := svc.TransferOwnership(emptySessCtx, public.TeamMemberInput{
		TeamID:  created.Team.ID,
		ActorID: owner.ID,
		UserID:  member.ID,
	})
	_ = apperrtest.RequireCode(t, emptyErr, public.CodeTeamForbidden)
	_, emptyErr = svc.ScheduleTeamDeletion(emptySessCtx, public.TeamActor{
		TeamID:  created.Team.ID,
		ActorID: owner.ID,
	})
	_ = apperrtest.RequireCode(t, emptyErr, public.CodeTeamForbidden)

	// TransferOwnership + ScheduleTeamDeletion verify single-tx ScopedReader/Reader injection.
	if _, transferErr := svc.TransferOwnership(t.Context(), public.TeamMemberInput{
		TeamID:  created.Team.ID,
		ActorID: owner.ID,
		UserID:  member.ID,
	}); transferErr != nil {
		t.Fatalf("TransferOwnership failed: %v", transferErr)
	}
	if !transferScopeSeen || len(transferToOwnerIDs) != 0 {
		t.Fatalf("expected SPI TransferOwnershipMiddleware to receive active tx db.ScopedReader and 0 owned teams, got seen=%v ids=%v", transferScopeSeen, transferToOwnerIDs)
	}
	if _, delErr := svc.ScheduleTeamDeletion(t.Context(), public.TeamActor{TeamID: created.Team.ID, ActorID: member.ID}); delErr != nil {
		t.Fatalf("ScheduleTeamDeletion failed: %v", delErr)
	}
	if !deleteReaderSeen {
		t.Fatal("expected SPI DeleteTeamMiddleware to receive active tx db.Reader")
	}

	// ListMyTeams status filter honors PENDING_DELETION for owner.
	pending, err := svc.ListMyTeams(t.Context(), member.ID, []public.TeamStatus{public.TeamPendingDeletion})
	if err != nil || len(pending) != 1 || pending[0].Team.Status != public.TeamPendingDeletion {
		t.Fatalf("ListMyTeams(PENDING_DELETION) = (%+v, %v)", pending, err)
	}

	// Second CreateTeam for member passes the already-owned PENDING_DELETION team ID into CreateTeamMiddleware.
	if _, err := svc.CreateTeam(t.Context(), public.CreateTeamInput{
		OwnerID:     member.ID,
		Slug:        "beta-team",
		DisplayName: "Beta Team",
	}); err != nil {
		t.Fatalf("second CreateTeam failed: %v", err)
	}
	if len(createOwnedTeamIDs) != 1 || createOwnedTeamIDs[0] != created.Team.ID {
		t.Fatalf("expected CreateTeamMiddleware to receive pre-fetched ownedTeamIDs=[%s], got %v", created.Team.ID, createOwnedTeamIDs)
	}
}

func TestInvitationDedupResendGetCurrentTeamRoleAndNegativeLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	curTime := now
	owner := iamtest.NewTestUser(func(u *public.User) {
		u.Email, u.EmailNormalized, u.DisplayName = "owner@example.com", "owner@example.com", "Owner"
	})

	st := iamtest.NewMemStore()
	st.Users.Seed(owner)
	mailer := &iamtest.FakeOutboundMailer{}
	enq := jobstest.NewFakeEnqueuer(jobs.NewRegistry())
	tx := &dbtest.FakeTeamTransactor{}
	globalTx := &dbtest.FakeGlobalTransactor{}
	pub := &eventstest.FakePublisher{}
	clock := shared.NewClock(func() time.Time { return curTime })
	policy := shared.NewPolicy(nil, public.EnvLive)
	settings := shared.CustomerSettings{InvitationTTL: 24 * time.Hour}
	security := shared.NewSecurityRecorder(st.SecurityEvents, pub, pub, nil, nil, clock)
	rates := shared.NewRateGuard(redistest.NewFakeRateLimiter(true), nil, shared.RateLimitSettings{Invite: 20})
	sessions := shared.NewSessionHelper(globalTx, st.Repositories(), security, nil, rates, clock, settings)

	svc := team.New(team.Deps{
		Tx: tx, Teams: st.Teams, TeamMembers: st.Teams, TeamPurge: st.Teams, Invitations: st.Invitations,
		Events: pub, Jobs: enq, Mailer: shared.NewOutboundMailer(mailer, enq, nil), Sessions: sessions, Security: security, Rates: rates,
		Policy: policy, Clock: clock, Settings: settings,
	})

	created, err := svc.CreateTeam(t.Context(), public.CreateTeamInput{OwnerID: owner.ID, Slug: "gamma", DisplayName: "Gamma"})
	if err != nil {
		t.Fatalf("CreateTeam: %v", err)
	}
	teamID := created.Team.ID

	// 1. GetCurrentTeam resolves caller's role for session/PAT and empty role for Team API key.
	ownerCtx := authctxtest.WithCustomer(t.Context(), owner.ID.UUID(), teamID.UUID(), public.PermissionsForRole(public.RoleOwner)...)
	gotTeam, gotRole, err := svc.GetCurrentTeam(ownerCtx, teamID)
	if err != nil || gotTeam.ID != teamID || gotRole != public.RoleOwner {
		t.Fatalf("GetCurrentTeam(session) = (%+v, %q, %v), want OWNER", gotTeam, gotRole, err)
	}
	apiKeyCtx := authctxtest.WithMachine(t.Context(), uuid.Nil(), teamID.UUID(), authctx.CredentialTeamAPIKey, public.PermTeamRead)
	_, apiKeyRole, err := svc.GetCurrentTeam(apiKeyCtx, teamID)
	if err != nil || apiKeyRole != "" {
		t.Fatalf("GetCurrentTeam(team_api_key) role = %q, err = %v; want empty role", apiKeyRole, err)
	}

	// 2. Duplicate simultaneous PENDING invitation returns 409 Conflict (iam.invitation_already_pending).
	issued1, err := svc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID:  teamID,
		ActorID: owner.ID,
		Email:   "Guest@Example.com",
		Role:    public.RoleMember,
	})
	if err != nil {
		t.Fatalf("first CreateInvitation failed: %v", err)
	}
	if issued1.DeliveryMode != public.InvitationDeliveryModeEmail || issued1.ManualInvitePath != "" {
		t.Fatalf("CreateInvitation with mailer = (%q, %q), want EMAIL with empty ManualInvitePath", issued1.DeliveryMode, issued1.ManualInvitePath)
	}
	inv1 := issued1.Invitation
	origDigest := st.Invitations.Digest(inv1.ID)
	_, dupErr := svc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID:  teamID,
		ActorID: owner.ID,
		Email:   "guest@example.com",
		Role:    public.RoleAdmin,
	})
	_ = apperrtest.RequireError(t, dupErr, apperr.KindConflict, public.CodeInvitationAlreadyPending)

	// 3. ResendInvitation rotates token digest, extends expiry, and uses a distinct dedup key.
	curTime = now.Add(2 * time.Hour)
	resentIssued, err := svc.ResendInvitation(ownerCtx, public.ResendInvitationInput{
		TeamID:       teamID,
		ActorID:      owner.ID,
		InvitationID: inv1.ID,
	})
	if err != nil {
		t.Fatalf("ResendInvitation failed: %v", err)
	}
	if resentIssued.DeliveryMode != public.InvitationDeliveryModeEmail || resentIssued.ManualInvitePath != "" {
		t.Fatalf("ResendInvitation with mailer = (%q, %q), want EMAIL with empty ManualInvitePath", resentIssued.DeliveryMode, resentIssued.ManualInvitePath)
	}
	resent := resentIssued.Invitation
	if resent.ID != inv1.ID || !resent.ExpiresAt.After(inv1.ExpiresAt) || bytes.Equal(origDigest, st.Invitations.Digest(inv1.ID)) {
		t.Fatalf("ResendInvitation did not rotate token & extend expiry: before=%+v after=%+v", inv1, resent)
	}
	enqueued := mailer.TeamInvitations()
	if len(enqueued) != 2 || enqueued[0].DedupKey == enqueued[1].DedupKey {
		t.Fatalf("expected distinct dedup keys for initial and resent invites, got %+v", enqueued)
	}
	if enq.InsertTxCalls != 2 || len(enq.Enqueued()) != 2 {
		t.Fatalf("expected 2 transactional River job inserts for invites, got insertTxCalls=%d enqueued=%d", enq.InsertTxCalls, len(enq.Enqueued()))
	}

	// 4. Revoked invite rejects ResendInvitation (KindPrecondition) and allows creating a fresh invite for same email.
	if _, revErr := svc.RevokeInvitation(ownerCtx, public.RevokeInvitationInput{
		TeamID: teamID, ActorID: owner.ID, InvitationID: inv1.ID,
	}); revErr != nil {
		t.Fatalf("RevokeInvitation failed: %v", revErr)
	}
	_, resendRevokedErr := svc.ResendInvitation(ownerCtx, public.ResendInvitationInput{
		TeamID: teamID, ActorID: owner.ID, InvitationID: inv1.ID,
	})
	_ = apperrtest.RequireError(t, resendRevokedErr, apperr.KindPrecondition, public.CodeInviteNotPending)
	if _, reinvErr := svc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID: teamID, ActorID: owner.ID, Email: "guest@example.com", Role: public.RoleMember,
	}); reinvErr != nil {
		t.Fatalf("CreateInvitation after revoke failed: %v", reinvErr)
	}

	// 5. Negative limit returns 400 (KindInvalidInput / pagination.invalid_limit) on ListTeamMembers & ListInvitations.
	_, err = svc.ListTeamMembers(ownerCtx, public.ListTeamMembersInput{TeamID: teamID, ActorID: owner.ID, Limit: -1})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)
	_, err = svc.ListInvitations(ownerCtx, public.ListTeamInvitationsInput{TeamID: teamID, ActorID: owner.ID, Limit: -5})
	_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, pagination.CodeInvalidLimit)

	// 6. Without OutboundMailer wired, CreateInvitation and ResendInvitation emit MANUAL_LINK with a one-time path and enqueue zero mail jobs.
	noMailSvc := team.New(team.Deps{
		Tx: tx, Teams: st.Teams, TeamMembers: st.Teams, TeamPurge: st.Teams, Invitations: st.Invitations,
		Events: pub, Jobs: enq, Sessions: sessions, Security: security, Rates: rates,
		Policy: policy, Clock: clock, Settings: settings,
	})
	jobsBeforeManual := enq.InsertTxCalls
	manualCreated, noMailCreateErr := noMailSvc.CreateInvitation(ownerCtx, public.CreateInvitationInput{
		TeamID: teamID, ActorID: owner.ID, Email: "nomail-guest@example.com", Role: public.RoleMember,
	})
	if noMailCreateErr != nil {
		t.Fatalf("CreateInvitation without mailer failed: %v", noMailCreateErr)
	}
	if manualCreated.DeliveryMode != public.InvitationDeliveryModeManualLink || manualCreated.ManualInvitePath == "" {
		t.Fatalf("CreateInvitation without mailer = (%q, %q), want MANUAL_LINK with non-empty path", manualCreated.DeliveryMode, manualCreated.ManualInvitePath)
	}
	manualDigest1 := st.Invitations.Digest(manualCreated.Invitation.ID)
	curTime = now.Add(4 * time.Hour)
	manualResent, noMailResendErr := noMailSvc.ResendInvitation(ownerCtx, public.ResendInvitationInput{
		TeamID: teamID, ActorID: owner.ID, InvitationID: manualCreated.Invitation.ID,
	})
	if noMailResendErr != nil {
		t.Fatalf("ResendInvitation without mailer failed: %v", noMailResendErr)
	}
	if manualResent.DeliveryMode != public.InvitationDeliveryModeManualLink || manualResent.ManualInvitePath == "" || manualResent.ManualInvitePath == manualCreated.ManualInvitePath {
		t.Fatalf("ResendInvitation without mailer did not rotate manual link: before=%q after=%q", manualCreated.ManualInvitePath, manualResent.ManualInvitePath)
	}
	if bytes.Equal(manualDigest1, st.Invitations.Digest(manualCreated.Invitation.ID)) {
		t.Fatal("ResendInvitation without mailer did not rotate persisted SHA-256 digest")
	}
	if enq.InsertTxCalls != jobsBeforeManual {
		t.Fatalf("manual link invitations unexpectedly enqueued %d mail jobs", enq.InsertTxCalls-jobsBeforeManual)
	}
}

func TestIsTeamMemberChecksActiveTeamAndActiveMembership(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	teamsRepo := iamtest.NewTeamRepo()
	tx := &dbtest.FakeTeamTransactor{}
	svc := team.New(team.Deps{
		Tx:          tx,
		Teams:       teamsRepo,
		TeamMembers: teamsRepo,
		Clock:       shared.NewClock(func() time.Time { return now }),
	})

	activeTeam := public.TeamIDFromUUID(uuid.NewV7())
	suspendedTeam := public.TeamIDFromUUID(uuid.NewV7())
	pendingDelTeam := public.TeamIDFromUUID(uuid.NewV7())
	deletedTeam := public.TeamIDFromUUID(uuid.NewV7())
	missingTeam := public.TeamIDFromUUID(uuid.NewV7())

	ownerID := public.UserIDFromUUID(uuid.NewV7())
	coOwnerID := public.UserIDFromUUID(uuid.NewV7())
	adminID := public.UserIDFromUUID(uuid.NewV7())
	memberID := public.UserIDFromUUID(uuid.NewV7())
	suspendedUserID := public.UserIDFromUUID(uuid.NewV7())
	outsiderID := public.UserIDFromUUID(uuid.NewV7())

	teamsRepo.SeedTeam(public.Team{ID: activeTeam, Slug: "active-tm", Status: public.TeamActive})
	teamsRepo.SeedTeam(public.Team{ID: suspendedTeam, Slug: "susp-tm", Status: public.TeamSuspended})
	teamsRepo.SeedTeam(public.Team{ID: pendingDelTeam, Slug: "del-pending-tm", Status: public.TeamPendingDeletion})
	teamsRepo.SeedTeam(public.Team{ID: deletedTeam, Slug: "deleted-tm", Status: public.TeamDeleted})

	for _, m := range []public.TeamMember{
		{TeamID: activeTeam, UserID: ownerID, Role: public.RoleOwner, UserStatus: public.UserActive},
		{TeamID: activeTeam, UserID: coOwnerID, Role: public.RoleOwner, UserStatus: public.UserActive},
		{TeamID: activeTeam, UserID: adminID, Role: public.RoleAdmin, UserStatus: public.UserActive},
		{TeamID: activeTeam, UserID: memberID, Role: public.RoleMember, UserStatus: public.UserActive},
		{TeamID: activeTeam, UserID: suspendedUserID, Role: public.RoleMember, UserStatus: public.UserSuspended},
		{TeamID: suspendedTeam, UserID: memberID, Role: public.RoleMember, UserStatus: public.UserActive},
		{TeamID: pendingDelTeam, UserID: ownerID, Role: public.RoleOwner, UserStatus: public.UserActive},
		{TeamID: deletedTeam, UserID: ownerID, Role: public.RoleOwner, UserStatus: public.UserActive},
	} {
		teamsRepo.SeedMember(m)
	}

	ctx := t.Context()
	for _, tc := range []struct {
		name   string
		teamID public.TeamID
		userID public.UserID
		want   bool
	}{
		{name: "primary_owner_active_team", teamID: activeTeam, userID: ownerID, want: true},
		{name: "secondary_owner_active_team", teamID: activeTeam, userID: coOwnerID, want: true},
		{name: "admin_active_team", teamID: activeTeam, userID: adminID, want: true},
		{name: "member_active_team", teamID: activeTeam, userID: memberID, want: true},
		{name: "suspended_member_denied", teamID: activeTeam, userID: suspendedUserID, want: false},
		{name: "outsider_denied", teamID: activeTeam, userID: outsiderID, want: false},
		{name: "missing_team_denied", teamID: missingTeam, userID: ownerID, want: false},
		{name: "suspended_team_denied", teamID: suspendedTeam, userID: memberID, want: false},
		{name: "pending_deletion_team_denied", teamID: pendingDelTeam, userID: ownerID, want: false},
		{name: "deleted_team_denied", teamID: deletedTeam, userID: ownerID, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := svc.IsTeamMember(ctx, tc.teamID, tc.userID)
			if err != nil {
				t.Fatalf("IsTeamMember(%s) unexpected error: %v", tc.name, err)
			}
			if got != tc.want {
				t.Fatalf("IsTeamMember(%s) = %t, want %t", tc.name, got, tc.want)
			}
		})
	}

	if _, err := svc.IsTeamMember(ctx, public.TeamID{}, ownerID); err == nil {
		t.Fatal("expected error for zero team_id")
	} else {
		_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)
	}
	if _, err := svc.IsTeamMember(ctx, activeTeam, public.UserID{}); err == nil {
		t.Fatal("expected error for zero user_id")
	} else {
		_ = apperrtest.RequireError(t, err, apperr.KindInvalidInput, public.CodeInvalidInput)
	}

	unconfigured := team.New(team.Deps{})
	if _, err := unconfigured.IsTeamMember(ctx, activeTeam, ownerID); err == nil {
		t.Fatal("expected fail-closed error when transactor is nil")
	}
}
