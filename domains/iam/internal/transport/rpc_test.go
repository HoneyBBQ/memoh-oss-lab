package transport_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamauthzv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1/iamauthzv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type stubLoginIdentity struct {
	transport.AuthIdentityService
	login public.LoginResult
}

type stubIAMTransport struct {
	transport.AuthIdentityService
	transport.AuthFactorService
	transport.AuthFederationService
	transport.AccountIdentityService
	transport.AccountFactorService
	transport.AccountFederationService
	transport.TeamService
	transport.CredentialService
	transport.AdminAccountService
	transport.AdminAuthService
	transport.AdminStaffService
	transport.StaffAuthService
	transport.AdminTeamService
	transport.AuthzService

	users           []public.User
	teams           map[public.TeamID]public.Team
	staffUsers      []public.StaffUser
	stepUpExpiresAt *time.Time
	pendingChange   *public.PendingEmailChange
	abortedChange   bool
	resentInviteID  uuid.UUID
	declinedToken   string
	lastMyStatuses  []public.TeamStatus
	lastMembersIn   public.ListTeamMembersInput
	lastInvitesIn   public.ListTeamInvitationsInput
	lastTeamKeysIn  public.ListTeamAPIKeysInput
	lastPATsIn      public.ListPersonalAccessTokensInput
	lastListUsersIn ports.AdminListUsersInput
	lastGetUserIn   ports.AdminGetUserInput
	lastListTeamsIn ports.AdminListTeamsInput
	lastListStaffIn ports.AdminListStaffUsersInput
	lastCreateStaff ports.AdminCreateStaffUserInput
	lastStaffStatus struct {
		id     uuid.UUID
		status string
		reason string
	}
	lastStaffRole struct {
		id     uuid.UUID
		role   string
		reason string
	}
	lastRevokedStaff uuid.UUID
	breakGlassResult public.StaffLogin
	waitlistDecider  uuid.UUID
}

func (s *stubIAMTransport) CreateTeam(_ context.Context, in public.CreateTeamInput) (public.Membership, error) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	tm := public.Team{
		ID:          public.NewTeamID(),
		Slug:        in.Slug,
		DisplayName: in.DisplayName,
		CreatedBy:   in.OwnerID,
		Status:      public.TeamActive,
		CreatedAt:   now,
	}
	s.teams[tm.ID] = tm
	return public.Membership{
		Team: tm,
		Member: public.TeamMember{
			TeamID:   tm.ID,
			UserID:   in.OwnerID,
			Role:     public.RoleOwner,
			JoinedAt: now,
		},
	}, nil
}

func (s *stubIAMTransport) GetCurrentTeam(_ context.Context, teamID public.TeamID) (public.Team, public.Role, error) {
	tm, ok := s.teams[teamID]
	if !ok {
		return public.Team{}, "", apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return tm, public.RoleOwner, nil
}

func (s *stubIAMTransport) ListMyTeams(_ context.Context, actor public.UserID, statuses []public.TeamStatus) ([]public.Membership, error) {
	s.lastMyStatuses = statuses
	out := make([]public.Membership, 0, len(s.teams))
	for _, tm := range s.teams {
		out = append(out, public.Membership{
			Team:   tm,
			Member: public.TeamMember{TeamID: tm.ID, UserID: actor, Role: public.RoleOwner, JoinedAt: tm.CreatedAt},
		})
	}
	return out, nil
}

func (s *stubIAMTransport) UpdateTeam(_ context.Context, in public.UpdateTeamInput) (public.Team, error) {
	tm, ok := s.teams[in.TeamID]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	if in.DisplayName != nil {
		tm.DisplayName = *in.DisplayName
	}
	if in.Slug != nil {
		tm.Slug = *in.Slug
	}
	s.teams[in.TeamID] = tm
	return tm, nil
}

func (s *stubIAMTransport) ListTeamMembers(_ context.Context, in public.ListTeamMembersInput) (public.ListTeamMembersResult, error) {
	s.lastMembersIn = in
	return public.ListTeamMembersResult{
		Items: []public.TeamMember{{
			TeamID: in.TeamID, UserID: in.ActorID, Role: public.RoleOwner,
			JoinedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Email:    "ada@memoh.ai", DisplayName: "Ada Lovelace", UserStatus: public.UserActive,
		}},
		NextPageToken: "next-members",
	}, nil
}

func (s *stubIAMTransport) ResendInvitation(_ context.Context, in public.ResendInvitationInput) (public.TeamInvitation, error) {
	s.resentInviteID = in.InvitationID
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	return public.TeamInvitation{
		ID: in.InvitationID, TeamID: in.TeamID, EmailNormalized: "guest@example.com", Role: public.RoleMember,
		InvitedByUserID: in.ActorID, Status: public.InvitationPending,
		ExpiresAt: now.Add(7 * 24 * time.Hour), CreatedAt: now,
	}, nil
}

func (s *stubIAMTransport) ListInvitations(_ context.Context, in public.ListTeamInvitationsInput) (public.ListTeamInvitationsResult, error) {
	s.lastInvitesIn = in
	return public.ListTeamInvitationsResult{
		Items: []public.TeamInvitation{{
			ID: uuid.NewV7(), TeamID: in.TeamID, EmailNormalized: "guest@example.com", Role: public.RoleMember,
			InvitedByUserID: in.ActorID, Status: public.InvitationPending,
			ExpiresAt: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		}},
		NextPageToken: "next-invites",
	}, nil
}

func (s *stubIAMTransport) InspectInvitation(_ context.Context, in public.InspectInvitationInput) (public.InvitationPreview, error) {
	if in.Token == "bad" {
		return public.InvitationPreview{}, apperr.New(apperr.KindNotFound, public.CodeInviteNotFound, "invitation not found")
	}
	return public.InvitationPreview{
		TeamName:    "Ada Labs",
		TeamSlug:    "ada-labs",
		Role:        public.RoleMember,
		MaskedEmail: "b***@example.com",
		Status:      public.InvitationPending,
		ExpiresAt:   time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
	}, nil
}

func (s *stubIAMTransport) DeclineInvitation(_ context.Context, in public.RespondInvitationInput) error {
	s.declinedToken = in.Token
	return nil
}

func (s *stubIAMTransport) ListTeamAPIKeys(_ context.Context, in public.ListTeamAPIKeysInput) (public.ListTeamAPIKeysResult, error) {
	s.lastTeamKeysIn = in
	return public.ListTeamAPIKeysResult{
		Items: []public.TeamAPIKey{{
			ID: uuid.NewV7(), TeamID: in.TeamID, Name: "CI", KeyPrefix: "mc_tk_live_123", Environment: public.EnvLive,
			CreatedByUserID: in.ActorID, CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		}},
		NextPageToken: "next-keys",
	}, nil
}

func (s *stubIAMTransport) ListPersonalAccessTokens(_ context.Context, in public.ListPersonalAccessTokensInput) (public.ListPersonalAccessTokensResult, error) {
	s.lastPATsIn = in
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	return public.ListPersonalAccessTokensResult{
		Items: []public.PersonalAccessToken{{
			ID: uuid.NewV7(), UserID: in.UserID, Name: "CLI", TokenPrefix: "mc_pat_live_123", Environment: public.EnvLive,
			ExpiresAt: now.Add(24 * time.Hour), CreatedAt: now,
		}},
		NextPageToken: "next-pats",
	}, nil
}

func (s *stubIAMTransport) GetMe(_ context.Context, _ public.UserID, _ uuid.UUID) (public.User, *time.Time, error) {
	return s.users[0], s.stepUpExpiresAt, nil
}

func (s *stubIAMTransport) AbortPendingEmailChange(_ context.Context, _ public.SessionActor) error {
	s.abortedChange = true
	return nil
}

func (s *stubIAMTransport) GetPendingEmailChange(_ context.Context, _ public.UserID) (public.PendingEmailChange, bool, error) {
	if s.pendingChange == nil {
		return public.PendingEmailChange{}, false, nil
	}
	return *s.pendingChange, true, nil
}

func (s *stubIAMTransport) ListUsers(_ context.Context, in ports.AdminListUsersInput) (ports.AdminListUsersResult, error) {
	s.lastListUsersIn = in
	return ports.AdminListUsersResult{Users: s.users, NextCursor: "next-users"}, nil
}

func (s *stubIAMTransport) GetUser(_ context.Context, in ports.AdminGetUserInput) (public.User, error) {
	s.lastGetUserIn = in
	if len(s.users) > 0 {
		return s.users[0], nil
	}
	return public.User{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "user not found")
}

func (s *stubIAMTransport) ListTeams(_ context.Context, in ports.AdminListTeamsInput) (ports.AdminListTeamsResult, error) {
	s.lastListTeamsIn = in
	out := make([]public.Team, 0, len(s.teams))
	for _, tm := range s.teams {
		out = append(out, tm)
	}
	return ports.AdminListTeamsResult{Teams: out, NextCursor: "next-teams"}, nil
}

func (s *stubIAMTransport) GetTeam(_ context.Context, teamID public.TeamID, _ string) (public.Team, []public.TeamMember, error) {
	tm, ok := s.teams[teamID]
	if !ok {
		return public.Team{}, nil, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return tm, []public.TeamMember{{
		TeamID: teamID, UserID: tm.CreatedBy, Role: public.RoleOwner,
		Email: "alice@example.com", DisplayName: "Alice", UserStatus: public.UserActive,
	}}, nil
}

func (s *stubIAMTransport) SuspendTeam(_ context.Context, teamID public.TeamID, _ string) (public.Team, error) {
	tm := s.teams[teamID]
	tm.Status = public.TeamSuspended
	s.teams[teamID] = tm
	return tm, nil
}

func (s *stubIAMTransport) UnsuspendTeam(_ context.Context, teamID public.TeamID, _ string) (public.Team, error) {
	tm := s.teams[teamID]
	tm.Status = public.TeamActive
	s.teams[teamID] = tm
	return tm, nil
}

func (s *stubIAMTransport) SuspendUser(_ context.Context, userID public.UserID, _ string) (public.User, int32, error) {
	return public.User{ID: userID, Status: public.UserSuspended, CreatedAt: time.Now().UTC()}, 2, nil
}

func (s *stubIAMTransport) UnsuspendUser(_ context.Context, userID public.UserID, _ string) (public.User, error) {
	return public.User{ID: userID, Status: public.UserActive, CreatedAt: time.Now().UTC()}, nil
}

func (s *stubIAMTransport) RevokeUserSessions(_ context.Context, _ public.UserID, _ string) (int32, error) {
	return 3, nil
}

func (s *stubIAMTransport) ListWaitlistEntries(_ context.Context, _ public.ListWaitlistInput) (public.ListWaitlistResult, error) {
	now := time.Now().UTC()
	var decider *uuid.UUID
	if s.waitlistDecider != uuid.Nil() {
		decider = &s.waitlistDecider
	}
	return public.ListWaitlistResult{
		Items: []public.WaitlistEntry{{
			ID: uuid.NewV7(), EmailNormalized: "wait@example.com", Status: public.WaitlistApproved,
			DecidedByStaffID: decider, DecisionReason: "verified", CreatedAt: now, UpdatedAt: now,
		}},
	}, nil
}

func (s *stubIAMTransport) ListAuthSecurityEvents(_ context.Context, _ ports.AdminListAuthSecurityEventsInput) (ports.AdminListAuthSecurityEventsResult, error) {
	id := uuid.NewV7()
	teamUUID := uuid.NewV7()
	return ports.AdminListAuthSecurityEventsResult{
		Events: []ports.AuthSecurityEvent{{
			ID: id, OccurredAt: time.Now().UTC(), ActorType: "STAFF", ActorID: &id,
			ImpersonatorStaffID: &id, ContextTeamID: &teamUUID,
			Action: "iam.staff.user.suspend", TargetType: "USER", TargetID: id.String(), Outcome: "success",
		}},
		NextCursor: "next-sec",
	}, nil
}

func (s *stubIAMTransport) ListStaffUsers(_ context.Context, in ports.AdminListStaffUsersInput) (ports.AdminListStaffUsersResult, error) {
	s.lastListStaffIn = in
	return ports.AdminListStaffUsersResult{StaffUsers: s.staffUsers, NextCursor: "next-staff"}, nil
}

func (s *stubIAMTransport) GetStaffMe(_ context.Context, staffID, _ uuid.UUID) (public.StaffUser, error) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: staffID, Email: "sa@memoh.ai", DisplayName: "Super Admin", Role: public.StaffSuperadmin,
		Status: public.StaffStatusActive, CreatedAt: now.Add(-time.Hour), UpdatedAt: now,
	}, nil
}

func (s *stubIAMTransport) CreateStaffUser(_ context.Context, in ports.AdminCreateStaffUserInput) (public.StaffUser, error) {
	s.lastCreateStaff = in
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: uuid.NewV7(), Email: in.Email, DisplayName: in.DisplayName, Role: in.Role,
		Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (s *stubIAMTransport) UpdateStaffUserStatus(_ context.Context, id uuid.UUID, status, reason string) (public.StaffUser, error) {
	s.lastStaffStatus.id, s.lastStaffStatus.status, s.lastStaffStatus.reason = id, status, reason
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: id, Email: "ops@memoh.ai", DisplayName: "Ops Staff", Role: public.StaffOps, Status: status,
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now,
	}, nil
}

func (s *stubIAMTransport) UpdateStaffUserRole(_ context.Context, id uuid.UUID, role, reason string) (public.StaffUser, error) {
	s.lastStaffRole.id, s.lastStaffRole.role, s.lastStaffRole.reason = id, role, reason
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: id, Email: "ops@memoh.ai", DisplayName: "Ops Staff", Role: role, Status: public.StaffStatusActive,
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now,
	}, nil
}

func (s *stubIAMTransport) RevokeStaffSessions(_ context.Context, id uuid.UUID, _ string) (int32, error) {
	s.lastRevokedStaff = id
	return 4, nil
}

func (s *stubIAMTransport) BreakGlassLogin(_ context.Context, _ public.BreakGlassInput) (public.StaffLogin, error) {
	return s.breakGlassResult, nil
}

func (s *stubIAMTransport) ResolveAccess(_ context.Context, in ports.ResolveAccessInput) (ports.ResolveAccessResult, error) {
	return ports.ResolveAccessResult{
		Valid: true, Allowed: in.BearerToken == "good", Plane: authctx.PlaneMachine,
		CredentialKind: authctx.CredentialTeamAPIKey, CredentialID: uuid.NewV7().String(),
		TeamID: in.TeamID.String(), TeamStatus: string(public.TeamActive), Permissions: []string{string(public.PermTeamRead)},
		CacheTTLSeconds: 15,
	}, nil
}

func (s *stubIAMTransport) services() transport.Services {
	return transport.Services{
		AuthIdentity:      s,
		AuthFactor:        s,
		AuthFederation:    s,
		AccountIdentity:   s,
		AccountFactor:     s,
		AccountFederation: s,
		Team:              s,
		Credential:        s,
		AdminAccount:      s,
		AdminAuth:         s,
		AdminStaff:        s,
		StaffAuth:         s,
		AdminTeam:         s,
		Authz:             s,
	}
}

func (s stubLoginIdentity) VerifyEmailOTP(_ context.Context, _ public.VerifyEmailOTPInput) (public.LoginResult, error) {
	return s.login, nil
}

func (s stubLoginIdentity) Logout(_ context.Context, user public.UserID, sessionID uuid.UUID) error {
	if user != s.login.User.ID || sessionID != s.login.Session.ID {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "incorrect logout principal")
	}
	return nil
}

func TestIAMConnectTransportRoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	ownerID := public.NewUserID()
	stepUpExp := now.Add(5 * time.Minute)
	stub := &stubIAMTransport{
		users:           []public.User{{ID: ownerID, Email: "ada@memoh.ai", DisplayName: "Ada Lovelace", CreatedAt: now}},
		teams:           make(map[public.TeamID]public.Team),
		stepUpExpiresAt: &stepUpExp,
	}
	h := transport.New(stub.services(), transport.Options{})

	pubReg, pubRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER), httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)
	adminReg, adminRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF), httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)

	var activeTeamUUID uuid.UUID
	activeActorUUID := ownerID.UUID()

	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer owner-tok" {
				return authctx.AuthContext{
					Plane:          authctx.PlaneCustomer,
					CredentialKind: authctx.CredentialSession,
					ActorID:        activeActorUUID,
					TeamID:         activeTeamUUID,
					SessionID:      uuid.NewV7().String(),
					Permissions:    append(public.PermissionsForRole(public.RoleOwner), authctx.SelfRead),
				}, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}),
		nil,
	))
	pubSrv.Start()

	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		adminRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer staff-ro" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneStaff,
					ActorID:     uuid.NewV7(),
					StaffRole:   public.StaffReadOnly,
					Permissions: []authctx.Permission{authctx.StaffReadOnly},
				}, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}),
		nil,
	))
	adminSrv.Start()

	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.Client(), pubSrv.URL)
	credClient := iamv1connect.NewCredentialServiceClient(pubSrv.Client(), pubSrv.URL)
	accountClient := iamv1connect.NewAccountServiceClient(pubSrv.Client(), pubSrv.URL)
	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.Client(), adminSrv.URL)

	createReq := connect.NewRequest(&iamv1.CreateTeamRequest{Slug: "ada-labs", DisplayName: "Ada Labs"})
	createReq.Header().Set("Authorization", "Bearer owner-tok")
	createResp, err := teamClient.CreateTeam(t.Context(), createReq)
	if err != nil {
		t.Fatalf("CreateTeam failed: %v", err)
	}
	parsedTeamID, err := public.ParseTeamID(createResp.Msg.GetMembership().GetTeam().GetId())
	if err != nil {
		t.Fatalf("ParseTeamID: %v", err)
	}
	activeTeamUUID = parsedTeamID.UUID()

	getReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	getReq.Header().Set("Authorization", "Bearer owner-tok")
	getResp, err := teamClient.GetCurrentTeam(t.Context(), getReq)
	if err != nil || getResp.Msg.GetTeam().GetId() != parsedTeamID.String() ||
		getResp.Msg.GetMyRole() != string(public.RoleOwner) ||
		!slices.Contains(getResp.Msg.GetPermissions(), string(public.PermTeamWrite)) ||
		getResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GetCurrentTeam failed: resp=%+v err=%v", getResp, err)
	}

	// GetMe returns step_up_expires_at with no-store header.
	meReq := connect.NewRequest(&iamv1.GetMeRequest{})
	meReq.Header().Set("Authorization", "Bearer owner-tok")
	meResp, err := accountClient.GetMe(t.Context(), meReq)
	if err != nil || meResp.Msg.GetUser().GetId() != ownerID.String() ||
		meResp.Msg.GetStepUpExpiresAt() == nil || !meResp.Msg.GetStepUpExpiresAt().AsTime().Equal(stepUpExp) ||
		meResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GetMe failed: resp=%+v err=%v", meResp, err)
	}

	// AbortPendingEmailChange succeeds for authenticated browser session.
	abortReq := connect.NewRequest(&iamv1.AbortPendingEmailChangeRequest{})
	abortReq.Header().Set("Authorization", "Bearer owner-tok")
	if _, abortErr := accountClient.AbortPendingEmailChange(t.Context(), abortReq); abortErr != nil || !stub.abortedChange {
		t.Fatalf("AbortPendingEmailChange failed: aborted=%v err=%v", stub.abortedChange, abortErr)
	}

	// ListMyTeams forwards optional status filters.
	myTeamsReq := connect.NewRequest(&iamv1.ListMyTeamsRequest{Statuses: []string{"active"}})
	myTeamsReq.Header().Set("Authorization", "Bearer owner-tok")
	myTeamsResp, err := teamClient.ListMyTeams(t.Context(), myTeamsReq)
	if err != nil || len(myTeamsResp.Msg.GetItems()) != 1 || len(stub.lastMyStatuses) != 1 || stub.lastMyStatuses[0] != public.TeamActive {
		t.Fatalf("ListMyTeams failed: resp=%+v statuses=%v err=%v", myTeamsResp, stub.lastMyStatuses, err)
	}

	// Paginated ListTeamMembers (with hydrated email/display_name/user_status), ListTeamInvitations, ResendTeamInvitation, ListTeamAPIKeys, ListPersonalAccessTokens.
	memReq := connect.NewRequest(&iamv1.ListTeamMembersRequest{Roles: []string{"OWNER"}, Query: "ada", Limit: 25, PageToken: "tok-1"})
	memReq.Header().Set("Authorization", "Bearer owner-tok")
	memResp, err := teamClient.ListTeamMembers(t.Context(), memReq)
	if err != nil || memResp.Msg.GetNextPageToken() != "next-members" || stub.lastMembersIn.PageToken != "tok-1" || stub.lastMembersIn.Query != "ada" ||
		len(memResp.Msg.GetItems()) != 1 || memResp.Msg.GetItems()[0].GetEmail() != "ada@memoh.ai" ||
		memResp.Msg.GetItems()[0].GetDisplayName() != "Ada Lovelace" || memResp.Msg.GetItems()[0].GetUserStatus() != string(public.UserActive) {
		t.Fatalf("ListTeamMembers failed: resp=%+v in=%+v err=%v", memResp, stub.lastMembersIn, err)
	}

	resendID := uuid.NewV7()
	resendReq := connect.NewRequest(&iamv1.ResendTeamInvitationRequest{InvitationId: resendID.String()})
	resendReq.Header().Set("Authorization", "Bearer owner-tok")
	resendResp, err := teamClient.ResendTeamInvitation(t.Context(), resendReq)
	if err != nil || resendResp.Msg.GetInvitation().GetId() != resendID.String() || stub.resentInviteID != resendID {
		t.Fatalf("ResendTeamInvitation failed: resp=%+v err=%v", resendResp, err)
	}

	invReq := connect.NewRequest(&iamv1.ListTeamInvitationsRequest{Statuses: []string{"PENDING"}, Query: "guest", Limit: 15, PageToken: "tok-2"})
	invReq.Header().Set("Authorization", "Bearer owner-tok")
	invResp, err := teamClient.ListTeamInvitations(t.Context(), invReq)
	if err != nil || invResp.Msg.GetNextPageToken() != "next-invites" || stub.lastInvitesIn.PageToken != "tok-2" {
		t.Fatalf("ListTeamInvitations failed: resp=%+v in=%+v err=%v", invResp, stub.lastInvitesIn, err)
	}

	keyReq := connect.NewRequest(&iamv1.ListTeamAPIKeysRequest{Statuses: []string{"ACTIVE"}, Environment: "live", Query: "CI", Limit: 20, PageToken: "tok-3"})
	keyReq.Header().Set("Authorization", "Bearer owner-tok")
	keyResp, err := credClient.ListTeamAPIKeys(t.Context(), keyReq)
	if err != nil || keyResp.Msg.GetNextPageToken() != "next-keys" || stub.lastTeamKeysIn.Environment != "live" || stub.lastTeamKeysIn.PageToken != "tok-3" {
		t.Fatalf("ListTeamAPIKeys failed: resp=%+v in=%+v err=%v", keyResp, stub.lastTeamKeysIn, err)
	}

	patReq := connect.NewRequest(&iamv1.ListPersonalAccessTokensRequest{Statuses: []string{"ACTIVE"}, Environment: "live", ScopedTeamId: parsedTeamID.String(), Query: "CLI", Limit: 10, PageToken: "tok-4"})
	patReq.Header().Set("Authorization", "Bearer owner-tok")
	patResp, err := credClient.ListPersonalAccessTokens(t.Context(), patReq)
	if err != nil || patResp.Msg.GetNextPageToken() != "next-pats" || stub.lastPATsIn.ScopedTeamID == nil || *stub.lastPATsIn.ScopedTeamID != parsedTeamID {
		t.Fatalf("ListPersonalAccessTokens failed: resp=%+v in=%+v err=%v", patResp, stub.lastPATsIn, err)
	}

	// UpdateTeam updates display_name and slug.
	newName, newSlug := "Ada Research", "ada-research"
	updateReq := connect.NewRequest(&iamv1.UpdateTeamRequest{DisplayName: &newName, Slug: &newSlug})
	updateReq.Header().Set("Authorization", "Bearer owner-tok")
	updateResp, err := teamClient.UpdateTeam(t.Context(), updateReq)
	if err != nil || updateResp.Msg.GetTeam().GetDisplayName() != "Ada Research" || updateResp.Msg.GetTeam().GetSlug() != "ada-research" {
		t.Fatalf("UpdateTeam failed: resp=%+v err=%v", updateResp, err)
	}

	// InspectInvitation works publicly with no-store header and masked email.
	inspectResp, err := teamClient.InspectInvitation(t.Context(), connect.NewRequest(&iamv1.InspectInvitationRequest{Token: "mc_inv_demo"}))
	if err != nil || inspectResp.Msg.GetMaskedEmail() != "b***@example.com" || inspectResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("InspectInvitation failed: resp=%+v err=%v", inspectResp, err)
	}

	// DeclineInvitation succeeds for authenticated customer.
	declineReq := connect.NewRequest(&iamv1.DeclineInvitationRequest{Token: "mc_inv_decline"})
	declineReq.Header().Set("Authorization", "Bearer owner-tok")
	if _, decErr := teamClient.DeclineInvitation(t.Context(), declineReq); decErr != nil || stub.declinedToken != "mc_inv_decline" {
		t.Fatalf("DeclineInvitation failed: token=%q err=%v", stub.declinedToken, decErr)
	}

	// GetPendingEmailChange returns nil pending when absent, and structured pending when present.
	pendingReq := connect.NewRequest(&iamv1.GetPendingEmailChangeRequest{})
	pendingReq.Header().Set("Authorization", "Bearer owner-tok")
	emptyPending, err := accountClient.GetPendingEmailChange(t.Context(), pendingReq)
	if err != nil || emptyPending.Msg.GetPending() != nil || emptyPending.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("empty GetPendingEmailChange failed: resp=%+v err=%v", emptyPending, err)
	}
	changeID := uuid.NewV7()
	stub.pendingChange = &public.PendingEmailChange{
		RequestID: changeID, NewEmail: "new@memoh.ai", RequiresOldEmailConfirm: true,
		ExpiresAt: now.Add(20 * time.Minute), CreatedAt: now,
	}
	pendingReq2 := connect.NewRequest(&iamv1.GetPendingEmailChangeRequest{})
	pendingReq2.Header().Set("Authorization", "Bearer owner-tok")
	gotPending, err := accountClient.GetPendingEmailChange(t.Context(), pendingReq2)
	if err != nil || gotPending.Msg.GetPending().GetRequestId() != changeID.String() || gotPending.Msg.GetPending().GetNewEmail() != "new@memoh.ai" || !gotPending.Msg.GetPending().GetRequiresOldEmailConfirm() {
		t.Fatalf("populated GetPendingEmailChange failed: resp=%+v err=%v", gotPending, err)
	}

	// Staff memoh.iam.admin.v1.AccountService.ListUsers returns provisioned users and next_page_token.
	listReq := connect.NewRequest(&iamadminv1.ListUsersRequest{Statuses: []string{"ACTIVE"}, Query: "ada", Limit: 10, PageToken: "u-1", Reason: "audit"})
	listReq.Header().Set("Authorization", "Bearer staff-ro")
	listResp, err := adminAccountClient.ListUsers(t.Context(), listReq)
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(listResp.Msg.GetItems()) != 1 || listResp.Msg.GetItems()[0].GetEmail() != "ada@memoh.ai" || listResp.Msg.GetNextPageToken() != "next-users" || stub.lastListUsersIn.Cursor != "u-1" {
		t.Fatalf("unexpected ListUsers response: %+v in=%+v", listResp.Msg, stub.lastListUsersIn)
	}
}

func TestIAMAuthCookieFlagsAndTypedAdmissionOutcomes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		outcome public.LoginOutcome
		want    iamv1.OtpOutcome
		tls     bool
	}{
		{"secure", public.LoginAuthenticated, iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED, true},
		{"localhost exception", public.LoginAuthenticated, iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED, false},
		{"mfa required", public.LoginMFARequired, iamv1.OtpOutcome_OTP_OUTCOME_MFA_REQUIRED, false},
		{"waitlist", public.LoginWaitlistRequired, iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED, false},
		{"invite required", public.LoginInviteRequired, iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
			user := public.User{ID: public.NewUserID()}
			membership := public.Membership{Team: public.Team{ID: public.NewTeamID()}}
			stub := stubLoginIdentity{login: public.LoginResult{
				Outcome: tc.outcome, User: user, Teams: []public.Membership{membership},
				Session: public.Session{ID: uuid.NewV4(), ExpiresAt: expires}, SessionToken: strings.Repeat("X", public.SessionTokenLength),
				MFATicket: "mc_mfa_tok", MFAMethods: []string{"totp", "passkey"},
			}}
			h := transport.New(transport.Services{AuthIdentity: stub}, transport.Options{})
			reg, router := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER), httpkit.NewRouter()
			h.RegisterPublic(reg, router)

			// Verify wide-event auth backfill directly on AuthHandler.VerifyEmailOTP for authenticated outcome.
			if tc.outcome == public.LoginAuthenticated {
				ctx, we := telemetry.NewWideEvent(httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: !tc.tls}))
				if _, weErr := h.Auth.VerifyEmailOTP(ctx, connect.NewRequest(&iamv1.VerifyEmailOTPRequest{ChallengeId: uuid.NewV4().String()})); weErr != nil {
					t.Fatalf("direct VerifyEmailOTP failed: %v", weErr)
				}
				attrs, _ := we.Snapshot()
				if attrs["plane"] != string(authctx.PlaneCustomer) || attrs["actor_id"] != user.ID.String() || attrs["team_id"] != membership.Team.ID.String() {
					t.Fatalf("wide event auth was not backfilled: %+v", attrs)
				}
			}

			edgeCfg := httpkit.DefaultEdgeConfig()
			edgeCfg.AllowLocalPlainHTTP = !tc.tls
			edge := httpkit.EdgeMiddleware(router, edgeCfg, httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
				if r.Header.Get("Cookie") != "" {
					return authctx.AuthContext{
						Plane: authctx.PlaneCustomer, ActorID: user.ID.UUID(), CredentialKind: authctx.CredentialSession, SessionID: stub.login.Session.ID.String(),
					}, nil
				}
				return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
			}), nil)
			srv := httptest.NewTestServer(t, edge)
			if tc.tls {
				srv.StartTLS()
			} else {
				srv.Start()
			}
			client := iamv1connect.NewAuthServiceClient(srv.Client(), srv.URL)
			resp, err := client.VerifyEmailOTP(t.Context(), connect.NewRequest(&iamv1.VerifyEmailOTPRequest{ChallengeId: uuid.NewV4().String()}))
			if err != nil || resp.Msg.GetOutcome() != tc.want || resp.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("VerifyEmailOTP response=%v error=%v", resp, err)
			}
			if tc.outcome == public.LoginMFARequired {
				if resp.Msg.GetMfaTicket() != "mc_mfa_tok" || len(resp.Msg.GetMfaMethods()) != 2 || resp.Header().Get("Set-Cookie") != "" {
					t.Fatalf("unexpected MFA_REQUIRED response: %+v", resp.Msg)
				}
				return
			}
			if tc.outcome != public.LoginAuthenticated {
				if resp.Header().Get("Set-Cookie") != "" || resp.Msg.GetUser() != nil || len(resp.Msg.GetTeams()) != 0 || resp.Msg.GetActiveTeamId() != "" {
					t.Fatal("denied login response exposed identity or session")
				}
				return
			}
			if resp.Msg.GetUser().GetId() != user.ID.String() || resp.Msg.GetActiveTeamId() != membership.Team.ID.String() || len(resp.Msg.GetTeams()) != 1 {
				t.Fatal("authenticated login did not return the user and active team")
			}
			if strings.Contains(resp.Msg.String(), stub.login.SessionToken) {
				t.Fatal("browser session token was serialized in the protobuf body")
			}
			cookies := (&http.Response{Header: resp.Header()}).Cookies()
			wantName := "memoh_sid"
			if tc.tls {
				wantName = "__Host-memoh_sid"
			}
			if len(cookies) == 0 {
				t.Fatal("authenticated response did not set a cookie")
			}
			cookie := cookies[0]
			if cookie.Name != wantName || cookie.Value != stub.login.SessionToken || cookie.Secure != tc.tls || !cookie.HttpOnly ||
				cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" || !cookie.Expires.Equal(expires) {
				t.Fatal("session cookie flags or scope incorrect")
			}
			logout := connect.NewRequest(&iamv1.LogoutRequest{})
			logout.Header().Set("Cookie", cookie.Name+"="+cookie.Value)
			out, err := client.Logout(t.Context(), logout)
			if err != nil {
				t.Fatal(err)
			}
			cleared := (&http.Response{Header: out.Header()}).Cookies()
			if len(cleared) == 0 || cleared[0].Name != wantName || cleared[0].Value != "" || cleared[0].MaxAge != -1 || cleared[0].Secure != tc.tls {
				t.Fatal("Logout did not expire the same browser cookie")
			}
			if !tc.tls && (len(cleared) != 2 || cleared[1].Name != "__Host-memoh_sid" || !cleared[1].Secure || cleared[1].MaxAge != -1) {
				t.Fatal("local Logout did not expire an existing secure cookie")
			}
		})
	}
}

func TestAdminAndInternalIAMTransportRoundTrip(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	teamID := public.NewTeamID()
	userID := public.NewUserID()
	staffID := uuid.NewV7()
	stub := &stubIAMTransport{
		users: []public.User{{ID: userID, Email: "alice@example.com", DisplayName: "Alice", Status: public.UserActive, CreatedAt: now}},
		teams: map[public.TeamID]public.Team{
			teamID: {ID: teamID, Slug: "ops", DisplayName: "Ops", CreatedBy: userID, Status: public.TeamActive, CreatedAt: now},
		},
		staffUsers: []public.StaffUser{{
			ID: staffID, Email: "ops@memoh.ai", DisplayName: "Ops Staff", Role: public.StaffOps,
			Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now,
		}},
		breakGlassResult: public.StaffLogin{
			Staff:     public.StaffUser{ID: staffID, Email: "bg@memoh.ai", Role: public.StaffSuperadmin, IsBreakGlass: true},
			Token:     strings.Repeat("S", public.SessionTokenLength),
			ExpiresAt: now.Add(time.Hour),
		},
		waitlistDecider: staffID,
	}
	h := transport.New(stub.services(), transport.Options{})

	// Verify BreakGlassLogin backfills wide-event auth with canonical stf_... TypeID.
	bgCtx, we := telemetry.NewWideEvent(httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: true}))
	bgResp, err := h.AdminStaff.BreakGlassLogin(bgCtx, connect.NewRequest(&iamadminv1.BreakGlassLoginRequest{
		Email: "bg@memoh.ai", EmergencyToken: "tok", Reason: "outage",
	}))
	if err != nil || bgResp.Msg.GetStaff().GetId() != public.FormatStaffID(staffID) {
		t.Fatalf("BreakGlassLogin failed: resp=%+v err=%v", bgResp, err)
	}
	bgAttrs, _ := we.Snapshot()
	if bgAttrs["plane"] != string(authctx.PlaneStaff) || bgAttrs["actor_id"] != public.FormatStaffID(staffID) {
		t.Fatalf("BreakGlassLogin did not backfill wide-event auth: %+v", bgAttrs)
	}

	adminReg, adminRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF), httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)
	internalSecret := config.NewSecret("test-internal-secret")
	internalReg, internalRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL, rpckit.NewInternalServerInterceptor(internalSecret)), httpkit.NewRouter()
	h.RegisterInternal(internalReg, internalRouter)

	adminActorID := uuid.NewV7()
	adminSessionID := uuid.NewV7()
	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(adminRouter, httpkit.DefaultEdgeConfig(), httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
		if r.Header.Get("X-Test-Role") == public.StaffOps {
			return authctx.AuthContext{
				Plane: authctx.PlaneStaff, CredentialKind: authctx.CredentialStaffSession,
				ActorID: adminActorID, SessionID: adminSessionID.String(),
				StaffRole: public.StaffOps, Permissions: public.StaffPermissions(public.StaffOps),
			}, nil
		}
		return authctx.AuthContext{
			Plane: authctx.PlaneStaff, CredentialKind: authctx.CredentialStaffSession,
			ActorID: adminActorID, SessionID: adminSessionID.String(),
			StaffRole: public.StaffSuperadmin, Permissions: public.StaffPermissions(public.StaffSuperadmin),
		}, nil
	}), nil))
	adminSrv.Start()

	internalSrv := httptest.NewTestServer(t, httpkit.InternalEdgeMiddleware(internalRouter, nil))
	internalSrv.Start()

	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.Client(), adminSrv.URL)
	adminAuthClient := iamadminv1connect.NewAuthServiceClient(adminSrv.Client(), adminSrv.URL)
	adminStaffClient := iamadminv1connect.NewStaffServiceClient(adminSrv.Client(), adminSrv.URL)
	adminTeamClient := iamadminv1connect.NewTeamServiceClient(adminSrv.Client(), adminSrv.URL)
	internalClient := iamauthzv1connect.NewAuthzServiceClient(internalSrv.Client(), internalSrv.URL)

	// GetUser rejects neither/both and accepts TypeID, raw UUID, or email.
	if _, getErr := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{Reason: "lookup"})); connect.CodeOf(getErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument when neither user_id nor email set, got %v", getErr)
	}
	if _, getErr := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{UserId: userID.String(), Email: "alice@example.com", Reason: "lookup"})); connect.CodeOf(getErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument when both user_id and email set, got %v", getErr)
	}
	gotUserByTypeID, err := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{UserId: userID.String(), Reason: "ticket #1"}))
	if err != nil || gotUserByTypeID.Msg.GetUser().GetId() != userID.String() || stub.lastGetUserIn.UserID == nil || *stub.lastGetUserIn.UserID != userID {
		t.Fatalf("GetUser by TypeID failed: resp=%+v err=%v", gotUserByTypeID, err)
	}
	gotUserByUUID, err := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{UserId: userID.UUID().String(), Reason: "ticket #2"}))
	if err != nil || gotUserByUUID.Msg.GetUser().GetId() != userID.String() || stub.lastGetUserIn.UserID == nil || *stub.lastGetUserIn.UserID != userID {
		t.Fatalf("GetUser by raw UUID failed: resp=%+v err=%v", gotUserByUUID, err)
	}
	gotUserByEmail, err := adminAccountClient.GetUser(t.Context(), connect.NewRequest(&iamadminv1.GetUserRequest{Email: "alice@example.com", Reason: "ticket #3"}))
	if err != nil || gotUserByEmail.Msg.GetUser().GetEmail() != "alice@example.com" || stub.lastGetUserIn.Email != "alice@example.com" {
		t.Fatalf("GetUser by email failed: resp=%+v err=%v", gotUserByEmail, err)
	}

	// memoh.iam.admin.v1.TeamService RPCs.
	teamsResp, err := adminTeamClient.ListTeams(t.Context(), connect.NewRequest(&iamadminv1.ListTeamsRequest{Statuses: []string{"ACTIVE"}, Query: "ops", Limit: 25, PageToken: "t-1", Reason: "team search"}))
	if err != nil || len(teamsResp.Msg.GetItems()) != 1 || teamsResp.Msg.GetNextPageToken() != "next-teams" || stub.lastListTeamsIn.Query != "ops" || stub.lastListTeamsIn.Cursor != "t-1" {
		t.Fatalf("ListTeams failed: resp=%+v err=%v", teamsResp, err)
	}
	getResp, err := adminTeamClient.GetTeam(t.Context(), connect.NewRequest(&iamadminv1.GetTeamRequest{TeamId: teamID.String()}))
	if err != nil || len(getResp.Msg.GetMembers()) != 1 ||
		getResp.Msg.GetMembers()[0].GetEmail() != "alice@example.com" ||
		getResp.Msg.GetMembers()[0].GetDisplayName() != "Alice" ||
		getResp.Msg.GetMembers()[0].GetUserStatus() != string(public.UserActive) {
		t.Fatalf("GetTeam failed: resp=%+v err=%v", getResp, err)
	}
	suspResp, err := adminTeamClient.SuspendTeam(t.Context(), connect.NewRequest(&iamadminv1.SuspendTeamRequest{TeamId: teamID.String(), Reason: "policy breach"}))
	if err != nil || suspResp.Msg.GetTeam().GetStatus() != string(public.TeamSuspended) {
		t.Fatalf("SuspendTeam failed: resp=%+v err=%v", suspResp, err)
	}
	unsuspResp, err := adminTeamClient.UnsuspendTeam(t.Context(), connect.NewRequest(&iamadminv1.UnsuspendTeamRequest{TeamId: teamID.String(), Reason: "cleared review"}))
	if err != nil || unsuspResp.Msg.GetTeam().GetStatus() != string(public.TeamActive) {
		t.Fatalf("UnsuspendTeam failed: resp=%+v err=%v", unsuspResp, err)
	}

	// memoh.iam.admin.v1.AccountService mutations.
	suspUser, err := adminAccountClient.SuspendUser(t.Context(), connect.NewRequest(&iamadminv1.SuspendUserRequest{UserId: userID.String(), Reason: "abuse report"}))
	if err != nil || suspUser.Msg.GetRevokedSessions() != 2 || suspUser.Msg.GetUser().GetStatus() != string(public.UserSuspended) {
		t.Fatalf("SuspendUser failed: resp=%+v err=%v", suspUser, err)
	}
	if _, unsuspendErr := adminAccountClient.UnsuspendUser(t.Context(), connect.NewRequest(&iamadminv1.UnsuspendUserRequest{UserId: userID.String(), Reason: "appeal granted"})); unsuspendErr != nil {
		t.Fatalf("UnsuspendUser failed: %v", unsuspendErr)
	}
	revSess, err := adminAccountClient.RevokeUserSessions(t.Context(), connect.NewRequest(&iamadminv1.RevokeUserSessionsRequest{UserId: userID.String(), Reason: "manual reset"}))
	if err != nil || revSess.Msg.GetRevokedSessions() != 3 {
		t.Fatalf("RevokeUserSessions failed: resp=%+v err=%v", revSess, err)
	}

	// memoh.iam.admin.v1.AuthService security events & waitlist canonical TypeIDs.
	secEvts, err := adminAuthClient.ListAuthSecurityEvents(t.Context(), connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{
		ActorId: public.FormatStaffID(staffID), Limit: 10,
	}))
	if err != nil || len(secEvts.Msg.GetItems()) != 1 || secEvts.Msg.GetNextPageToken() != "next-sec" ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetActorId(), "stf_") ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetImpersonatorStaffId(), "stf_") ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetContextTeamId(), "tm_") ||
		!strings.HasPrefix(secEvts.Msg.GetItems()[0].GetTargetId(), "usr_") {
		t.Fatalf("ListAuthSecurityEvents failed: resp=%+v err=%v", secEvts, err)
	}
	wlResp, err := adminAuthClient.ListWaitlistEntries(t.Context(), connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{Limit: 10}))
	if err != nil || len(wlResp.Msg.GetItems()) != 1 || wlResp.Msg.GetItems()[0].GetDecidedByStaffId() != public.FormatStaffID(staffID) {
		t.Fatalf("ListWaitlistEntries canonical stf_ failed: resp=%+v err=%v", wlResp, err)
	}

	// memoh.iam.admin.v1.StaffService: GetStaffMe returns stf_..., timestamps, and permissions.
	staffMeResp, err := adminStaffClient.GetStaffMe(t.Context(), connect.NewRequest(&iamadminv1.GetStaffMeRequest{}))
	if err != nil || staffMeResp.Msg.GetStaff().GetId() != public.FormatStaffID(adminActorID) ||
		staffMeResp.Msg.GetStaff().GetCreatedAt() == nil || staffMeResp.Msg.GetStaff().GetUpdatedAt() == nil ||
		!slices.Contains(staffMeResp.Msg.GetPermissions(), string(public.PermStaffGovernanceWrite)) {
		t.Fatalf("GetStaffMe failed: resp=%+v err=%v", staffMeResp, err)
	}

	// memoh.iam.admin.v1.StaffService directory & governance RPCs.
	staffListResp, err := adminStaffClient.ListStaffUsers(t.Context(), connect.NewRequest(&iamadminv1.ListStaffUsersRequest{
		Statuses: []string{"ACTIVE"}, Roles: []string{public.StaffOps}, Query: "ops", Limit: 50, PageToken: "s-1", Reason: "roster audit",
	}))
	if err != nil || len(staffListResp.Msg.GetItems()) != 1 || staffListResp.Msg.GetItems()[0].GetId() != public.FormatStaffID(staffID) ||
		staffListResp.Msg.GetNextPageToken() != "next-staff" || stub.lastListStaffIn.Reason != "roster audit" || stub.lastListStaffIn.Cursor != "s-1" {
		t.Fatalf("ListStaffUsers failed: resp=%+v err=%v", staffListResp, err)
	}
	// OPS denied 403 on UpdateStaffUserStatus.
	opsUpdReq := connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: public.FormatStaffID(staffID), Status: "DISABLED", Reason: "escalate"})
	opsUpdReq.Header().Set("X-Test-Role", public.StaffOps)
	if _, opsErr := adminStaffClient.UpdateStaffUserStatus(t.Context(), opsUpdReq); connect.CodeOf(opsErr) != connect.CodePermissionDenied {
		t.Fatalf("expected OPS UpdateStaffUserStatus to fail with PermissionDenied, got %v", opsErr)
	}
	// Malformed or mismatched prefix staff_user_id rejected with InvalidArgument.
	for _, badID := range []string{"not-a-uuid", userID.String(), teamID.String()} {
		if _, badErr := adminStaffClient.UpdateStaffUserStatus(t.Context(), connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: badID, Status: "DISABLED", Reason: "offboard"})); connect.CodeOf(badErr) != connect.CodeInvalidArgument {
			t.Fatalf("expected InvalidArgument on bad staff_user_id %q, got %v", badID, badErr)
		}
	}
	// Tolerant bare UUID AND canonical stf_... both accepted; wire output emits canonical stf_...
	staffUpdResp, err := adminStaffClient.UpdateStaffUserStatus(t.Context(), connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: staffID.String(), Status: "DISABLED", Reason: "offboard #99",
	}))
	if err != nil || staffUpdResp.Msg.GetStaff().GetId() != public.FormatStaffID(staffID) ||
		staffUpdResp.Msg.GetStaff().GetStatus() != "DISABLED" || staffUpdResp.Msg.GetStaff().GetUpdatedAt() == nil || stub.lastStaffStatus.id != staffID {
		t.Fatalf("UpdateStaffUserStatus failed: resp=%+v err=%v", staffUpdResp, err)
	}
	createdStaffResp, err := adminStaffClient.CreateStaffUser(t.Context(), connect.NewRequest(&iamadminv1.CreateStaffUserRequest{
		Email: "newops@memoh.ai", DisplayName: "New Ops", Role: public.StaffOps, Reason: "new hire",
	}))
	if err != nil || !strings.HasPrefix(createdStaffResp.Msg.GetStaff().GetId(), "stf_") || stub.lastCreateStaff.Email != "newops@memoh.ai" {
		t.Fatalf("CreateStaffUser failed: resp=%+v err=%v", createdStaffResp, err)
	}
	roleUpdResp, err := adminStaffClient.UpdateStaffUserRole(t.Context(), connect.NewRequest(&iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: public.FormatStaffID(staffID), Role: public.StaffReadOnly, Reason: "role rotation",
	}))
	if err != nil || roleUpdResp.Msg.GetStaff().GetId() != public.FormatStaffID(staffID) || roleUpdResp.Msg.GetStaff().GetRole() != public.StaffReadOnly || stub.lastStaffRole.id != staffID {
		t.Fatalf("UpdateStaffUserRole failed: resp=%+v err=%v", roleUpdResp, err)
	}
	revStaffResp, err := adminStaffClient.RevokeStaffSessions(t.Context(), connect.NewRequest(&iamadminv1.RevokeStaffSessionsRequest{
		StaffUserId: public.FormatStaffID(staffID), Reason: "lost laptop",
	}))
	if err != nil || revStaffResp.Msg.GetRevokedSessions() != 4 || stub.lastRevokedStaff != staffID {
		t.Fatalf("RevokeStaffSessions failed: resp=%+v err=%v", revStaffResp, err)
	}

	// memoh.iam.authz.v1.AuthzService.ResolveAccess.
	internalCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resolveReq := connect.NewRequest(&iamauthzv1.ResolveAccessRequest{BearerToken: "good", TeamId: teamID.String()})
	resolveReq.Header().Set("X-Memoh-Internal-Token", internalSecret.ExposeSecret())
	resAccess, err := internalClient.ResolveAccess(internalCtx, resolveReq)
	if err != nil || !resAccess.Msg.GetAllowed() || resAccess.Msg.GetTeamId() != teamID.String() {
		t.Fatalf("ResolveAccess failed: resp=%+v err=%v", resAccess, err)
	}
}
