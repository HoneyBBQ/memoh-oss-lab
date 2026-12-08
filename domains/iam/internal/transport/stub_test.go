package transport_test

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

// stubTransportService consolidates all transport-layer service stubs used across
// customer, staff, internal, cookie, OAuth, and hardening transport tests.
type stubTransportService struct {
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

	users              []public.User
	teams              map[public.TeamID]public.Team
	staffUsers         []public.StaffUser
	stepUpExpiresAt    *time.Time
	pendingChange      *public.PendingEmailChange
	abortedChange      bool
	resentInviteID     uuid.UUID
	inviteDeliveryMode public.InvitationDeliveryMode
	manualInvitePath   string
	lastRegisterPWIn   public.RegisterWithPasswordInput
	lastLoginPWIn      public.LoginWithPasswordInput
	lastChangePWIn     public.ChangePasswordInput
	lastStepUpProof    public.StepUpProof
	mfaStatus          public.MFAStatus
	declinedToken      string
	lastMyStatuses     []public.TeamStatus
	lastMembersIn      public.ListTeamMembersInput
	lastInvitesIn      public.ListTeamInvitationsInput
	lastTeamKeysIn     public.ListTeamAPIKeysInput
	lastPATsIn         public.ListPersonalAccessTokensInput
	lastListUsersIn    ports.AdminListUsersInput
	lastGetUserIn      ports.AdminGetUserInput
	lastListTeamsIn    ports.AdminListTeamsInput
	lastListStaffIn    ports.AdminListStaffUsersInput
	lastCreateStaff    ports.AdminCreateStaffUserInput
	lastSecIn          ports.AdminListAuthSecurityEventsInput
	lastWaitlistIn     public.ListWaitlistInput
	lastDecideWaitlist public.DecideWaitlistInput
	transferCalls      int
	cancelCalls        int
	lastCancelToken    string
	cancelErr          error
	lastOAuthIn        public.OAuthCallbackInput
	oauthResult        public.OAuthLogin
	lastStaffProvider  string
	lastStaffIn        public.OAuthCallbackInput
	staffStartURLByPrv map[string]string
	staffLoginResult   public.StaffLogin
	lastMFATicket      string
	lastPasskeyMFATk   string
	loginResult        public.LoginResult
	lastStaffStatus    struct {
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

type stubAdminTeamService struct {
	*stubTransportService
}

func (s *stubTransportService) VerifyEmailOTP(_ context.Context, _ public.VerifyEmailOTPInput) (public.LoginResult, error) {
	return s.loginResult, nil
}

func (s *stubTransportService) RegisterWithPassword(_ context.Context, in public.RegisterWithPasswordInput) (public.LoginResult, error) {
	s.lastRegisterPWIn = in
	return s.loginResult, nil
}

func (s *stubTransportService) LoginWithPassword(_ context.Context, in public.LoginWithPasswordInput) (public.LoginResult, error) {
	s.lastLoginPWIn = in
	return s.loginResult, nil
}

func (s *stubTransportService) ChangePassword(_ context.Context, in public.ChangePasswordInput) error {
	s.lastChangePWIn = in
	return nil
}

func (s *stubTransportService) GetMFAStatus(_ context.Context, _ public.SessionActor) (public.MFAStatus, error) {
	return s.mfaStatus, nil
}

func (s *stubTransportService) VerifyStepUp(_ context.Context, _ public.SessionActor, proof public.StepUpProof) error {
	s.lastStepUpProof = proof
	return nil
}

func (s *stubTransportService) Logout(_ context.Context, user public.UserID, sessionID uuid.UUID) error {
	if user != s.loginResult.User.ID || sessionID != s.loginResult.Session.ID {
		return apperr.FieldError(public.CodeInvalidInput, "incorrect logout principal", "session_id", apperr.ViolationInvalidReference, "incorrect logout principal")
	}
	return nil
}

func (s *stubTransportService) VerifyMFAChallenge(_ context.Context, proof public.MFAProof, _ public.LoginClient) (public.LoginResult, error) {
	s.lastMFATicket = proof.Ticket
	if proof.Ticket == "" {
		return public.LoginResult{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid MFA challenge")
	}
	return s.loginResult, nil
}

func (s *stubTransportService) BeginPasskeyMFAChallenge(_ context.Context, ticket, _ string) (public.WebAuthnOptions, error) {
	s.lastPasskeyMFATk = ticket
	if ticket == "" {
		return public.WebAuthnOptions{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid MFA challenge")
	}
	return public.WebAuthnOptions{ChallengeID: uuid.NewV4(), OptionsJSON: `{}`}, nil
}

func (s *stubTransportService) FinishPasskeyMFAChallenge(_ context.Context, ticket string, _ uuid.UUID, _ string, _ public.LoginClient) (public.LoginResult, error) {
	s.lastPasskeyMFATk = ticket
	if ticket == "" {
		return public.LoginResult{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid MFA challenge")
	}
	return s.loginResult, nil
}

func (s *stubTransportService) FinishOAuth(_ context.Context, in public.OAuthCallbackInput) (public.OAuthLogin, bool, error) {
	s.lastOAuthIn = in
	return s.oauthResult, true, nil
}

func (s *stubTransportService) GetMe(_ context.Context, _ public.UserID, _ uuid.UUID) (public.User, *time.Time, error) {
	return s.users[0], s.stepUpExpiresAt, nil
}

func (s *stubTransportService) AbortPendingEmailChange(_ context.Context, _ public.SessionActor) error {
	s.abortedChange = true
	return nil
}

func (s *stubTransportService) GetPendingEmailChange(_ context.Context, _ public.UserID) (public.PendingEmailChange, bool, error) {
	if s.pendingChange == nil {
		return public.PendingEmailChange{}, false, nil
	}
	return *s.pendingChange, true, nil
}

func (s *stubTransportService) CancelEmailChange(_ context.Context, token, _ string) error {
	s.cancelCalls++
	s.lastCancelToken = token
	return s.cancelErr
}

func (s *stubTransportService) CreateTeam(_ context.Context, in public.CreateTeamInput) (public.Membership, error) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	tm := public.Team{
		ID:          public.NewTeamID(),
		Slug:        in.Slug,
		DisplayName: in.DisplayName,
		CreatedBy:   in.OwnerID,
		Status:      public.TeamActive,
		CreatedAt:   now,
	}
	if s.teams == nil {
		s.teams = make(map[public.TeamID]public.Team)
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

func (s *stubTransportService) GetCurrentTeam(_ context.Context, teamID public.TeamID) (public.Team, public.Role, error) {
	tm, ok := s.teams[teamID]
	if !ok {
		return public.Team{}, "", apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return tm, public.RoleOwner, nil
}

func (s *stubTransportService) ListMyTeams(_ context.Context, actor public.UserID, statuses []public.TeamStatus) ([]public.Membership, error) {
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

func (s *stubTransportService) UpdateTeam(_ context.Context, in public.UpdateTeamInput) (public.Team, error) {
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

func (s *stubTransportService) TransferOwnership(_ context.Context, in public.TeamMemberInput) (public.TeamMember, error) {
	s.transferCalls++
	return public.TeamMember{TeamID: in.TeamID, UserID: in.UserID, Role: public.RoleOwner, JoinedAt: time.Now().UTC()}, nil
}

func (s *stubTransportService) ListTeamMembers(_ context.Context, in public.ListTeamMembersInput) (public.ListTeamMembersResult, error) {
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

func (s *stubTransportService) CreateInvitation(_ context.Context, in public.CreateInvitationInput) (public.IssuedInvitation, error) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	mode := s.inviteDeliveryMode
	if mode == "" {
		mode = public.InvitationDeliveryModeEmail
	}
	return public.IssuedInvitation{
		Invitation: public.TeamInvitation{
			ID: uuid.NewV7(), TeamID: in.TeamID, EmailNormalized: in.Email, Role: in.Role,
			InvitedByUserID: in.ActorID, Status: public.InvitationPending,
			ExpiresAt: now.Add(7 * 24 * time.Hour), CreatedAt: now,
		},
		DeliveryMode:     mode,
		ManualInvitePath: s.manualInvitePath,
	}, nil
}

func (s *stubTransportService) ResendInvitation(_ context.Context, in public.ResendInvitationInput) (public.IssuedInvitation, error) {
	s.resentInviteID = in.InvitationID
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	mode := s.inviteDeliveryMode
	if mode == "" {
		mode = public.InvitationDeliveryModeEmail
	}
	return public.IssuedInvitation{
		Invitation: public.TeamInvitation{
			ID: in.InvitationID, TeamID: in.TeamID, EmailNormalized: "guest@example.com", Role: public.RoleMember,
			InvitedByUserID: in.ActorID, Status: public.InvitationPending,
			ExpiresAt: now.Add(7 * 24 * time.Hour), CreatedAt: now,
		},
		DeliveryMode:     mode,
		ManualInvitePath: s.manualInvitePath,
	}, nil
}

func (s *stubTransportService) ListInvitations(_ context.Context, in public.ListTeamInvitationsInput) (public.ListTeamInvitationsResult, error) {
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

func (s *stubTransportService) InspectInvitation(_ context.Context, in public.InspectInvitationInput) (public.InvitationPreview, error) {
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

func (s *stubTransportService) DeclineInvitation(_ context.Context, in public.RespondInvitationInput) error {
	s.declinedToken = in.Token
	return nil
}

func (s *stubTransportService) ListTeamAPIKeys(_ context.Context, in public.ListTeamAPIKeysInput) (public.ListTeamAPIKeysResult, error) {
	s.lastTeamKeysIn = in
	return public.ListTeamAPIKeysResult{
		Items: []public.TeamAPIKey{{
			ID: uuid.NewV7(), TeamID: in.TeamID, Name: "CI", KeyPrefix: "mc_tk_live_123", Environment: public.EnvLive,
			CreatedByUserID: in.ActorID, CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		}},
		NextPageToken: "next-keys",
	}, nil
}

func (s *stubTransportService) ListPersonalAccessTokens(_ context.Context, in public.ListPersonalAccessTokensInput) (public.ListPersonalAccessTokensResult, error) {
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

func (s *stubTransportService) ListUsers(_ context.Context, in ports.AdminListUsersInput) (ports.AdminListUsersResult, error) {
	s.lastListUsersIn = in
	return ports.AdminListUsersResult{Users: s.users, NextCursor: "next-users"}, nil
}

func (s *stubTransportService) GetUser(_ context.Context, in ports.AdminGetUserInput) (public.User, error) {
	s.lastGetUserIn = in
	if len(s.users) > 0 {
		return s.users[0], nil
	}
	return public.User{}, apperr.New(apperr.KindNotFound, public.CodeUserNotFound, "user not found")
}

func (s *stubTransportService) ListUserTeams(_ context.Context, in ports.AdminListUserTeamsInput) (ports.AdminListUserTeamsResult, error) {
	out := make([]public.Membership, 0, len(s.teams))
	for _, tm := range s.teams {
		out = append(out, public.Membership{
			Team: tm,
			Member: public.TeamMember{
				TeamID: tm.ID, UserID: in.UserID, Role: public.RoleOwner,
				Email: "alice@example.com", DisplayName: "Alice", UserStatus: public.UserActive,
			},
		})
	}
	return ports.AdminListUserTeamsResult{Items: out, NextPageToken: "next-user-teams"}, nil
}

func (s *stubTransportService) SuspendUser(_ context.Context, userID public.UserID, _ string) (public.User, int32, error) {
	return public.User{ID: userID, Status: public.UserSuspended, CreatedAt: time.Now().UTC()}, 2, nil
}

func (s *stubTransportService) UnsuspendUser(_ context.Context, userID public.UserID, _ string) (public.User, error) {
	return public.User{ID: userID, Status: public.UserActive, CreatedAt: time.Now().UTC()}, nil
}

func (s *stubTransportService) RevokeUserSessions(_ context.Context, _ public.UserID, _ string) (int32, error) {
	return 3, nil
}

func (s *stubTransportService) ListTeams(_ context.Context, in ports.AdminListTeamsInput) (ports.AdminListTeamsResult, error) {
	s.lastListTeamsIn = in
	out := make([]public.Team, 0, len(s.teams))
	for _, tm := range s.teams {
		out = append(out, tm)
	}
	return ports.AdminListTeamsResult{Teams: out, NextCursor: "next-teams"}, nil
}

func (s *stubTransportService) GetTeam(_ context.Context, teamID public.TeamID) (public.Team, error) {
	tm, ok := s.teams[teamID]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return tm, nil
}

func (s stubAdminTeamService) ListTeamMembers(_ context.Context, in ports.AdminListTeamMembersInput) (ports.AdminListTeamMembersResult, error) {
	tm, ok := s.teams[in.TeamID]
	if !ok {
		return ports.AdminListTeamMembersResult{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return ports.AdminListTeamMembersResult{
		Items: []public.TeamMember{{
			TeamID: in.TeamID, UserID: tm.CreatedBy, Role: public.RoleOwner,
			Email: "alice@example.com", DisplayName: "Alice", UserStatus: public.UserActive,
		}},
		NextPageToken: "next-members",
	}, nil
}

func (s *stubTransportService) SuspendTeam(_ context.Context, teamID public.TeamID, _ string) (public.Team, error) {
	tm := s.teams[teamID]
	tm.Status = public.TeamSuspended
	s.teams[teamID] = tm
	return tm, nil
}

func (s *stubTransportService) UnsuspendTeam(_ context.Context, teamID public.TeamID, _ string) (public.Team, error) {
	tm := s.teams[teamID]
	tm.Status = public.TeamActive
	s.teams[teamID] = tm
	return tm, nil
}

func (s *stubTransportService) ListWaitlistEntries(_ context.Context, in public.ListWaitlistInput) (public.ListWaitlistResult, error) {
	s.lastWaitlistIn = in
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
		NextPageToken: "wl-next",
	}, nil
}

func (s *stubTransportService) DecideWaitlistEntry(_ context.Context, in public.DecideWaitlistInput) (public.WaitlistEntry, error) {
	s.lastDecideWaitlist = in
	now := time.Now().UTC()
	status := public.WaitlistRejected
	if in.Approved {
		status = public.WaitlistApproved
	}
	return public.WaitlistEntry{
		ID:               in.EntryID,
		EmailNormalized:  "wait@example.com",
		Status:           status,
		PermanentBlock:   !in.Approved && in.Permanent,
		DecidedByStaffID: &in.StaffID,
		DecisionReason:   in.Reason,
		CreatedAt:        now,
		UpdatedAt:        now,
	}, nil
}

func (s *stubTransportService) ListAuthSecurityEvents(_ context.Context, in ports.AdminListAuthSecurityEventsInput) (ports.AdminListAuthSecurityEventsResult, error) {
	s.lastSecIn = in
	id := uuid.NewV7()
	teamUUID := uuid.NewV7()
	return ports.AdminListAuthSecurityEventsResult{
		Events: []ports.AuthSecurityEvent{{
			ID: id, OccurredAt: time.Now().UTC(), ActorType: "STAFF", ActorID: &id,
			ImpersonatorStaffID: &id, ContextTeamID: &teamUUID,
			Action: "iam.staff.user.suspend", TargetType: "USER", TargetID: id.String(), Outcome: "success",
			RequestID: in.RequestID, TraceID: in.TraceID,
		}},
		NextCursor: "next-sec",
	}, nil
}

func (s *stubTransportService) GetAdmissionSettings(context.Context) (public.AdmissionSettings, error) {
	return public.AdmissionSettings{
		EffectiveMode:  public.AdmissionOpen,
		ConfiguredMode: public.AdmissionOpen,
	}, nil
}

func (s *stubTransportService) UpdateAdmissionSettings(_ context.Context, in public.UpdateAdmissionSettingsInput) (public.AdmissionSettings, error) {
	now := time.Now().UTC()
	out := public.AdmissionSettings{
		EffectiveMode:    public.AdmissionOpen,
		ConfiguredMode:   public.AdmissionOpen,
		UpdatedByStaffID: new(in.StaffID),
		UpdatedAt:        now,
	}
	if !in.ClearOverride && in.AdmissionMode.Valid() {
		m := in.AdmissionMode
		out.EffectiveMode = m
		out.OverrideMode = &m
		out.Overridden = true
	}
	return out, nil
}

func (s *stubTransportService) ListStaffUsers(_ context.Context, in ports.AdminListStaffUsersInput) (ports.AdminListStaffUsersResult, error) {
	s.lastListStaffIn = in
	return ports.AdminListStaffUsersResult{StaffUsers: s.staffUsers, NextCursor: "next-staff"}, nil
}

func (s *stubTransportService) CreateStaffUser(_ context.Context, in ports.AdminCreateStaffUserInput) (public.StaffUser, error) {
	s.lastCreateStaff = in
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: uuid.NewV7(), Email: in.Email, DisplayName: in.DisplayName, Role: in.Role,
		Status: public.StaffStatusActive, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (s *stubTransportService) UpdateStaffUserStatus(_ context.Context, id uuid.UUID, status, reason string) (public.StaffUser, error) {
	s.lastStaffStatus.id, s.lastStaffStatus.status, s.lastStaffStatus.reason = id, status, reason
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: id, Email: "ops@memoh.ai", DisplayName: "Ops Staff", Role: public.StaffOps, Status: status,
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now,
	}, nil
}

func (s *stubTransportService) UpdateStaffUserRole(_ context.Context, id uuid.UUID, role, reason string) (public.StaffUser, error) {
	s.lastStaffRole.id, s.lastStaffRole.role, s.lastStaffRole.reason = id, role, reason
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: id, Email: "ops@memoh.ai", DisplayName: "Ops Staff", Role: role, Status: public.StaffStatusActive,
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now,
	}, nil
}

func (s *stubTransportService) RevokeStaffSessions(_ context.Context, id uuid.UUID, _ string) (int32, error) {
	s.lastRevokedStaff = id
	return 4, nil
}

func (s *stubTransportService) StartStaffAuth(_ context.Context, providerName, _ string) (public.OAuthStart, error) {
	s.lastStaffProvider = providerName
	return public.OAuthStart{
		AuthorizeURL:   s.staffStartURLByPrv[providerName],
		BrowserBinding: "staff-binding-token-123456789012",
	}, nil
}

func (s *stubTransportService) FinishStaffOIDC(_ context.Context, in public.OAuthCallbackInput) (public.StaffLogin, bool, error) {
	s.lastStaffIn = in
	return s.staffLoginResult, true, nil
}

func (s *stubTransportService) GetStaffMe(_ context.Context, staffID, _ uuid.UUID) (public.StaffUser, error) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	return public.StaffUser{
		ID: staffID, Email: "sa@memoh.ai", DisplayName: "Super Admin", Role: public.StaffSuperadmin,
		Status: public.StaffStatusActive, CreatedAt: now.Add(-time.Hour), UpdatedAt: now,
	}, nil
}

func (s *stubTransportService) BreakGlassLogin(_ context.Context, _ public.BreakGlassInput) (public.StaffLogin, error) {
	return s.breakGlassResult, nil
}

func (s *stubTransportService) ResolveAccess(_ context.Context, in ports.ResolveAccessInput) (ports.ResolveAccessResult, error) {
	return ports.ResolveAccessResult{
		Valid: true, Allowed: in.BearerToken == "good", Plane: authctx.PlaneMachine,
		CredentialKind: authctx.CredentialTeamAPIKey, CredentialID: uuid.NewV7().String(),
		TeamID: in.TeamID.String(), TeamStatus: string(public.TeamActive), Permissions: []string{string(public.PermTeamRead)},
		CacheTTLSeconds: 15,
	}, nil
}

func (s *stubTransportService) services(providers *iamspi.IdentityProviderRegistry) transport.Services {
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
		AdminTeam:         stubAdminTeamService{s},
		Authz:             s,
		Providers:         providers,
	}
}
