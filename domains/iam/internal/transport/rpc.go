// Package transport mounts customer, staff, and internal ConnectRPC services and OAuth/email HTTP routes for IAM.
package transport

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamauthzv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/authz/v1/iamauthzv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	defaultMFATicketTTL = time.Duration(shared.DefaultFactorChallengeTTLMinutes) * time.Minute

	serviceNameAuth       = "AuthService"
	serviceNameAccount    = "AccountService"
	serviceNameTeam       = "TeamService"
	serviceNameCredential = "CredentialService"
	serviceNameStaff      = "StaffService"
	serviceNameAuthz      = "AuthzService"
)

// AuthIdentityService is the narrow identity sub-service contract used by AuthHandler.
type AuthIdentityService interface {
	SendEmailOTP(ctx context.Context, in public.SendEmailOTPInput, acceptLang string) (public.SendEmailOTPResult, error)
	VerifyEmailOTP(ctx context.Context, in public.VerifyEmailOTPInput) (public.LoginResult, error)
	RegisterWithPassword(ctx context.Context, in public.RegisterWithPasswordInput) (public.LoginResult, error)
	LoginWithPassword(ctx context.Context, in public.LoginWithPasswordInput) (public.LoginResult, error)
	SubmitWaitlist(ctx context.Context, in public.SubmitWaitlistInput, acceptLang string) error
	Logout(ctx context.Context, userID public.UserID, currentID uuid.UUID) error
}

// AuthFactorService is the narrow factor sub-service contract used by AuthHandler.
type AuthFactorService interface {
	BeginPasskeyLogin(ctx context.Context, clientIP string) (public.WebAuthnOptions, error)
	FinishPasskeyLogin(ctx context.Context, challengeID uuid.UUID, rawJSON string, client public.LoginClient) (public.LoginResult, error)
	VerifyMFAChallenge(ctx context.Context, proof public.MFAProof, client public.LoginClient) (public.LoginResult, error)
	BeginPasskeyMFAChallenge(ctx context.Context, ticket, clientIP string) (public.WebAuthnOptions, error)
	FinishPasskeyMFAChallenge(ctx context.Context, ticket string, challengeID uuid.UUID, assertion string, client public.LoginClient) (public.LoginResult, error)
}

// AuthFederationService is the narrow federation sub-service contract used by AuthHandler and OAuth routes.
type AuthFederationService interface {
	StartOAuth(ctx context.Context, providerName, returnTo, invite, locale, clientIP, acceptLang string) (public.OAuthStart, error)
	FinishOAuth(ctx context.Context, in public.OAuthCallbackInput) (result public.OAuthLogin, consumed bool, err error)
	StartDeviceAuthorization(ctx context.Context, in public.DeviceStartInput) (public.DeviceStart, error)
	InspectDeviceAuthorization(ctx context.Context, actor public.SessionActor, rawUserCode, clientIP string) (public.DeviceDetails, error)
	ApproveDeviceAuthorization(ctx context.Context, actor public.SessionActor, rawUserCode string, overrideTeam *public.TeamID, clientIP string) error
	DenyDeviceAuthorization(ctx context.Context, actor public.SessionActor, rawUserCode, clientIP string) error
	PollDeviceToken(ctx context.Context, rawDeviceCode, clientIP string) (public.IssuedPersonalAccessToken, error)
}

// AccountIdentityService is the narrow identity sub-service contract used by AccountHandler.
type AccountIdentityService interface {
	GetMe(ctx context.Context, userID public.UserID, sessionID uuid.UUID) (public.User, *time.Time, error)
	UpdateMyProfile(ctx context.Context, in public.UpdateMyProfileInput) (public.User, error)
	DeleteMyAccount(ctx context.Context, actor public.SessionActor) error
	ListSessions(ctx context.Context, userID public.UserID, currentID uuid.UUID) ([]public.SessionView, error)
	RevokeSession(ctx context.Context, userID public.UserID, id uuid.UUID) error
	RevokeOtherSessions(ctx context.Context, userID public.UserID, currentID uuid.UUID) error
	BeginEmailChange(ctx context.Context, actor public.SessionActor, newEmail, clientIP string) (public.EmailChange, error)
	GetPendingEmailChange(ctx context.Context, userID public.UserID) (public.PendingEmailChange, bool, error)
	ConfirmEmailChange(ctx context.Context, actor public.SessionActor, proof public.EmailChangeProof) (public.RotatedSession, error)
	AbortPendingEmailChange(ctx context.Context, actor public.SessionActor) error
	CancelEmailChange(ctx context.Context, token, clientIP string) error
	ChangePassword(ctx context.Context, in public.ChangePasswordInput) error
}

// AccountFactorService is the narrow factor sub-service contract used by AccountHandler.
type AccountFactorService interface {
	BeginPasskeyRegistration(ctx context.Context, actor public.SessionActor) (public.WebAuthnOptions, error)
	FinishPasskeyRegistration(ctx context.Context, actor public.SessionActor, challengeID uuid.UUID, nickname, rawJSON string) (public.Passkey, error)
	ListPasskeys(ctx context.Context, actor public.SessionActor) ([]public.Passkey, error)
	RenamePasskey(ctx context.Context, actor public.SessionActor, id uuid.UUID, name string) (public.Passkey, error)
	DeletePasskey(ctx context.Context, actor public.SessionActor, id uuid.UUID) error
	GetMFAStatus(ctx context.Context, actor public.SessionActor) (public.MFAStatus, error)
	BeginTOTPEnrollment(ctx context.Context, actor public.SessionActor) (public.TOTPEnrollment, error)
	ConfirmTOTPEnrollment(ctx context.Context, actor public.SessionActor, code string) ([]string, error)
	DisableTOTP(ctx context.Context, actor public.SessionActor) error
	RegenerateRecoveryCodes(ctx context.Context, actor public.SessionActor) ([]string, error)
	BeginStepUp(ctx context.Context, actor public.SessionActor, clientIP string) (public.StepUpOptions, error)
	VerifyStepUp(ctx context.Context, actor public.SessionActor, proof public.StepUpProof) error
	BeginPasskeyStepUp(ctx context.Context, actor public.SessionActor) (public.WebAuthnOptions, error)
	FinishPasskeyStepUp(ctx context.Context, actor public.SessionActor, challengeID uuid.UUID, assertion string) error
}

// AccountFederationService is the narrow federation sub-service contract used by AccountHandler.
type AccountFederationService interface {
	BeginOAuthLink(ctx context.Context, actor public.SessionActor, providerName, returnTo string) (public.OAuthStart, error)
	ListOAuthIdentities(ctx context.Context, actor public.SessionActor) ([]public.OAuthIdentity, error)
	UnlinkOAuthIdentity(ctx context.Context, actor public.SessionActor, providerName string) error
}

// TeamService is the narrow team sub-service contract used by TeamHandler.
type TeamService interface {
	GetCurrentTeam(ctx context.Context, teamID public.TeamID) (public.Team, public.Role, error)
	ListMyTeams(ctx context.Context, actor public.UserID, statuses []public.TeamStatus) ([]public.Membership, error)
	CreateTeam(ctx context.Context, in public.CreateTeamInput) (public.Membership, error)
	UpdateTeam(ctx context.Context, in public.UpdateTeamInput) (public.Team, error)
	ScheduleTeamDeletion(ctx context.Context, actor public.TeamActor) (public.Team, error)
	RestoreTeam(ctx context.Context, actor public.TeamActor) (public.Team, error)
	LeaveTeam(ctx context.Context, actor public.TeamActor) error
	TransferOwnership(ctx context.Context, in public.TeamMemberInput) (public.TeamMember, error)
	ListTeamMembers(ctx context.Context, in public.ListTeamMembersInput) (public.ListTeamMembersResult, error)
	UpdateMemberRole(ctx context.Context, in public.UpdateMemberRoleInput) (public.TeamMember, error)
	RemoveMember(ctx context.Context, in public.TeamMemberInput) error
	CreateInvitation(ctx context.Context, in public.CreateInvitationInput) (public.IssuedInvitation, error)
	ListInvitations(ctx context.Context, in public.ListTeamInvitationsInput) (public.ListTeamInvitationsResult, error)
	ResendInvitation(ctx context.Context, in public.ResendInvitationInput) (public.IssuedInvitation, error)
	RevokeInvitation(ctx context.Context, in public.RevokeInvitationInput) (public.TeamInvitation, error)
	InspectInvitation(ctx context.Context, in public.InspectInvitationInput) (public.InvitationPreview, error)
	AcceptInvitation(ctx context.Context, in public.RespondInvitationInput) (public.Membership, error)
	DeclineInvitation(ctx context.Context, in public.RespondInvitationInput) error
}

// CredentialService is the narrow credential sub-service contract used by CredentialHandler.
type CredentialService interface {
	CreateTeamAPIKey(ctx context.Context, in public.CreateTeamAPIKeyInput) (public.IssuedTeamAPIKey, error)
	ListTeamAPIKeys(ctx context.Context, in public.ListTeamAPIKeysInput) (public.ListTeamAPIKeysResult, error)
	RotateTeamAPIKey(ctx context.Context, actor public.TeamActor, in public.RotateCredentialInput) (public.IssuedTeamAPIKey, error)
	RevokeTeamAPIKey(ctx context.Context, actor public.TeamActor, id uuid.UUID) error
	CreatePersonalAccessToken(ctx context.Context, in public.CreatePersonalAccessTokenInput) (public.IssuedPersonalAccessToken, error)
	ListPersonalAccessTokens(ctx context.Context, in public.ListPersonalAccessTokensInput) (public.ListPersonalAccessTokensResult, error)
	RotatePersonalAccessToken(ctx context.Context, user public.UserID, in public.RotateCredentialInput) (public.IssuedPersonalAccessToken, error)
	RevokePersonalAccessToken(ctx context.Context, user public.UserID, id uuid.UUID) error
}

// AdminAccountService is the narrow admin account contract used by AdminAccountHandler.
type AdminAccountService interface {
	ListUsers(ctx context.Context, in ports.AdminListUsersInput) (ports.AdminListUsersResult, error)
	GetUser(ctx context.Context, in ports.AdminGetUserInput) (public.User, error)
	ListUserTeams(ctx context.Context, in ports.AdminListUserTeamsInput) (ports.AdminListUserTeamsResult, error)
	SuspendUser(ctx context.Context, userID public.UserID, reason string) (public.User, int32, error)
	UnsuspendUser(ctx context.Context, userID public.UserID, reason string) (public.User, error)
	RevokeUserSessions(ctx context.Context, userID public.UserID, reason string) (int32, error)
}

// AdminAuthService is the narrow admin auth/waitlist/security-event contract used by AdminAuthHandler.
type AdminAuthService interface {
	ListWaitlistEntries(ctx context.Context, in public.ListWaitlistInput) (public.ListWaitlistResult, error)
	DecideWaitlistEntry(ctx context.Context, in public.DecideWaitlistInput) (public.WaitlistEntry, error)
	ListAuthSecurityEvents(ctx context.Context, in ports.AdminListAuthSecurityEventsInput) (ports.AdminListAuthSecurityEventsResult, error)
}

// AdminStaffService is the narrow staff auth and directory contract used by AdminStaffHandler.
type AdminStaffService interface {
	ListStaffUsers(ctx context.Context, in ports.AdminListStaffUsersInput) (ports.AdminListStaffUsersResult, error)
	CreateStaffUser(ctx context.Context, in ports.AdminCreateStaffUserInput) (public.StaffUser, error)
	UpdateStaffUserStatus(ctx context.Context, staffID uuid.UUID, status, reason string) (public.StaffUser, error)
	UpdateStaffUserRole(ctx context.Context, staffID uuid.UUID, role, reason string) (public.StaffUser, error)
	RevokeStaffSessions(ctx context.Context, staffID uuid.UUID, reason string) (int32, error)
}

// StaffAuthService is the narrow staff OIDC/break-glass/session contract used by AdminStaffHandler.
type StaffAuthService interface {
	StartStaffOIDC(ctx context.Context, clientIP string) (public.OAuthStart, error)
	StartStaffAuth(ctx context.Context, providerName, clientIP string) (public.OAuthStart, error)
	FinishStaffOIDC(ctx context.Context, in public.OAuthCallbackInput) (result public.StaffLogin, consumed bool, err error)
	BreakGlassLogin(ctx context.Context, in public.BreakGlassInput) (public.StaffLogin, error)
	GetStaffMe(ctx context.Context, staffID, sessionID uuid.UUID) (public.StaffUser, error)
	StaffLogout(ctx context.Context, staffID, sessionID uuid.UUID) error
}

// AdminTeamService is the narrow admin team lifecycle contract used by AdminTeamHandler.
type AdminTeamService interface {
	ListTeams(ctx context.Context, in ports.AdminListTeamsInput) (ports.AdminListTeamsResult, error)
	GetTeam(ctx context.Context, teamID public.TeamID) (public.Team, error)
	ListTeamMembers(ctx context.Context, in ports.AdminListTeamMembersInput) (ports.AdminListTeamMembersResult, error)
	SuspendTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, error)
	UnsuspendTeam(ctx context.Context, teamID public.TeamID, reason string) (public.Team, error)
}

// AuthzService is the narrow internal verification contract used by AuthzHandler.
type AuthzService interface {
	ResolveAccess(ctx context.Context, in ports.ResolveAccessInput) (ports.ResolveAccessResult, error)
}

// Services bundles the orthogonal IAM domain service collaborators wired into the 9 transport handlers.
type Services struct {
	AuthIdentity      AuthIdentityService
	AuthFactor        AuthFactorService
	AuthFederation    AuthFederationService
	AccountIdentity   AccountIdentityService
	AccountFactor     AccountFactorService
	AccountFederation AccountFederationService
	Team              TeamService
	Credential        CredentialService
	AdminAccount      AdminAccountService
	AdminAuth         AdminAuthService
	AdminStaff        AdminStaffService
	StaffAuth         StaffAuthService
	AdminTeam         AdminTeamService
	Authz             AuthzService
	Providers         *iamspi.IdentityProviderRegistry
}

// Options controls cookie and redirect route settings for IAM HTTP and ConnectRPC handlers.
type Options struct {
	SessionCookieName        string
	MFATicketTTL             time.Duration
	FrontendBaseURL          string
	AdminFrontendBaseURL     string
	CustomerAuthorizeOrigins []string
	StaffAuthorizeOrigins    []string
	LoginPath                string
	MFAPath                  string
	WaitlistPath             string
	DeviceVerifyPath         string
	EmailChangeCancelPath    string
	EmailChangeResultPath    string
	EmailChangeEnabled       bool
}

// Handlers holds the 9 symmetric ConnectRPC handlers and HTTP federation route mounts for IAM.
type Handlers struct {
	Auth         *AuthHandler
	Account      *AccountHandler
	Team         *TeamHandler
	Credential   *CredentialHandler
	AdminAccount *AdminAccountHandler
	AdminAuth    *AdminAuthHandler
	AdminStaff   *AdminStaffHandler
	AdminTeam    *AdminTeamHandler
	Authz        *AuthzHandler

	oauth     *customerOAuthRoutes
	options   Options
	providers *iamspi.IdentityProviderRegistry
}

// New constructs all 9 symmetric IAM ConnectRPC handlers and HTTP OAuth/email route bindings.
func New(svcs Services, opts Options) *Handlers {
	h := &Handlers{
		Auth:         &AuthHandler{identity: svcs.AuthIdentity, factor: svcs.AuthFactor, federation: svcs.AuthFederation, options: opts},
		Account:      &AccountHandler{identity: svcs.AccountIdentity, factor: svcs.AccountFactor, federation: svcs.AccountFederation, options: opts},
		Team:         &TeamHandler{svc: svcs.Team},
		Credential:   &CredentialHandler{svc: svcs.Credential},
		AdminAccount: &AdminAccountHandler{svc: svcs.AdminAccount},
		AdminAuth:    &AdminAuthHandler{svc: svcs.AdminAuth},
		AdminStaff:   &AdminStaffHandler{admin: svcs.AdminStaff, staffAuth: svcs.StaffAuth, providers: svcs.Providers, options: opts},
		AdminTeam:    &AdminTeamHandler{svc: svcs.AdminTeam},
		Authz:        &AuthzHandler{svc: svcs.Authz},
		oauth:        &customerOAuthRoutes{federation: svcs.AuthFederation, providers: svcs.Providers, options: opts},
		options:      opts,
		providers:    svcs.Providers,
	}
	return h
}

// RegisterPublic mounts the 4 customer-plane memoh.iam.v1 ConnectRPC services plus dynamic OAuth and email-change HTTP routes.
func (h *Handlers) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	h.oauth.register(router)
	if h.options.EmailChangeEnabled {
		h.Account.registerEmailChangeCancelPage(router)
	}
	reg.MountRouter(router, iamv1.File_memoh_iam_v1_auth_proto.Services().ByName(serviceNameAuth), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamv1connect.NewAuthServiceHandler(h.Auth, opts...)
	})
	reg.MountRouter(router, iamv1.File_memoh_iam_v1_account_proto.Services().ByName(serviceNameAccount), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamv1connect.NewAccountServiceHandler(h.Account, opts...)
	})
	reg.MountRouter(router, iamv1.File_memoh_iam_v1_team_proto.Services().ByName(serviceNameTeam), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamv1connect.NewTeamServiceHandler(h.Team, opts...)
	})
	reg.MountRouter(router, iamv1.File_memoh_iam_v1_credential_proto.Services().ByName(serviceNameCredential), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamv1connect.NewCredentialServiceHandler(h.Credential, opts...)
	})
}

// RegisterAdmin mounts the 4 staff-plane memoh.iam.admin.v1 ConnectRPC services plus isolated workforce OIDC HTTP routes.
func (h *Handlers) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	h.AdminStaff.registerStaffOIDC(router)
	reg.MountRouter(router, iamadminv1.File_memoh_iam_admin_v1_account_proto.Services().ByName(serviceNameAccount), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamadminv1connect.NewAccountServiceHandler(h.AdminAccount, opts...)
	})
	reg.MountRouter(router, iamadminv1.File_memoh_iam_admin_v1_auth_proto.Services().ByName(serviceNameAuth), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamadminv1connect.NewAuthServiceHandler(h.AdminAuth, opts...)
	})
	reg.MountRouter(router, iamadminv1.File_memoh_iam_admin_v1_staff_proto.Services().ByName(serviceNameStaff), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamadminv1connect.NewStaffServiceHandler(h.AdminStaff, opts...)
	})
	reg.MountRouter(router, iamadminv1.File_memoh_iam_admin_v1_team_proto.Services().ByName(serviceNameTeam), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamadminv1connect.NewTeamServiceHandler(h.AdminTeam, opts...)
	})
}

// RegisterInternal mounts the internal H2C memoh.iam.authz.v1.AuthzService.
func (h *Handlers) RegisterInternal(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	reg.MountRouter(router, iamauthzv1.File_memoh_iam_authz_v1_authz_proto.Services().ByName(serviceNameAuthz), func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamauthzv1connect.NewAuthzServiceHandler(h.Authz, opts...)
	})
}

func (o Options) mfaTicketTTL() time.Duration {
	if o.MFATicketTTL > 0 {
		return o.MFATicketTTL
	}
	return defaultMFATicketTTL
}

func (o Options) loginPath() string {
	if v := strings.TrimSpace(o.LoginPath); v != "" {
		return v
	}
	return shared.DefaultLoginPath
}

func (o Options) mfaPath() string {
	if v := strings.TrimSpace(o.MFAPath); v != "" {
		return v
	}
	return shared.DefaultMFAPath
}

func (o Options) waitlistPath() string {
	if v := strings.TrimSpace(o.WaitlistPath); v != "" {
		return v
	}
	return shared.DefaultWaitlistPath
}

func (o Options) deviceVerifyPath() string {
	if v := strings.TrimSpace(o.DeviceVerifyPath); v != "" {
		return v
	}
	return shared.DefaultDeviceVerifyPath
}

func (o Options) emailChangeCancelPath() string {
	if v := strings.TrimSpace(o.EmailChangeCancelPath); v != "" {
		return v
	}
	return public.EmailChangeCancelPath
}

func (o Options) emailChangeResultPath() string {
	if v := strings.TrimSpace(o.EmailChangeResultPath); v != "" {
		return v
	}
	return shared.DefaultEmailChangeResultPath
}

func mergeOrigins(groups ...[]string) []string {
	var out []string
	for _, group := range groups {
		for _, raw := range group {
			v := strings.TrimSpace(raw)
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out
}
