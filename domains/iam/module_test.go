package iam_test

import (
	"context"
	"errors"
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
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type expectedRule struct {
	auth       commonv1.AuthRequirement
	permission authctx.Permission
}

type extraSupportContributor struct{}

type stubSystemReadRunner struct {
	calls int
	err   error
}

type stubAdminGlobalReader struct {
	db.GlobalReader
}

type stubModuleProvider struct {
	name  string
	plane iamspi.IdentityPlane
}

func (s *stubSystemReadRunner) WithinSystemRead(_ context.Context, _ func(context.Context, db.GlobalReader) error) error {
	s.calls++
	return s.err
}

func (p stubModuleProvider) Name() string                { return p.name }
func (p stubModuleProvider) Plane() iamspi.IdentityPlane { return p.plane }
func (p stubModuleProvider) CallbackMethod() string      { return http.MethodGet }
func (p stubModuleProvider) AllowsCrossSitePost() bool   { return false }
func (p stubModuleProvider) AuthoritativeEmail() bool    { return true }
func (p stubModuleProvider) AllowsAutoLink() bool        { return true }
func (p stubModuleProvider) AllowedAuthorizeOrigins() []string {
	return []string{"https://idp.example"}
}

func (p stubModuleProvider) ExtractCallbackHints(map[string]string) map[string]string {
	return nil
}

func (p stubModuleProvider) AuthURL(context.Context, string, string, string) (string, error) {
	return "https://idp.example/auth", nil
}

func (p stubModuleProvider) Exchange(context.Context, string, string, string) (iamspi.ExternalAuthIdentity, error) {
	return iamspi.ExternalAuthIdentity{}, nil
}

func TestModuleRegistersConnectProceduresFlagsWorkersGUCsAndExtractsErrors(t *testing.T) {
	t.Parallel()

	killSwitchFlags := flags.NewStore([]flags.Rule{
		{Key: public.FlagTeamCreationPaused, Kind: flags.KindKillSwitch, Scope: flags.ScopeGlobal, Enabled: true, RolloutBasisPt: 10000},
	})
	cfg := iam.DefaultConfig()
	cfg.AdmissionMode = public.AdmissionWaitlist
	mod := iam.New(cfg, iam.Dependencies{Flags: killSwitchFlags})
	t.Cleanup(func() {
		if err := mod.Close(); err != nil {
			t.Errorf("mod.Close() failed: %v", err)
		}
		if err := mod.Close(); err != nil {
			t.Errorf("second mod.Close() failed: %v", err)
		}
	})

	// P0-07: RegisterFlags registers IAM flags and honors YAML AdmissionMode as default.
	flagReg := flags.NewRegistry()
	if err := mod.RegisterFlags(flagReg); err != nil {
		t.Fatalf("RegisterFlags failed: %v", err)
	}
	regDef, ok := flagReg.Lookup(public.FlagRegistrationMode)
	if !ok || regDef.DefaultStringValue == nil || *regDef.DefaultStringValue != string(public.AdmissionWaitlist) {
		t.Fatalf("FlagRegistrationMode default = %+v, want %q", regDef.DefaultStringValue, public.AdmissionWaitlist)
	}

	// RegisterWorkers registers Type 1 purge task + Type 2 periodic cleanup on maintenance queue.
	workerReg := jobs.NewRegistry()
	mod.RegisterWorkers(workerReg)
	if err := workerReg.Validate(5 * time.Minute); err != nil {
		t.Fatalf("workerReg.Validate failed: %v", err)
	}

	// Mount all 9 symmetric ConnectRPC services across the 3 physical planes.
	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	internalReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL)
	pubRouter := httpkit.NewRouter()
	adminRouter := httpkit.NewRouter()
	internalRouter := httpkit.NewRouter()

	mod.RegisterPublic(pubReg, pubRouter)
	mod.RegisterAdmin(adminReg, adminRouter)
	mod.RegisterInternal(internalReg, internalRouter)

	if err := pubReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("pubReg.ValidateAllAnnotated() failed: %v", err)
	}
	if err := adminReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("adminReg.ValidateAllAnnotated() failed: %v", err)
	}
	if err := internalReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("internalReg.ValidateAllAnnotated() failed: %v", err)
	}

	pubRule := expectedRule{auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC}
	reqRule := func(perm authctx.Permission) expectedRule {
		return expectedRule{auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, permission: perm}
	}

	authRules := map[string]expectedRule{
		"SendEmailOTP": pubRule, "VerifyEmailOTP": pubRule,
		"BeginPasskeyLogin": pubRule, "FinishPasskeyLogin": pubRule,
		"VerifyMFAChallenge": pubRule, "BeginPasskeyMFAChallenge": pubRule, "FinishPasskeyMFAChallenge": pubRule,
		"SubmitWaitlist": pubRule, "Logout": reqRule(""),
		"StartDeviceAuthorization": pubRule, "InspectDeviceAuthorization": reqRule(""),
		"ApproveDeviceAuthorization": reqRule(""), "DenyDeviceAuthorization": reqRule(""),
		"PollDeviceToken": pubRule,
	}
	accountRules := map[string]expectedRule{
		"GetMe": reqRule(authctx.SelfRead), "UpdateMyProfile": reqRule(""), "DeleteMyAccount": reqRule(""),
		"ListSessions": reqRule(""), "RevokeSession": reqRule(""), "RevokeOtherSessions": reqRule(""),
		"BeginPasskeyRegistration": reqRule(""), "FinishPasskeyRegistration": reqRule(""),
		"ListPasskeys": reqRule(""), "RenamePasskey": reqRule(""), "DeletePasskey": reqRule(""),
		"GetMFAStatus": reqRule(""), "BeginTOTPEnrollment": reqRule(""), "ConfirmTOTPEnrollment": reqRule(""),
		"DisableTOTP": reqRule(""), "RegenerateRecoveryCodes": reqRule(""),
		"BeginStepUp": reqRule(""), "VerifyStepUp": reqRule(""),
		"BeginPasskeyStepUp": reqRule(""), "FinishPasskeyStepUp": reqRule(""),
		"BeginOAuthLink": reqRule(""), "ListOAuthIdentities": reqRule(""), "UnlinkOAuthIdentity": reqRule(""),
		"BeginEmailChange": reqRule(""), "GetPendingEmailChange": reqRule(""),
		"ConfirmEmailChange": reqRule(""), "AbortPendingEmailChange": reqRule(""), "CancelEmailChange": pubRule,
	}
	teamRules := map[string]expectedRule{
		"GetCurrentTeam": reqRule(public.PermTeamRead), "ListMyTeams": reqRule(authctx.SelfRead), "CreateTeam": reqRule(""),
		"UpdateTeam": reqRule(public.PermTeamWrite), "ScheduleTeamDeletion": reqRule(public.PermTeamDelete), "RestoreTeam": reqRule(public.PermTeamDelete),
		"LeaveTeam": reqRule(public.PermTeamRead), "TransferTeamOwnership": reqRule(public.PermTeamTransfer),
		"ListTeamMembers": reqRule(public.PermMemberRead), "UpdateTeamMemberRole": reqRule(public.PermMemberManage), "RemoveTeamMember": reqRule(public.PermMemberManage),
		"CreateTeamInvitation": reqRule(public.PermInvitationManage), "ListTeamInvitations": reqRule(public.PermMemberRead),
		"ResendTeamInvitation": reqRule(public.PermInvitationManage), "RevokeTeamInvitation": reqRule(public.PermInvitationManage),
		"InspectInvitation": pubRule, "AcceptInvitation": reqRule(""), "DeclineInvitation": reqRule(""),
	}
	credentialRules := map[string]expectedRule{
		"CreateTeamAPIKey": reqRule(public.PermTeamKeyManage), "ListTeamAPIKeys": reqRule(public.PermTeamRead),
		"RotateTeamAPIKey": reqRule(public.PermTeamKeyManage), "RevokeTeamAPIKey": reqRule(public.PermTeamKeyManage),
		"CreatePersonalAccessToken": reqRule(""), "ListPersonalAccessTokens": reqRule(""),
		"RotatePersonalAccessToken": reqRule(""), "RevokePersonalAccessToken": reqRule(""),
	}
	adminAccountRules := map[string]expectedRule{
		"ListUsers": reqRule(authctx.StaffReadOnly), "GetUser": reqRule(authctx.StaffReadOnly),
		"SuspendUser": reqRule(public.PermStaffWrite), "UnsuspendUser": reqRule(public.PermStaffWrite),
		"RevokeUserSessions": reqRule(public.PermStaffWrite),
	}
	adminAuthRules := map[string]expectedRule{
		"ListWaitlistEntries": reqRule(authctx.StaffReadOnly), "ApproveWaitlistEntry": reqRule(public.PermStaffWrite),
		"RejectWaitlistEntry": reqRule(public.PermStaffWrite), "ListAuthSecurityEvents": reqRule(authctx.StaffReadOnly),
	}
	adminStaffRules := map[string]expectedRule{
		"BreakGlassLogin": pubRule, "GetStaffMe": reqRule(""), "StaffLogout": reqRule(""),
		"ListStaffUsers": reqRule(authctx.StaffReadOnly), "CreateStaffUser": reqRule(public.PermStaffGovernanceWrite),
		"UpdateStaffUserStatus": reqRule(public.PermStaffGovernanceWrite), "UpdateStaffUserRole": reqRule(public.PermStaffGovernanceWrite),
		"RevokeStaffSessions": reqRule(public.PermStaffGovernanceWrite),
	}
	adminTeamRules := map[string]expectedRule{
		"ListTeams": reqRule(authctx.StaffReadOnly), "GetTeam": reqRule(authctx.StaffReadOnly),
		"SuspendTeam": reqRule(public.PermStaffWrite), "UnsuspendTeam": reqRule(public.PermStaffWrite),
	}
	internalRules := map[string]expectedRule{
		"ResolveAccess": reqRule(""),
	}

	wantPublicTotal := len(authRules) + len(accountRules) + len(teamRules) + len(credentialRules)
	if total := len(pubReg.Procedures()); total != wantPublicTotal {
		t.Fatalf("public registrar: got %d procedures, want %d", total, wantPublicTotal)
	}
	wantAdminTotal := len(adminAccountRules) + len(adminAuthRules) + len(adminStaffRules) + len(adminTeamRules)
	if total := len(adminReg.Procedures()); total != wantAdminTotal {
		t.Fatalf("admin registrar: got %d procedures, want %d", total, wantAdminTotal)
	}
	if total := len(internalReg.Procedures()); total != len(internalRules) {
		t.Fatalf("internal registrar: got %d procedures, want %d", total, len(internalRules))
	}

	for _, legacy := range []string{
		"/iam.v1.TeamService/AddTeamMember",
		"/iam.v1.IAMService/GetCurrentTeam",
		"/iam.v1.AdminIAMService/ListUsers",
		"/iam.v1.AdminAccountService/ListUsers",
		"/iam.v1.InternalIAMService/ResolveAccess",
		"/iam.v1.InternalCredentialService/ResolveAccess",
		"/memoh.iam.v1.TeamService/AddTeamMember",
	} {
		if _, exists := pubReg.RuleForProcedure(legacy); exists {
			t.Fatalf("legacy procedure %s must not be registered on public registrar", legacy)
		}
		if _, exists := adminReg.RuleForProcedure(legacy); exists {
			t.Fatalf("legacy procedure %s must not be registered on admin registrar", legacy)
		}
		if _, exists := internalReg.RuleForProcedure(legacy); exists {
			t.Fatalf("legacy procedure %s must not be registered on internal registrar", legacy)
		}
	}

	for _, svc := range []struct {
		service string
		reg     *rpckit.ServiceRegistrar
		want    map[string]expectedRule
		plane   commonv1.Plane
	}{
		{"memoh.iam.v1.AuthService", pubReg, authRules, commonv1.Plane_PLANE_CUSTOMER},
		{"memoh.iam.v1.AccountService", pubReg, accountRules, commonv1.Plane_PLANE_CUSTOMER},
		{"memoh.iam.v1.TeamService", pubReg, teamRules, commonv1.Plane_PLANE_CUSTOMER},
		{"memoh.iam.v1.CredentialService", pubReg, credentialRules, commonv1.Plane_PLANE_CUSTOMER},
		{"memoh.iam.admin.v1.AccountService", adminReg, adminAccountRules, commonv1.Plane_PLANE_STAFF},
		{"memoh.iam.admin.v1.AuthService", adminReg, adminAuthRules, commonv1.Plane_PLANE_STAFF},
		{"memoh.iam.admin.v1.StaffService", adminReg, adminStaffRules, commonv1.Plane_PLANE_STAFF},
		{"memoh.iam.admin.v1.TeamService", adminReg, adminTeamRules, commonv1.Plane_PLANE_STAFF},
		{"memoh.iam.authz.v1.AuthzService", internalReg, internalRules, commonv1.Plane_PLANE_INTERNAL},
	} {
		for method, rule := range svc.want {
			procedure := "/" + svc.service + "/" + method
			got, exists := svc.reg.RuleForProcedure(procedure)
			if !exists || got.Plane != svc.plane || got.Auth != rule.auth || got.Permission != rule.permission {
				t.Errorf("%s auth rule: got %+v (exists=%v), want plane=%s auth=%s perm=%q", procedure, got, exists, svc.plane, rule.auth, rule.permission)
			}
		}
	}

	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer member-only" {
				return authctx.AuthContext{
					Plane:          authctx.PlaneCustomer,
					CredentialKind: authctx.CredentialSession,
					ActorID:        uuid.NewV7(),
					TeamID:         uuid.NewV7(),
					Permissions:    public.PermissionsForRole(public.RoleMember),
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
			switch r.Header.Get("Authorization") {
			case "Bearer customer-on-admin":
				return authctx.AuthContext{
					Plane:          authctx.PlaneCustomer,
					CredentialKind: authctx.CredentialSession,
					ActorID:        uuid.NewV7(),
					TeamID:         uuid.NewV7(),
					Permissions:    public.PermissionsForRole(public.RoleOwner),
				}, nil
			case "Bearer staff-ops":
				return authctx.AuthContext{
					Plane:          authctx.PlaneStaff,
					CredentialKind: authctx.CredentialStaffSession,
					ActorID:        uuid.NewV7(),
					SessionID:      uuid.NewV7().String(),
					StaffRole:      public.StaffOps,
					Permissions:    public.StaffPermissions(public.StaffOps),
				}, nil
			default:
				return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
			}
		}),
		nil,
	))
	adminSrv.Start()

	authClient := iamv1connect.NewAuthServiceClient(pubSrv.Client(), pubSrv.URL)
	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.Client(), pubSrv.URL)
	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.Client(), adminSrv.URL)

	// Invalid email on public SubmitWaitlist -> CodeInvalidArgument + ErrorDetail iam.invalid_input.
	_, err := authClient.SubmitWaitlist(t.Context(), connect.NewRequest(&iamv1.SubmitWaitlistRequest{
		Email:       "not-an-email",
		DisplayName: "Ada",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid email SubmitWaitlist code = %v, want %v", connect.CodeOf(err), connect.CodeInvalidArgument)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != public.CodeInvalidInput {
		t.Fatalf("expected ErrorDetail %q, got %+v (ok=%v)", public.CodeInvalidInput, ed, ok)
	}

	// Valid CreateTeam when kill-switch flag is active -> CodePermissionDenied + ErrorDetail iam.registration_disabled.
	createReq := connect.NewRequest(&iamv1.CreateTeamRequest{Slug: "ada-team", DisplayName: "Ada Team"})
	createReq.Header().Set("Authorization", "Bearer member-only")
	_, err = teamClient.CreateTeam(t.Context(), createReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("disabled CreateTeam code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != public.CodeRegistrationDisabled {
		t.Fatalf("expected ErrorDetail %q, got %+v (ok=%v)", public.CodeRegistrationDisabled, ed, ok)
	}

	// Unauthenticated GetCurrentTeam -> CodeUnauthenticated.
	_, err = teamClient.GetCurrentTeam(t.Context(), connect.NewRequest(&iamv1.GetCurrentTeamRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated GetCurrentTeam code = %v, want %v", connect.CodeOf(err), connect.CodeUnauthenticated)
	}

	// MEMBER role calling CreateTeamInvitation -> CodePermissionDenied + required_permission=iam:invitation:manage (P0-12).
	inviteReq := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{Email: "colleague@example.com", Role: "MEMBER"})
	inviteReq.Header().Set("Authorization", "Bearer member-only")
	_, err = teamClient.CreateTeamInvitation(t.Context(), inviteReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("MEMBER CreateTeamInvitation code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetMetadata()["required_permission"] != string(public.PermInvitationManage) {
		t.Fatalf("expected required_permission=%s in ErrorDetail, got %+v", public.PermInvitationManage, ed)
	}

	// MEMBER role calling UpdateTeam -> CodePermissionDenied + required_permission=iam:team:write.
	newName := "Renamed"
	updateReq := connect.NewRequest(&iamv1.UpdateTeamRequest{DisplayName: &newName})
	updateReq.Header().Set("Authorization", "Bearer member-only")
	_, err = teamClient.UpdateTeam(t.Context(), updateReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("MEMBER UpdateTeam code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetMetadata()["required_permission"] != string(public.PermTeamWrite) {
		t.Fatalf("expected required_permission=%s in ErrorDetail, got %+v", public.PermTeamWrite, ed)
	}

	// Customer principal rejected on memoh.iam.admin.v1.AccountService.ListUsers -> CodePermissionDenied (auth.staff_only).
	adminReq := connect.NewRequest(&iamadminv1.ListUsersRequest{Limit: 10})
	adminReq.Header().Set("Authorization", "Bearer customer-on-admin")
	_, err = adminAccountClient.ListUsers(t.Context(), adminReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("customer on admin AccountService code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != "auth.staff_only" {
		t.Fatalf("expected ErrorDetail auth.staff_only, got %+v (ok=%v)", ed, ok)
	}

	// C2: OPS staff MUST be denied 403 (required_permission=staff:governance:write) on all staff governance RPCs.
	adminStaffClient := iamadminv1connect.NewStaffServiceClient(adminSrv.Client(), adminSrv.URL)
	targetStaffID := public.NewStaffID().String()
	opsGovCalls := []struct {
		name string
		call func() error
	}{
		{"UpdateStaffUserStatus", func() error {
			req := connect.NewRequest(&iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: targetStaffID, Status: "DISABLED", Reason: "escalate"})
			req.Header().Set("Authorization", "Bearer staff-ops")
			_, e := adminStaffClient.UpdateStaffUserStatus(t.Context(), req)
			return e
		}},
		{"CreateStaffUser", func() error {
			req := connect.NewRequest(&iamadminv1.CreateStaffUserRequest{Email: "rogue@memoh.ai", Role: "SUPERADMIN", Reason: "escalate"})
			req.Header().Set("Authorization", "Bearer staff-ops")
			_, e := adminStaffClient.CreateStaffUser(t.Context(), req)
			return e
		}},
		{"UpdateStaffUserRole", func() error {
			req := connect.NewRequest(&iamadminv1.UpdateStaffUserRoleRequest{StaffUserId: targetStaffID, Role: "SUPERADMIN", Reason: "escalate"})
			req.Header().Set("Authorization", "Bearer staff-ops")
			_, e := adminStaffClient.UpdateStaffUserRole(t.Context(), req)
			return e
		}},
		{"RevokeStaffSessions", func() error {
			req := connect.NewRequest(&iamadminv1.RevokeStaffSessionsRequest{StaffUserId: targetStaffID, Reason: "escalate"})
			req.Header().Set("Authorization", "Bearer staff-ops")
			_, e := adminStaffClient.RevokeStaffSessions(t.Context(), req)
			return e
		}},
	}
	for _, tc := range opsGovCalls {
		opsErr := tc.call()
		if connect.CodeOf(opsErr) != connect.CodePermissionDenied {
			t.Fatalf("C2: OPS %s code = %v, want %v", tc.name, connect.CodeOf(opsErr), connect.CodePermissionDenied)
		}
		if ed, ok := rpckit.ExtractErrorDetail(opsErr); !ok || ed.GetMetadata()["required_permission"] != string(public.PermStaffGovernanceWrite) {
			t.Fatalf("C2: OPS %s ErrorDetail = %+v, want required_permission=%s", tc.name, ed, public.PermStaffGovernanceWrite)
		}
	}
}

func (extraSupportContributor) ExtraTeamPermissions(public.Role) []authctx.Permission { return nil }

func (extraSupportContributor) ExtraStaffPermissions(public.StaffRole) []authctx.Permission {
	return nil
}

func (extraSupportContributor) ExtraAccountPermissions() []authctx.Permission      { return nil }
func (extraSupportContributor) SuspendedLifelinePermissions() []authctx.Permission { return nil }

func (extraSupportContributor) ExtraStaffRoles() []iamspi.StaffRoleSpec {
	return []iamspi.StaffRoleSpec{
		{Name: "SUPPORT", Priority: 30, Permissions: []authctx.Permission{authctx.StaffReadOnly, "staff:support:write"}},
	}
}

func TestValidateStaffAuthConfigCustomRolesGuardrails(t *testing.T) {
	t.Parallel()

	baseOIDC := func() iam.StaffOIDCConfig {
		return iam.StaffOIDCConfig{
			Enabled:      true,
			IssuerURL:    "https://idp.example.com",
			ClientID:     "staff-client",
			ClientSecret: config.NewSecret("super-secret-oidc-value"),
			GroupRoleMapping: map[string]string{
				"eng-readonly": public.StaffReadOnly,
				"eng-triage":   "CUSTOM_TRIAGE",
			},
		}
	}

	// Happy path: valid custom role using known atomic staff:* permissions + OIDC group mapping closed loop.
	validCfg := iam.DefaultConfig()
	validCfg.StaffAuth.OIDC = baseOIDC()
	validCfg.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
		{Name: "CUSTOM_TRIAGE", Priority: 40, Permissions: []string{string(authctx.StaffReadOnly), "staff:billing:read"}},
	}
	mod := iam.New(validCfg, iam.Dependencies{})
	t.Cleanup(func() { _ = mod.Close() })
	if err := mod.ValidateStaffAuthConfig([]authctx.Permission{"staff:billing:read"}); err != nil {
		t.Fatalf("expected valid custom_roles to pass ValidateStaffAuthConfig: %v", err)
	}
	// Idempotent second call succeeds cleanly.
	if err := mod.ValidateStaffAuthConfig([]authctx.Permission{"staff:billing:read"}); err != nil {
		t.Fatalf("expected idempotent ValidateStaffAuthConfig to succeed: %v", err)
	}

	// Guardrail 1a: cannot override built-in OSS staff roles (READONLY/OPS/SUPERADMIN).
	for _, builtIn := range []string{public.StaffReadOnly, public.StaffOps, public.StaffSuperadmin} {
		cfg := iam.DefaultConfig()
		cfg.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
			{Name: builtIn, Priority: 99, Permissions: []string{string(authctx.StaffReadOnly)}},
		}
		m := iam.New(cfg, iam.Dependencies{})
		t.Cleanup(func() { _ = m.Close() })
		if err := m.ValidateStaffAuthConfig(nil); err == nil {
			t.Errorf("Guardrail 1: expected overriding built-in role %q to fail", builtIn)
		}
	}

	// Guardrail 1b: cannot override SPI PermissionContributor ExtraStaffRoles (e.g. Cloud SUPPORT).
	overrideExtCfg := iam.DefaultConfig()
	overrideExtCfg.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
		{Name: "SUPPORT", Priority: 35, Permissions: []string{string(authctx.StaffReadOnly)}},
	}
	extMod := iam.New(overrideExtCfg, iam.Dependencies{
		Extension: iamspi.Extension{
			PermissionContributors: []iamspi.PermissionContributor{extraSupportContributor{}},
		},
	})
	t.Cleanup(func() { _ = extMod.Close() })
	if err := extMod.ValidateStaffAuthConfig(nil); err == nil {
		t.Fatal("Guardrail 1: expected overriding SPI contributor role SUPPORT to fail")
	}

	// Guardrail 2: reject typo or unknown/unmounted Cloud permission in pure OSS.
	for _, badPerm := range []string{"staff:biling:write", "staff:billing:write"} {
		cfg := iam.DefaultConfig()
		cfg.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
			{Name: "CUSTOM_BILLING", Priority: 25, Permissions: []string{string(authctx.StaffReadOnly), badPerm}},
		}
		m := iam.New(cfg, iam.Dependencies{})
		t.Cleanup(func() { _ = m.Close() })
		if err := m.ValidateStaffAuthConfig([]authctx.Permission{authctx.StaffReadOnly, public.PermStaffWrite}); err == nil {
			t.Errorf("Guardrail 2: expected unknown permission %q to fail", badPerm)
		}
	}

	// Guardrail 3: when OIDC.Enabled == true, every group_role_mapping target must exist in StaffRoleRegistry.
	unmappedCfg := iam.DefaultConfig()
	unmappedCfg.StaffAuth.OIDC = baseOIDC()
	unmappedCfg.StaffAuth.OIDC.GroupRoleMapping["ghost-group"] = "NON_EXISTENT_ROLE"
	unmappedCfg.StaffAuth.CustomRoles = []iam.StaffRoleConfig{
		{Name: "CUSTOM_TRIAGE", Priority: 40, Permissions: []string{string(authctx.StaffReadOnly)}},
	}
	unmappedMod := iam.New(unmappedCfg, iam.Dependencies{})
	t.Cleanup(func() { _ = unmappedMod.Close() })
	if err := unmappedMod.ValidateStaffAuthConfig(nil); err == nil {
		t.Fatal("Guardrail 3: expected unregistered group_role_mapping target to fail when OIDC enabled")
	}

	// Guardrail 3 does not fire when OIDC.Enabled == false.
	disabledOIDCCfg := unmappedCfg
	disabledOIDCCfg.StaffAuth.OIDC.Enabled = false
	disabledMod := iam.New(disabledOIDCCfg, iam.Dependencies{})
	t.Cleanup(func() { _ = disabledMod.Close() })
	if err := disabledMod.ValidateStaffAuthConfig(nil); err != nil {
		t.Fatalf("expected disabled OIDC to skip Guardrail 3 group_role_mapping check: %v", err)
	}
}

func TestModuleStateMetricsPrefersSystemReaderAndExposesRegisteredAuthMethods(t *testing.T) {
	t.Parallel()

	// 1. State metrics sampler prefers SystemReader over AdminReader.
	sentinel := errors.New("system-read-invoked")
	sysReader := &stubSystemReadRunner{err: sentinel}
	mod := iam.New(iam.DefaultConfig(), iam.Dependencies{
		SystemReader: sysReader,
		AdminReader:  stubAdminGlobalReader{},
	})
	t.Cleanup(func() { _ = mod.Close() })

	if err := mod.SampleMetricsOnce(t.Context()); !errors.Is(err, sentinel) || sysReader.calls != 1 {
		t.Fatalf("SampleMetricsOnce = %v (sysReader.calls=%d), want sentinel %v and 1 call", err, sysReader.calls, sentinel)
	}

	// 2. RegisteredOAuthProviders and CustomerAuthMethods reflect open-set SPI customer providers only.
	cfg := iam.DefaultConfig()
	cfg.OAuth.Google.Enabled = true
	cfg.OAuth.Google.ClientID = "google-cid"
	cfg.OAuth.Google.ClientSecret = config.NewSecret("google-secret")
	extMod := iam.New(cfg, iam.Dependencies{
		Extension: iamspi.Extension{
			IdentityProviders: []iamspi.IdentityProvider{
				stubModuleProvider{name: "corp_sso", plane: iamspi.IdentityPlaneCustomer},
				stubModuleProvider{name: "corp_staff", plane: iamspi.IdentityPlaneStaff},
			},
		},
	})
	t.Cleanup(func() { _ = extMod.Close() })

	wantProviders := []string{"corp_sso", "google"}
	if got := extMod.RegisteredOAuthProviders(); !slices.Equal(got, wantProviders) {
		t.Fatalf("RegisteredOAuthProviders() = %v, want %v", got, wantProviders)
	}
	wantMethods := []string{"email_otp", "passkey", "oauth_corp_sso", "oauth_google"}
	if got := extMod.CustomerAuthMethods(); !slices.Equal(got, wantMethods) {
		t.Fatalf("CustomerAuthMethods() = %v, want %v", got, wantMethods)
	}

	// WebAuthn disabled omits passkey while keeping email_otp and SPI providers.
	noWACfg := iam.DefaultConfig()
	noWACfg.WebAuthn = iam.WebAuthnConfig{}
	noWAMod := iam.New(noWACfg, iam.Dependencies{
		Extension: iamspi.Extension{
			IdentityProviders: []iamspi.IdentityProvider{
				stubModuleProvider{name: "acme_idp", plane: iamspi.IdentityPlaneCustomer},
			},
		},
	})
	t.Cleanup(func() { _ = noWAMod.Close() })
	wantNoWA := []string{"email_otp", "oauth_acme_idp"}
	if got := noWAMod.CustomerAuthMethods(); !slices.Equal(got, wantNoWA) {
		t.Fatalf("CustomerAuthMethods() without WebAuthn = %v, want %v", got, wantNoWA)
	}
}

func TestModuleDoesNotPromoteTenantPoolToSystemReader(t *testing.T) {
	t.Parallel()

	mod := iam.New(iam.DefaultConfig(), iam.Dependencies{
		Pool: &db.Pool{},
	})
	t.Cleanup(func() { _ = mod.Close() })

	_, err := mod.GetUserByIDGlobal(t.Context(), public.NewUserID())
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected directory read not configured when SystemReader/AdminReader absent, got err=%v", err)
	}

	// Pool (role_app_tenant) must NEVER silently downgrade AdminWriter (role_admin_rw).
	_, staffErr := mod.StaffSessionResolver().ResolveStaffSession(t.Context(), strings.Repeat("A", public.SessionTokenLength))
	if staffErr == nil || !strings.Contains(staffErr.Error(), "not configured") {
		t.Fatalf("expected staff session lookup not configured when AdminWriter absent, got err=%v", staffErr)
	}
}

func TestModuleFailsFastOnMalformedApplePEMAndBreakGlassHex(t *testing.T) {
	t.Parallel()

	assertPanics := func(t *testing.T, label string, fn func()) {
		t.Helper()
		defer func() {
			if r := recover(); r == nil {
				t.Fatalf("%s: expected panic, got nil", label)
			}
		}()
		fn()
	}

	assertPanics(t, "malformed Apple PEM", func() {
		cfg := iam.DefaultConfig()
		cfg.OAuth.Apple = iam.AppleOAuthConfig{
			Enabled:       true,
			ClientID:      "com.memoh.web",
			TeamID:        "TEAM123456",
			KeyID:         "KEY1234567",
			PrivateKeyPEM: config.NewSecret("not-a-valid-pem"),
		}
		_ = iam.New(cfg, iam.Dependencies{})
	})

	assertPanics(t, "malformed BreakGlass hex", func() {
		cfg := iam.DefaultConfig()
		cfg.StaffAuth.BreakGlass = iam.BreakGlassConfig{
			Enabled: true,
			Accounts: []iam.BreakGlassAccountConfig{{
				Email:          "ops-breakglass@example.com",
				DisplayName:    "Emergency Ops",
				TokenSHA256Hex: "not-valid-sha256-hex",
			}},
		}
		_ = iam.New(cfg, iam.Dependencies{})
	})

	assertPanics(t, "enabled BreakGlass without accounts", func() {
		cfg := iam.DefaultConfig()
		cfg.StaffAuth.BreakGlass = iam.BreakGlassConfig{
			Enabled: true,
		}
		_ = iam.New(cfg, iam.Dependencies{})
	})
}
