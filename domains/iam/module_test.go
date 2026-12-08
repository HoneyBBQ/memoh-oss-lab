package iam_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/domains/iam/internal/iamtest"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
)

type expectedRule struct {
	auth       commonv1.AuthRequirement
	permission authctx.Permission
}

type extraSupportContributor struct{}

func TestModuleRegistersConnectProceduresFlagsWorkersGUCsAndExtractsErrors(t *testing.T) {
	t.Parallel()

	killSwitchFlags := flags.NewStore([]flags.Rule{
		{Key: public.FlagTeamCreationPaused, Kind: flags.KindKillSwitch, Scope: flags.ScopeGlobal, Enabled: true, RolloutBasisPt: 10000},
	})
	cfg := iam.DefaultConfig()
	cfg.Tenancy.Mode = public.TenancyModeMulti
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

	// RegisterFlags registers only IAM operational kill switches (admission mode lives in public.iam_settings).
	flagReg := flags.NewRegistry()
	if err := mod.RegisterFlags(flagReg); err != nil {
		t.Fatalf("RegisterFlags failed: %v", err)
	}
	if _, ok := flagReg.Lookup(public.FlagTeamCreationPaused); !ok {
		t.Fatal("expected FlagTeamCreationPaused to be registered")
	}
	if _, ok := flagReg.Lookup("iam.registration.mode"); ok {
		t.Fatal("iam.registration.mode must not be registered in global flags registry")
	}
	if got := mod.ResolveAdmissionMode(t.Context()); got != public.AdmissionWaitlist {
		t.Fatalf("ResolveAdmissionMode() = %q, want %q", got, public.AdmissionWaitlist)
	}

	// RegisterWorkers registers Type 1 purge task + Type 2 periodic cleanup on maintenance queue.
	workerReg := jobs.NewRegistry()
	mod.RegisterWorkers(workerReg)
	if err := workerReg.Validate(5 * time.Minute); err != nil {
		t.Fatalf("workerReg.Validate failed: %v", err)
	}

	// Mount all 9 symmetric ConnectRPC services across the 3 physical planes.
	pubSrv := rpckittest.NewEdgeServer(
		t,
		mod.RegisterPublic,
		rpckittest.WithPlane(commonv1.Plane_PLANE_CUSTOMER),
		rpckittest.WithHeaderAuth("Authorization", map[string]authctx.AuthContext{
			"Bearer member-only": authctxtest.Customer(uuid.NewV7(), uuid.NewV7(), public.PermissionsForRole(public.RoleMember)...),
		}),
	)
	staffOps := authctxtest.Staff(uuid.NewV7(), public.StaffOps, public.StaffPermissions(public.StaffOps)...)
	staffOps.SessionID = uuid.NewV7().String()
	adminSrv := rpckittest.NewEdgeServer(
		t,
		mod.RegisterAdmin,
		rpckittest.WithPlane(commonv1.Plane_PLANE_STAFF),
		rpckittest.WithHeaderAuth("Authorization", map[string]authctx.AuthContext{
			"Bearer customer-on-admin": authctxtest.Customer(uuid.NewV7(), uuid.NewV7(), public.PermissionsForRole(public.RoleOwner)...),
			"Bearer staff-ops":         staffOps,
		}),
	)
	pubReg := pubSrv.Registrar
	adminReg := adminSrv.Registrar
	internalReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_INTERNAL)
	mod.RegisterInternal(internalReg, httpkit.NewRouter())
	if err := internalReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("internalReg.ValidateAllAnnotated() failed: %v", err)
	}

	pubRule := expectedRule{auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC}
	reqRule := func(perm authctx.Permission) expectedRule {
		return expectedRule{auth: commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED, permission: perm}
	}

	authRules := map[string]expectedRule{
		"SendEmailOTP": pubRule, "VerifyEmailOTP": pubRule,
		"RegisterWithPassword": pubRule, "LoginWithPassword": pubRule,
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
		"BeginStepUp": reqRule(""), "VerifyStepUp": reqRule(""), "ChangePassword": reqRule(""),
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
		"ListUserTeams": reqRule(authctx.StaffReadOnly),
		"SuspendUser":   reqRule(public.PermStaffWrite), "UnsuspendUser": reqRule(public.PermStaffWrite),
		"RevokeUserSessions": reqRule(public.PermStaffWrite),
	}
	adminAuthRules := map[string]expectedRule{
		"ListWaitlistEntries": reqRule(authctx.StaffReadOnly), "ApproveWaitlistEntry": reqRule(public.PermStaffWrite),
		"RejectWaitlistEntry": reqRule(public.PermStaffWrite), "ListAuthSecurityEvents": reqRule(authctx.StaffReadOnly),
		"GetAdmissionSettings": reqRule(authctx.StaffReadOnly), "UpdateAdmissionSettings": reqRule(public.PermStaffWrite),
	}
	adminStaffRules := map[string]expectedRule{
		"BreakGlassLogin": pubRule, "GetStaffMe": reqRule(""), "StaffLogout": reqRule(""),
		"ListStaffUsers": reqRule(authctx.StaffReadOnly), "CreateStaffUser": reqRule(public.PermStaffGovernanceWrite),
		"UpdateStaffUserStatus": reqRule(public.PermStaffGovernanceWrite), "UpdateStaffUserRole": reqRule(public.PermStaffGovernanceWrite),
		"RevokeStaffSessions": reqRule(public.PermStaffGovernanceWrite),
	}
	adminTeamRules := map[string]expectedRule{
		"ListTeams": reqRule(authctx.StaffReadOnly), "GetTeam": reqRule(authctx.StaffReadOnly),
		"ListTeamMembers": reqRule(authctx.StaffReadOnly),
		"SuspendTeam":     reqRule(public.PermStaffWrite), "UnsuspendTeam": reqRule(public.PermStaffWrite),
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

	authClient := iamv1connect.NewAuthServiceClient(pubSrv.ConnectClient())
	teamClient := iamv1connect.NewTeamServiceClient(pubSrv.ConnectClient())
	adminAccountClient := iamadminv1connect.NewAccountServiceClient(adminSrv.ConnectClient())

	// Invalid email on public SubmitWaitlist -> CodeInvalidArgument + ErrorDetail iam.invalid_input.
	_, err := authClient.SubmitWaitlist(t.Context(), &iamv1.SubmitWaitlistRequest{
		Email:       "not-an-email",
		DisplayName: "Ada",
	})
	rpckittest.RequireCode(t, err, connect.CodeInvalidArgument, public.CodeInvalidInput)

	// Valid CreateTeam when kill-switch flag is active -> CodePermissionDenied + ErrorDetail iam.registration_disabled.
	createCtx, createInfo := connect.NewClientContext(t.Context())
	createInfo.RequestHeader().Set("Authorization", "Bearer member-only")
	_, err = teamClient.CreateTeam(createCtx, &iamv1.CreateTeamRequest{Slug: "ada-team", DisplayName: "Ada Team"})
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, public.CodeRegistrationDisabled)

	// Unauthenticated GetCurrentTeam -> CodeUnauthenticated.
	_, err = teamClient.GetCurrentTeam(t.Context(), &iamv1.GetCurrentTeamRequest{})
	rpckittest.RequireCode(t, err, connect.CodeUnauthenticated, "")

	// MEMBER role calling CreateTeamInvitation -> CodePermissionDenied + required_permission=iam:invitation:manage.
	inviteCtx, inviteInfo := connect.NewClientContext(t.Context())
	inviteInfo.RequestHeader().Set("Authorization", "Bearer member-only")
	_, err = teamClient.CreateTeamInvitation(inviteCtx, &iamv1.CreateTeamInvitationRequest{Email: "colleague@example.com", Role: "MEMBER"})
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "")
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetMetadata()["required_permission"] != string(public.PermInvitationManage) {
		t.Fatalf("expected required_permission=%s in ErrorDetail, got %+v", public.PermInvitationManage, ed)
	}

	// MEMBER role calling UpdateTeam -> CodePermissionDenied + required_permission=iam:team:write.
	newName := "Renamed"
	updateCtx, updateInfo := connect.NewClientContext(t.Context())
	updateInfo.RequestHeader().Set("Authorization", "Bearer member-only")
	_, err = teamClient.UpdateTeam(updateCtx, &iamv1.UpdateTeamRequest{DisplayName: &newName})
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "")
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetMetadata()["required_permission"] != string(public.PermTeamWrite) {
		t.Fatalf("expected required_permission=%s in ErrorDetail, got %+v", public.PermTeamWrite, ed)
	}

	// Customer principal rejected on memoh.iam.admin.v1.AccountService.ListUsers -> CodePermissionDenied (auth.staff_only).
	adminCtx, adminInfo := connect.NewClientContext(t.Context())
	adminInfo.RequestHeader().Set("Authorization", "Bearer customer-on-admin")
	_, err = adminAccountClient.ListUsers(adminCtx, &iamadminv1.ListUsersRequest{Limit: 10})
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "auth.staff_only")

	// C2: OPS staff MUST be denied 403 (required_permission=staff:governance:write) on all staff governance RPCs.
	adminStaffClient := iamadminv1connect.NewStaffServiceClient(adminSrv.ConnectClient())
	targetStaffID := public.NewStaffID().String()
	staffOpsCtx := func() context.Context {
		ctx, info := connect.NewClientContext(t.Context())
		info.RequestHeader().Set("Authorization", "Bearer staff-ops")
		return ctx
	}
	opsGovCalls := []struct {
		name string
		call func() error
	}{
		{"UpdateStaffUserStatus", func() error {
			_, e := adminStaffClient.UpdateStaffUserStatus(staffOpsCtx(), &iamadminv1.UpdateStaffUserStatusRequest{StaffUserId: targetStaffID, Status: "DISABLED", Reason: "escalate"})
			return e
		}},
		{"CreateStaffUser", func() error {
			_, e := adminStaffClient.CreateStaffUser(staffOpsCtx(), &iamadminv1.CreateStaffUserRequest{Email: "rogue@memoh.ai", Role: "SUPERADMIN", Reason: "escalate"})
			return e
		}},
		{"UpdateStaffUserRole", func() error {
			_, e := adminStaffClient.UpdateStaffUserRole(staffOpsCtx(), &iamadminv1.UpdateStaffUserRoleRequest{StaffUserId: targetStaffID, Role: "SUPERADMIN", Reason: "escalate"})
			return e
		}},
		{"RevokeStaffSessions", func() error {
			_, e := adminStaffClient.RevokeStaffSessions(staffOpsCtx(), &iamadminv1.RevokeStaffSessionsRequest{StaffUserId: targetStaffID, Reason: "escalate"})
			return e
		}},
	}
	for _, tc := range opsGovCalls {
		opsErr := tc.call()
		rpckittest.RequireCode(t, opsErr, connect.CodePermissionDenied, "")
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
	sysReader := &dbtest.FakeSystemReadRunner{InjectError: sentinel}
	mod := iam.New(iam.DefaultConfig(), iam.Dependencies{
		SystemReader: sysReader,
		AdminReader:  dbtest.FakeGlobalReader(),
	})
	t.Cleanup(func() { _ = mod.Close() })

	if err := mod.SampleMetricsOnce(t.Context()); !errors.Is(err, sentinel) || sysReader.ReadCalls != 1 {
		t.Fatalf("SampleMetricsOnce = %v (sysReader.ReadCalls=%d), want sentinel %v and 1 call", err, sysReader.ReadCalls, sentinel)
	}

	// 2. RegisteredOAuthProviders, CustomerAuthMethods, ValidatePrimaryAuth, and SiteFeatures reflect
	// configured tenancy, mailer, password, webauthn, and open-set SPI/OIDC customer providers.
	cfg := iam.DefaultConfig()
	cfg.LocalPassword.Enabled = false
	cfg.WebAuthn = iam.WebAuthnConfig{
		RPID:          "localhost",
		RPDisplayName: "Memoh",
		RPOrigins:     []string{"http://localhost:3000"},
	}
	cfg.OAuth.Google.Enabled = true
	cfg.OAuth.Google.ClientID = "google-cid"
	cfg.OAuth.Google.ClientSecret = config.NewSecret("google-secret")
	cfg.OAuth.OIDC = iam.CustomerOIDCConfig{
		Enabled:      true,
		IssuerURL:    "https://idp.example.com/realms/main",
		ClientID:     "memoh-web",
		ClientSecret: config.NewSecret("oidc-secret"),
	}
	extMod := iam.New(cfg, iam.Dependencies{
		Extension: iamspi.Extension{
			IdentityProviders: []iamspi.IdentityProvider{
				&iamtest.StubIdentityProvider{ProviderName: "corp_sso", IdentityPlane: iamspi.IdentityPlaneCustomer, AuthEmail: true, AutoLink: true},
				&iamtest.StubIdentityProvider{ProviderName: "corp_staff", IdentityPlane: iamspi.IdentityPlaneStaff, AuthEmail: true, AutoLink: true},
			},
		},
	})
	t.Cleanup(func() { _ = extMod.Close() })

	wantProviders := []string{"corp_sso", "google", "oidc"}
	if got := extMod.RegisteredOAuthProviders(); !slices.Equal(got, wantProviders) {
		t.Fatalf("RegisteredOAuthProviders() = %v, want %v", got, wantProviders)
	}
	wantMethodsNoMailer := []string{"passkey", "oauth_corp_sso", "oauth_google", "oauth_oidc"}
	if got := extMod.CustomerAuthMethods(); !slices.Equal(got, wantMethodsNoMailer) {
		t.Fatalf("CustomerAuthMethods() without Mailer = %v, want %v", got, wantMethodsNoMailer)
	}
	if err := extMod.ValidatePrimaryAuth(); err != nil {
		t.Fatalf("ValidatePrimaryAuth() with OAuth/OIDC failed: %v", err)
	}
	wantFeaturesNoMailer := []string{"iam.invite_link", "iam.passkey", "iam.totp"}
	if got := extMod.SiteFeatures(); !slices.Equal(got, wantFeaturesNoMailer) {
		t.Fatalf("SiteFeatures() single-tenant without Mailer = %v, want %v", got, wantFeaturesNoMailer)
	}

	// Wiring Extension.Mailer + multi_tenant + WAITLIST + password enables email_otp, password, and matching features.
	fullCfg := cfg
	fullCfg.Tenancy.Mode = public.TenancyModeMulti
	fullCfg.AdmissionMode = public.AdmissionWaitlist
	fullCfg.LocalPassword.Enabled = true
	withMailerMod := iam.New(fullCfg, iam.Dependencies{
		Extension: iamspi.Extension{
			Mailer: &iamtest.FakeOutboundMailer{},
			IdentityProviders: []iamspi.IdentityProvider{
				&iamtest.StubIdentityProvider{ProviderName: "corp_sso", IdentityPlane: iamspi.IdentityPlaneCustomer, AuthEmail: true, AutoLink: true},
			},
		},
	})
	t.Cleanup(func() { _ = withMailerMod.Close() })
	wantWithMailer := []string{"email_otp", "password", "passkey", "oauth_corp_sso", "oauth_google", "oauth_oidc"}
	if got := withMailerMod.CustomerAuthMethods(); !slices.Equal(got, wantWithMailer) {
		t.Fatalf("CustomerAuthMethods() with Mailer+Password = %v, want %v", got, wantWithMailer)
	}
	wantFullFeatures := []string{"iam.email_change", "iam.invite_email", "iam.multi_team", "iam.passkey", "iam.totp", "iam.waitlist"}
	if got := withMailerMod.SiteFeatures(); !slices.Equal(got, wantFullFeatures) {
		t.Fatalf("SiteFeatures() multi-tenant with Mailer+Waitlist = %v, want %v", got, wantFullFeatures)
	}
	if withMailerMod.TenancyMode() != public.TenancyModeMulti || withMailerMod.AdmissionMode() != public.AdmissionWaitlist {
		t.Fatalf("unexpected TenancyMode/AdmissionMode = (%q, %q)", withMailerMod.TenancyMode(), withMailerMod.AdmissionMode())
	}

	// Default OSS config (single_tenant, local_password=true, no Mailer, no WebAuthn) advertises ["password"] and ["iam.invite_link", "iam.totp"].
	defaultMod := iam.New(iam.DefaultConfig(), iam.Dependencies{})
	t.Cleanup(func() { _ = defaultMod.Close() })
	if got := defaultMod.CustomerAuthMethods(); !slices.Equal(got, []string{"password"}) {
		t.Fatalf("default OSS CustomerAuthMethods() = %v, want [password]", got)
	}
	if got := defaultMod.SiteFeatures(); !slices.Equal(got, []string{"iam.invite_link", "iam.totp"}) {
		t.Fatalf("default OSS SiteFeatures() = %v, want [iam.invite_link iam.totp]", got)
	}
	if err := defaultMod.ValidatePrimaryAuth(); err != nil {
		t.Fatalf("default OSS ValidatePrimaryAuth() failed: %v", err)
	}

	// Passkey-only module (no Mailer, no LocalPassword, no OAuth) MUST fail fast in ValidatePrimaryAuth.
	passkeyOnlyCfg := iam.DefaultConfig()
	passkeyOnlyCfg.LocalPassword.Enabled = false
	passkeyOnlyCfg.WebAuthn = iam.WebAuthnConfig{
		RPID:          "localhost",
		RPDisplayName: "Memoh",
		RPOrigins:     []string{"http://localhost:3000"},
	}
	passkeyOnlyMod := iam.New(passkeyOnlyCfg, iam.Dependencies{})
	t.Cleanup(func() { _ = passkeyOnlyMod.Close() })
	if err := passkeyOnlyMod.ValidatePrimaryAuth(); err == nil {
		t.Fatal("expected passkey-only module to fail ValidatePrimaryAuth()")
	}

	// Nil Module must never advertise email_otp or features.
	var nilMod *iam.Module
	if got := nilMod.CustomerAuthMethods(); len(got) != 0 {
		t.Fatalf("(*Module)(nil).CustomerAuthMethods() = %v, want empty", got)
	}
	if got := nilMod.SiteFeatures(); len(got) != 0 {
		t.Fatalf("(*Module)(nil).SiteFeatures() = %v, want empty", got)
	}
}

func TestModuleDoesNotPromoteTenantPoolToSystemReader(t *testing.T) {
	t.Parallel()

	mod := iam.New(iam.DefaultConfig(), iam.Dependencies{
		Pool: &db.Pool{},
	})
	t.Cleanup(func() { _ = mod.Close() })

	// Pool (role_app_tenant) must NEVER be promoted to SystemReader/AdminReader for staff or cross-tenant team reads.
	if _, err := mod.GetStaffUserByIDGlobal(t.Context(), uuid.NewV7()); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected staff directory read not configured when SystemReader/AdminReader absent, got err=%v", err)
	}
	if _, err := mod.ListStaffUsersByIDsGlobal(t.Context(), []uuid.UUID{uuid.NewV7()}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected staff batch directory read not configured when SystemReader/AdminReader absent, got err=%v", err)
	}
	if _, err := mod.SearchTeamsAdmin(t.Context(), "acme", 10); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected cross-tenant team search not configured when SystemReader/AdminReader absent, got err=%v", err)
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
