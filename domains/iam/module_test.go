package iam_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"uuid"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/domains/iam"
	"github.com/felinics/memoh/v2/domains/iam/public"
	commonv1 "github.com/felinics/memoh/v2/gen/proto/common/v1"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/iam/v1"
	"github.com/felinics/memoh/v2/gen/proto/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

func TestModuleRegistersConnectProceduresAndExtractsStructuredErrors(t *testing.T) {
	t.Parallel()

	killSwitchFlags := flags.NewStore([]flags.Rule{
		{Key: "iam.allow_team_bootstrap", Enabled: false},
	})
	mod := iam.New(iam.DefaultConfig(), nil, nil, nil, killSwitchFlags, nil)
	if mod.Directory() == nil {
		t.Fatal("expected non-nil TeamDirectory")
	}

	pubReg := rpckit.NewRegistrar()
	adminReg := rpckit.NewRegistrar()
	pubRouter := httpkit.NewRouter()
	adminRouter := httpkit.NewRouter()
	workerReg := jobs.NewRegistry()

	mod.RegisterPublic(pubReg, pubRouter)
	mod.RegisterAdmin(adminReg, adminRouter)
	mod.RegisterWorkers(workerReg)

	if err := pubReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("pubReg.ValidateAllAnnotated() failed: %v", err)
	}
	if err := adminReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("adminReg.ValidateAllAnnotated() failed: %v", err)
	}

	pubProcs := pubReg.Procedures()
	if len(pubProcs) != 3 {
		t.Fatalf("got %d public procedures, want 3", len(pubProcs))
	}
	if pubProcs[0].Procedure != iamv1connect.IAMServiceBootstrapTeamProcedure ||
		pubProcs[0].Plane != commonv1.Plane_PLANE_PUBLIC ||
		pubProcs[0].Permission != authctx.Public {
		t.Fatalf("unexpected BootstrapTeam procedure meta: %+v", pubProcs[0])
	}
	if pubProcs[1].Procedure != iamv1connect.IAMServiceGetCurrentTeamProcedure ||
		pubProcs[1].Plane != commonv1.Plane_PLANE_CUSTOMER ||
		pubProcs[1].Permission != public.PermTeamRead {
		t.Fatalf("unexpected GetCurrentTeam procedure meta: %+v", pubProcs[1])
	}
	if pubProcs[2].Procedure != iamv1connect.IAMServiceAddTeamMemberProcedure ||
		pubProcs[2].Plane != commonv1.Plane_PLANE_CUSTOMER ||
		pubProcs[2].Permission != public.PermMemberWrite {
		t.Fatalf("unexpected AddTeamMember procedure meta: %+v", pubProcs[2])
	}

	adminProcs := adminReg.Procedures()
	if len(adminProcs) != 1 ||
		adminProcs[0].Procedure != iamv1connect.AdminIAMServiceListUsersProcedure ||
		adminProcs[0].Plane != commonv1.Plane_PLANE_STAFF ||
		adminProcs[0].Permission != authctx.StaffReadOnly {
		t.Fatalf("unexpected AdminIAMService procedures: %+v", adminProcs)
	}

	pubSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer member-only" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneCustomer,
					ActorID:     uuid.NewV7(),
					TeamID:      uuid.NewV7(),
					Permissions: public.PermissionsForRole(public.RoleMember),
				}, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}),
		nil,
	))
	t.Cleanup(pubSrv.Close)

	adminSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		adminRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer customer-on-admin" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneCustomer,
					ActorID:     uuid.NewV7(),
					TeamID:      uuid.NewV7(),
					Permissions: public.PermissionsForRole(public.RoleOwner),
				}, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}),
		nil,
	))
	t.Cleanup(adminSrv.Close)

	pubClient := iamv1connect.NewIAMServiceClient(pubSrv.Client(), pubSrv.URL)
	adminClient := iamv1connect.NewAdminIAMServiceClient(adminSrv.Client(), adminSrv.URL)

	// 1. Invalid email on public BootstrapTeam -> CodeInvalidArgument + ErrorDetail iam.invalid_input.
	_, err := pubClient.BootstrapTeam(t.Context(), connect.NewRequest(&iamv1.BootstrapTeamRequest{
		Email:           "not-an-email",
		UserDisplayName: "Ada",
		TeamSlug:        "ada-team",
		TeamDisplayName: "Ada Team",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid email BootstrapTeam code = %v, want %v", connect.CodeOf(err), connect.CodeInvalidArgument)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != public.CodeInvalidInput {
		t.Fatalf("expected ErrorDetail %q, got %+v (ok=%v)", public.CodeInvalidInput, ed, ok)
	}

	// 2. Valid input when kill-switch flag is disabled -> CodePermissionDenied + ErrorDetail iam.registration_disabled.
	_, err = pubClient.BootstrapTeam(t.Context(), connect.NewRequest(&iamv1.BootstrapTeamRequest{
		Email:           "ada@memoh.ai",
		UserDisplayName: "Ada",
		TeamSlug:        "ada-team",
		TeamDisplayName: "Ada Team",
	}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("disabled BootstrapTeam code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != public.CodeRegistrationDisabled {
		t.Fatalf("expected ErrorDetail %q, got %+v (ok=%v)", public.CodeRegistrationDisabled, ed, ok)
	}

	// 3. Unauthenticated GetCurrentTeam -> CodeUnauthenticated.
	_, err = pubClient.GetCurrentTeam(t.Context(), connect.NewRequest(&iamv1.GetCurrentTeamRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated GetCurrentTeam code = %v, want %v", connect.CodeOf(err), connect.CodeUnauthenticated)
	}

	// 4. MEMBER role calling AddTeamMember -> CodePermissionDenied + required_permission=iam:member:write.
	memberReq := connect.NewRequest(&iamv1.AddTeamMemberRequest{
		UserId: public.NewUserID().String(),
		Role:   "MEMBER",
	})
	memberReq.Header().Set("Authorization", "Bearer member-only")
	_, err = pubClient.AddTeamMember(t.Context(), memberReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("MEMBER AddTeamMember code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetMetadata()["required_permission"] != string(public.PermMemberWrite) {
		t.Fatalf("expected required_permission=%s in ErrorDetail, got %+v", public.PermMemberWrite, ed)
	}

	// 5. Customer principal rejected on AdminIAMService.ListUsers -> CodePermissionDenied (auth.staff_only).
	adminReq := connect.NewRequest(&iamv1.ListUsersRequest{Limit: 10})
	adminReq.Header().Set("Authorization", "Bearer customer-on-admin")
	_, err = adminClient.ListUsers(t.Context(), adminReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("customer on AdminIAMService code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != "auth.staff_only" {
		t.Fatalf("expected ErrorDetail auth.staff_only, got %+v (ok=%v)", ed, ok)
	}
}
