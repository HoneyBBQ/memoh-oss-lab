package template_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	templateadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1/templateadminv1connect"
	templatev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1/templatev1connect"
	template "github.com/felinics/memoh/v2/domains/_template"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db/dbtest"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

func TestModuleContractPlanesAuthPaginationAndLifecycle(t *testing.T) {
	t.Parallel()

	cfg := template.DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	mod := template.New(cfg, template.Dependencies{})
	if mod.API() == nil {
		t.Fatal("expected non-nil API")
	}

	pubReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	adminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	pubRouter := httpkit.NewRouter()
	adminRouter := httpkit.NewRouter()
	workerReg := jobs.NewRegistry()
	subReg := events.NewSubscriberRegistry()

	mod.RegisterPublic(pubReg, pubRouter)
	mod.RegisterAdmin(adminReg, adminRouter)
	mod.RegisterWorkers(workerReg)
	mod.RegisterEventSubscribers(subReg)

	if err := pubReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("pubReg.ValidateAllAnnotated() failed: %v", err)
	}
	procs := pubReg.Procedures()
	if len(procs) != 1 {
		t.Fatalf("got %d public procedures, want 1", len(procs))
	}
	if procs[0].Procedure != templatev1connect.TemplateServiceGetStatusProcedure ||
		procs[0].Plane != commonv1.Plane_PLANE_CUSTOMER ||
		procs[0].Scope != commonv1.AuthScope_AUTH_SCOPE_TEAM ||
		!procs[0].AllowMachine ||
		procs[0].Permission != public.PermRead {
		t.Fatalf("unexpected public procedure metadata: %+v", procs[0])
	}

	if err := adminReg.ValidateAllAnnotated(); err != nil {
		t.Fatalf("adminReg.ValidateAllAnnotated() failed: %v", err)
	}
	adminProcs := adminReg.Procedures()
	if len(adminProcs) != 1 {
		t.Fatalf("got %d admin procedures, want 1", len(adminProcs))
	}
	if adminProcs[0].Procedure != templateadminv1connect.TemplateServiceListItemsProcedure ||
		adminProcs[0].Plane != commonv1.Plane_PLANE_STAFF ||
		adminProcs[0].Permission != authctx.StaffReadOnly {
		t.Fatalf("unexpected admin procedure metadata: %+v", adminProcs[0])
	}

	// Cross-plane mount must be caught by ValidateAllAnnotated.
	wrongPlaneReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER)
	mod.RegisterAdmin(wrongPlaneReg, httpkit.NewRouter())
	if err := wrongPlaneReg.ValidateAllAnnotated(); err == nil {
		t.Fatal("expected ValidateAllAnnotated to reject staff service mounted on customer registrar")
	}

	if err := workerReg.Validate(10 * time.Minute); err != nil {
		t.Fatalf("workerReg.Validate() failed: %v", err)
	}

	subs := subReg.SubscribersFor(public.EventItemCreatedV1)
	if len(subs) != 1 || subs[0].HandleTx == nil {
		t.Fatalf("expected 1 HandleTx subscriber for %s, got %+v", public.EventItemCreatedV1, subs)
	}

	if features := mod.SiteFeatures(); len(features) != 1 || features[0] == "" {
		t.Fatalf("unexpected SiteFeatures: %v", features)
	}
	rolePerms := mod.RolePermissions()
	if !slices.Contains(rolePerms.TenantRoles["OWNER"], public.PermWrite) ||
		!slices.Contains(rolePerms.TenantRoles["MEMBER"], public.PermRead) {
		t.Fatalf("unexpected RolePermissions: %+v", rolePerms)
	}

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	staffID := uuid.NewV7()
	authn := httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer valid-owner":
			return authctx.AuthContext{
				Plane:       authctx.PlaneCustomer,
				ActorID:     actorID,
				TeamID:      teamID,
				Permissions: public.DefaultOwnerPermissions(),
			}, nil
		case "Bearer valid-staff":
			return authctx.AuthContext{
				Plane:       authctx.PlaneStaff,
				ActorID:     staffID,
				Permissions: []authctx.Permission{authctx.StaffReadOnly},
			}, nil
		case "":
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		default:
			return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid", "invalid token")
		}
	})

	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(pubRouter, httpkit.DefaultEdgeConfig(), authn, nil))
	srv.Start()
	client := templatev1connect.NewTemplateServiceClient(srv.Client(), srv.URL)

	// Unauthenticated call fails closed with CodeUnauthenticated.
	_, err := client.GetStatus(t.Context(), connect.NewRequest(&templatev1.GetStatusRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated GetStatus code = %v, want %v", connect.CodeOf(err), connect.CodeUnauthenticated)
	}

	// Staff principal is rejected on customer plane with CodePermissionDenied.
	staffOnPubReq := connect.NewRequest(&templatev1.GetStatusRequest{})
	staffOnPubReq.Header().Set("Authorization", "Bearer valid-staff")
	_, err = client.GetStatus(t.Context(), staffOnPubReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("staff GetStatus code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}

	// Authorized customer call succeeds and returns active team scope.
	req := connect.NewRequest(&templatev1.GetStatusRequest{})
	req.Header().Set("Authorization", "Bearer valid-owner")
	resp, err := client.GetStatus(t.Context(), req)
	if err != nil {
		t.Fatalf("authorized GetStatus failed: %v", err)
	}
	if resp.Msg.GetStatus() != "ok" || resp.Msg.GetTeamId() != teamID.String() {
		t.Fatalf("unexpected GetStatus response: %+v", resp.Msg)
	}

	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(adminRouter, httpkit.DefaultEdgeConfig(), authn, nil))
	adminSrv.Start()
	adminClient := templateadminv1connect.NewTemplateServiceClient(adminSrv.Client(), adminSrv.URL)

	// Unauthenticated admin call fails closed with CodeUnauthenticated.
	_, err = adminClient.ListItems(t.Context(), connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit:  10,
		Reason: "audit check",
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated ListItems code = %v, want %v", connect.CodeOf(err), connect.CodeUnauthenticated)
	}

	// Customer principal is rejected across planes with CodePermissionDenied.
	customerAdminReq := connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit:  10,
		Reason: "audit check",
	})
	customerAdminReq.Header().Set("Authorization", "Bearer valid-owner")
	_, err = adminClient.ListItems(t.Context(), customerAdminReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("customer ListItems code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}

	// Malformed pagination cursor fails closed with CodeInvalidArgument.
	badTokenReq := connect.NewRequest(&templateadminv1.ListItemsRequest{
		PageToken: "not-valid-base64-cursor",
		Reason:    "audit check",
	})
	badTokenReq.Header().Set("Authorization", "Bearer valid-staff")
	_, err = adminClient.ListItems(t.Context(), badTokenReq)
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad page_token ListItems code = %v, want %v", connect.CodeOf(err), connect.CodeInvalidArgument)
	}

	// Missing audit reason fails closed via StaffAuditor when AdminReader is configured.
	auditedMod := template.New(cfg, template.Dependencies{
		AdminReader:  dbtest.FakeSystemReadTx(),
		AdminWriter:  dbtest.NewFakeTransactor(),
		StaffAuditor: authctx.NewDefaultAdminAuditor(),
	})
	auditedAdminReg := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF)
	auditedAdminRouter := httpkit.NewRouter()
	auditedMod.RegisterAdmin(auditedAdminReg, auditedAdminRouter)
	auditedAdminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(auditedAdminRouter, httpkit.DefaultEdgeConfig(), authn, nil))
	auditedAdminSrv.Start()
	t.Cleanup(func() { _ = auditedMod.Close() })
	auditedAdminClient := templateadminv1connect.NewTemplateServiceClient(auditedAdminSrv.Client(), auditedAdminSrv.URL)

	noReasonReq := connect.NewRequest(&templateadminv1.ListItemsRequest{
		Limit: 10,
	})
	noReasonReq.Header().Set("Authorization", "Bearer valid-staff")
	_, err = auditedAdminClient.ListItems(t.Context(), noReasonReq)
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("missing reason ListItems code = %v, want %v", connect.CodeOf(err), connect.CodeInvalidArgument)
	}

	// Staff principal succeeds on memoh.template.admin.v1.TemplateService.ListItems with filter & pagination fields.
	staffReq := connect.NewRequest(&templateadminv1.ListItemsRequest{
		TeamId: teamID.String(),
		Query:  "starter",
		Limit:  10,
		Reason: "audit check",
	})
	staffReq.Header().Set("Authorization", "Bearer valid-staff")
	adminResp, err := adminClient.ListItems(t.Context(), staffReq)
	if err != nil {
		t.Fatalf("authorized staff ListItems failed: %v", err)
	}
	if len(adminResp.Msg.GetItems()) != 0 || adminResp.Msg.GetNextPageToken() != "" {
		t.Fatalf("unexpected admin ListItems response: %+v", adminResp.Msg)
	}

	// Lifecycle hooks: RunMetrics exits cleanly on canceled ctx and Close is idempotent.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := mod.RunMetrics(canceledCtx); err != nil {
		t.Fatalf("RunMetrics failed: %v", err)
	}
	if err := mod.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := mod.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}
