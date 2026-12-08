package template_test

import (
	"context"
	"slices"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	templateadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1/templateadminv1connect"
	templatev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1/templatev1connect"
	template "github.com/felinics/memoh/v2/domains/_template"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/rpckit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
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

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	staffID := uuid.NewV7()
	principals := map[string]authctx.AuthContext{
		"Bearer valid-owner": authctxtest.Customer(actorID, teamID, public.DefaultOwnerPermissions()...),
		"Bearer valid-staff": authctxtest.Staff(staffID, string(authctx.StaffReadOnly), authctx.StaffReadOnly),
	}

	pubSrv := rpckittest.NewEdgeServer(
		t,
		mod.RegisterPublic,
		rpckittest.WithPlane(commonv1.Plane_PLANE_CUSTOMER),
		rpckittest.WithHeaderAuth(httpkit.HeaderAuthorization, principals),
	)
	adminSrv := rpckittest.NewEdgeServer(
		t,
		mod.RegisterAdmin,
		rpckittest.WithPlane(commonv1.Plane_PLANE_STAFF),
		rpckittest.WithHeaderAuth(httpkit.HeaderAuthorization, principals),
	)

	workerReg := jobs.NewRegistry()
	subReg := events.NewSubscriberRegistry()
	mod.RegisterWorkers(workerReg)
	mod.RegisterEventSubscribers(subReg)

	procs := pubSrv.Registrar.Procedures()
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

	adminProcs := adminSrv.Registrar.Procedures()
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

	client := templatev1connect.NewTemplateServiceClient(pubSrv.ConnectClient())

	// Unauthenticated call fails closed with CodeUnauthenticated.
	_, err := client.GetStatus(t.Context(), &templatev1.GetStatusRequest{})
	rpckittest.RequireCode(t, err, connect.CodeUnauthenticated, "")

	// Staff principal is rejected on customer plane with CodePermissionDenied.
	staffOnPubCtx, staffOnPubInfo := connect.NewClientContext(t.Context())
	staffOnPubInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer valid-staff")
	_, err = client.GetStatus(staffOnPubCtx, &templatev1.GetStatusRequest{})
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "")

	// Authorized customer call succeeds and returns active team scope.
	ownerCtx, ownerInfo := connect.NewClientContext(t.Context())
	ownerInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer valid-owner")
	rawResp, err := client.GetStatus(ownerCtx, &templatev1.GetStatusRequest{})
	resp := rpckittest.Must(t, rawResp, err)
	if resp.GetStatus() != "ok" || resp.GetTeamId() != teamID.String() {
		t.Fatalf("unexpected GetStatus response: %+v", resp)
	}

	adminClient := templateadminv1connect.NewTemplateServiceClient(adminSrv.ConnectClient())

	// Unauthenticated admin call fails closed with CodeUnauthenticated.
	_, err = adminClient.ListItems(t.Context(), &templateadminv1.ListItemsRequest{
		Limit: 10,
	})
	rpckittest.RequireCode(t, err, connect.CodeUnauthenticated, "")

	// Customer principal is rejected across planes with CodePermissionDenied.
	custAdminCtx, custAdminInfo := connect.NewClientContext(t.Context())
	custAdminInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer valid-owner")
	_, err = adminClient.ListItems(custAdminCtx, &templateadminv1.ListItemsRequest{
		Limit: 10,
	})
	rpckittest.RequireCode(t, err, connect.CodePermissionDenied, "")

	// Malformed pagination cursor and negative limit fail closed with CodeInvalidArgument.
	badTokenCtx, badTokenInfo := connect.NewClientContext(t.Context())
	badTokenInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer valid-staff")
	_, err = adminClient.ListItems(badTokenCtx, &templateadminv1.ListItemsRequest{
		PageToken: "not-valid-base64-cursor",
	})
	rpckittest.RequireCode(t, err, connect.CodeInvalidArgument, pagination.CodeInvalidPageToken)

	negLimitCtx, negLimitInfo := connect.NewClientContext(t.Context())
	negLimitInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer valid-staff")
	_, err = adminClient.ListItems(negLimitCtx, &templateadminv1.ListItemsRequest{
		Limit: -1,
	})
	rpckittest.RequireCode(t, err, connect.CodeInvalidArgument, pagination.CodeInvalidLimit)

	// Staff principal succeeds on memoh.template.admin.v1.TemplateService.ListItems with filter & pagination fields.
	staffCtx, staffInfo := connect.NewClientContext(t.Context())
	staffInfo.RequestHeader().Set(httpkit.HeaderAuthorization, "Bearer valid-staff")
	rawAdminResp, err := adminClient.ListItems(staffCtx, &templateadminv1.ListItemsRequest{
		TeamId: teamID.String(),
		Query:  "starter",
		Limit:  10,
	})
	adminResp := rpckittest.Must(t, rawAdminResp, err)
	if len(adminResp.GetItems()) != 0 || adminResp.GetNextPageToken() != "" {
		t.Fatalf("unexpected admin ListItems response: %+v", adminResp)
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
