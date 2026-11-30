package template_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"uuid"

	"connectrpc.com/connect"

	template "github.com/felinics/memoh/v2/domains/_template"
	"github.com/felinics/memoh/v2/domains/_template/public"
	commonv1 "github.com/felinics/memoh/v2/gen/proto/common/v1"
	templatev1 "github.com/felinics/memoh/v2/gen/proto/template/v1"
	"github.com/felinics/memoh/v2/gen/proto/template/v1/templatev1connect"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

func TestModuleRegistersConnectProceduresAndServesGetStatus(t *testing.T) {
	t.Parallel()

	cfg := template.DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	mod := template.New(cfg, nil, nil, nil, nil, nil)
	if mod.API() == nil {
		t.Fatal("expected non-nil API")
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
	procs := pubReg.Procedures()
	if len(procs) != 1 {
		t.Fatalf("got %d public procedures, want 1", len(procs))
	}
	if procs[0].Procedure != templatev1connect.TemplateServiceGetStatusProcedure ||
		procs[0].Plane != commonv1.Plane_PLANE_CUSTOMER ||
		procs[0].Permission != public.PermRead {
		t.Fatalf("unexpected procedure metadata: %+v", procs[0])
	}

	teamID := uuid.NewV7()
	actorID := uuid.NewV7()
	authn := httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
		if r.Header.Get("Authorization") == "Bearer valid-owner" {
			return authctx.AuthContext{
				Plane:       authctx.PlaneCustomer,
				ActorID:     actorID,
				TeamID:      teamID,
				Permissions: public.DefaultOwnerPermissions(),
			}, nil
		}
		if r.Header.Get("Authorization") != "" {
			return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid", "invalid token")
		}
		return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
	})

	srv := httptest.NewServer(httpkit.EdgeMiddleware(pubRouter, httpkit.DefaultEdgeConfig(), authn, nil))
	t.Cleanup(srv.Close)

	client := templatev1connect.NewTemplateServiceClient(srv.Client(), srv.URL)

	// 1. Unauthenticated call fails closed with CodeUnauthenticated.
	_, err := client.GetStatus(t.Context(), connect.NewRequest(&templatev1.GetStatusRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated GetStatus code = %v, want %v", connect.CodeOf(err), connect.CodeUnauthenticated)
	}

	// 2. Authorized call succeeds and returns active team scope.
	req := connect.NewRequest(&templatev1.GetStatusRequest{})
	req.Header().Set("Authorization", "Bearer valid-owner")
	resp, err := client.GetStatus(t.Context(), req)
	if err != nil {
		t.Fatalf("authorized GetStatus failed: %v", err)
	}
	if resp.Msg.GetStatus() != "ok" || resp.Msg.GetTeamId() != teamID.String() {
		t.Fatalf("unexpected GetStatus response: %+v", resp.Msg)
	}
}
