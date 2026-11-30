package audit_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"uuid"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/domains/audit"
	"github.com/felinics/memoh/v2/domains/audit/public"
	auditv1 "github.com/felinics/memoh/v2/gen/proto/audit/v1"
	"github.com/felinics/memoh/v2/gen/proto/audit/v1/auditv1connect"
	commonv1 "github.com/felinics/memoh/v2/gen/proto/common/v1"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

func TestModuleRegistersConnectProceduresAndEnforcesAuthAndErrors(t *testing.T) {
	t.Parallel()

	cfg := audit.DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	mod := audit.New(cfg, nil, nil)
	if mod.Recorder() == nil {
		t.Fatal("expected non-nil TeamRecorder")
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
	if len(pubProcs) != 1 ||
		pubProcs[0].Procedure != auditv1connect.AuditServiceListTeamEventsProcedure ||
		pubProcs[0].Plane != commonv1.Plane_PLANE_CUSTOMER ||
		pubProcs[0].Permission != public.PermRead {
		t.Fatalf("unexpected customer audit procedures: %+v", pubProcs)
	}

	adminProcs := adminReg.Procedures()
	if len(adminProcs) != 1 ||
		adminProcs[0].Procedure != auditv1connect.AdminAuditServiceListAllTeamEventsProcedure ||
		adminProcs[0].Plane != commonv1.Plane_PLANE_STAFF ||
		adminProcs[0].Permission != authctx.StaffReadOnly {
		t.Fatalf("unexpected admin audit procedures: %+v", adminProcs)
	}

	pubSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer no-audit-perm" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneCustomer,
					ActorID:     uuid.NewV7(),
					TeamID:      uuid.NewV7(),
					Permissions: []authctx.Permission{"other:read"},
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
			if r.Header.Get("Authorization") == "Bearer staff-ro" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneStaff,
					ActorID:     uuid.NewV7(),
					StaffRole:   "SUPPORT",
					Permissions: []authctx.Permission{authctx.StaffReadOnly},
				}, nil
			}
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}),
		nil,
	))
	t.Cleanup(adminSrv.Close)

	pubClient := auditv1connect.NewAuditServiceClient(pubSrv.Client(), pubSrv.URL)
	adminClient := auditv1connect.NewAdminAuditServiceClient(adminSrv.Client(), adminSrv.URL)

	// 1. Anonymous ListTeamEvents -> CodeUnauthenticated + structured ErrorDetail.
	_, err := pubClient.ListTeamEvents(t.Context(), connect.NewRequest(&auditv1.ListTeamEventsRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("anonymous ListTeamEvents code = %v, want %v", connect.CodeOf(err), connect.CodeUnauthenticated)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != "auth.unauthenticated" {
		t.Fatalf("expected ErrorDetail auth.unauthenticated, got %+v (ok=%v)", ed, ok)
	}

	// 2. Customer missing audit:read -> CodePermissionDenied + required_permission metadata.
	forbidReq := connect.NewRequest(&auditv1.ListTeamEventsRequest{})
	forbidReq.Header().Set("Authorization", "Bearer no-audit-perm")
	_, err = pubClient.ListTeamEvents(t.Context(), forbidReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("forbidden ListTeamEvents code = %v, want %v", connect.CodeOf(err), connect.CodePermissionDenied)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetMetadata()["required_permission"] != string(public.PermRead) {
		t.Fatalf("expected required_permission=%s in ErrorDetail, got %+v", public.PermRead, ed)
	}

	// 3. Invalid team_id UUID filter on AdminAuditService -> CodeInvalidArgument + audit.invalid_input ErrorDetail.
	badFilterReq := connect.NewRequest(&auditv1.ListAllTeamEventsRequest{TeamId: "not-a-uuid"})
	badFilterReq.Header().Set("Authorization", "Bearer staff-ro")
	_, err = adminClient.ListAllTeamEvents(t.Context(), badFilterReq)
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid team_id code = %v, want %v", connect.CodeOf(err), connect.CodeInvalidArgument)
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != public.CodeInvalidInput {
		t.Fatalf("expected ErrorDetail code %q, got %+v (ok=%v)", public.CodeInvalidInput, ed, ok)
	}

	// 4. TeamEvent proto carries raw UTF-8 metadata_json bytes (zero structpb).
	sampleProto := &auditv1.TeamEvent{MetadataJson: []byte(`{"slug":"acme"}`)}
	if string(sampleProto.GetMetadataJson()) != `{"slug":"acme"}` {
		t.Fatalf("unexpected MetadataJson: %s", string(sampleProto.GetMetadataJson()))
	}
}
