package transport_test

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/domains/audit/internal/transport"
	"github.com/felinics/memoh/v2/domains/audit/public"
	auditv1 "github.com/felinics/memoh/v2/gen/proto/audit/v1"
	"github.com/felinics/memoh/v2/gen/proto/audit/v1/auditv1connect"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type stubAuditService struct {
	events []public.TeamEvent
}

func (s *stubAuditService) ListTeamEvents(_ context.Context, teamID uuid.UUID, action string, _ int32) ([]public.TeamEvent, error) {
	var out []public.TeamEvent
	for _, evt := range s.events {
		if evt.TeamID == teamID && (action == "" || evt.Action == action) {
			out = append(out, evt)
		}
	}
	return out, nil
}

func (s *stubAuditService) ListAdminEvents(_ context.Context, teamID uuid.UUID, action string, _ int32) ([]public.TeamEvent, error) {
	var out []public.TeamEvent
	for _, evt := range s.events {
		if (teamID == uuid.Nil() || evt.TeamID == teamID) && (action == "" || evt.Action == action) {
			out = append(out, evt)
		}
	}
	return out, nil
}

func TestAuditConnectTransportCustomerAndAdminRoundTrip(t *testing.T) {
	t.Parallel()

	teamA := uuid.NewV7()
	teamB := uuid.NewV7()
	actorA := uuid.NewV7()
	occurred := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

	evtA := public.TeamEvent{
		ID:         public.NewEventID(),
		TeamID:     teamA,
		ActorType:  public.ActorCustomer,
		ActorID:    actorA,
		Action:     "iam.team.bootstrapped",
		TargetType: "team",
		TargetID:   "tm_alpha",
		Metadata:   map[string]any{"slug": "alpha", "tags": []string{"founder"}},
		OccurredAt: occurred,
	}
	evtB := public.TeamEvent{
		ID:         public.NewEventID(),
		TeamID:     teamB,
		ActorType:  public.ActorCustomer,
		ActorID:    uuid.NewV7(),
		Action:     "iam.team.bootstrapped",
		TargetType: "team",
		TargetID:   "tm_bravo",
		Metadata:   map[string]any{"slug": "bravo"},
		OccurredAt: occurred,
	}

	h := transport.NewHandler(&stubAuditService{events: []public.TeamEvent{evtA, evtB}})

	pubReg := rpckit.NewRegistrar()
	pubRouter := httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)

	adminReg := rpckit.NewRegistrar()
	adminRouter := httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)

	pubSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer team-a" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneCustomer,
					ActorID:     actorA,
					TeamID:      teamA,
					Permissions: []authctx.Permission{public.PermRead},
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
	custReq := connect.NewRequest(&auditv1.ListTeamEventsRequest{Limit: 10})
	custReq.Header().Set("Authorization", "Bearer team-a")
	custResp, err := pubClient.ListTeamEvents(t.Context(), custReq)
	if err != nil {
		t.Fatalf("ListTeamEvents failed: %v", err)
	}
	if len(custResp.Msg.GetItems()) != 1 {
		t.Fatalf("got %d items, want 1", len(custResp.Msg.GetItems()))
	}
	got := custResp.Msg.GetItems()[0]
	if got.GetId() != evtA.ID.String() || got.GetTeamId() != teamA.String() || !got.GetOccurredAt().AsTime().Equal(occurred) {
		t.Fatalf("unexpected protobuf TeamEvent: %+v", got)
	}
	var decodedMeta map[string]any
	if err := json.Unmarshal(got.GetMetadataJson(), &decodedMeta); err != nil {
		t.Fatalf("unmarshal MetadataJson (%q): %v", string(got.GetMetadataJson()), err)
	}
	if decodedMeta["slug"] != "alpha" {
		t.Fatalf("unexpected protobuf MetadataJson: %v", decodedMeta)
	}

	adminClient := auditv1connect.NewAdminAuditServiceClient(adminSrv.Client(), adminSrv.URL)
	staffReq := connect.NewRequest(&auditv1.ListAllTeamEventsRequest{Limit: 10})
	staffReq.Header().Set("Authorization", "Bearer staff-ro")
	staffResp, err := adminClient.ListAllTeamEvents(t.Context(), staffReq)
	if err != nil {
		t.Fatalf("ListAllTeamEvents failed: %v", err)
	}
	if len(staffResp.Msg.GetItems()) != 2 {
		t.Fatalf("expected 2 events across teams on admin plane, got %d", len(staffResp.Msg.GetItems()))
	}
}
