package transport_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/iam/v1"
	"github.com/felinics/memoh/v2/gen/proto/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type stubIAMService struct {
	users []public.User
	teams map[public.TeamID]public.Team
}

func (s *stubIAMService) CreateUserAndTeam(_ context.Context, in public.CreateUserAndTeamInput) (public.CreateUserAndTeamResult, error) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	u := public.User{
		ID:          public.NewUserID(),
		Email:       in.Email,
		DisplayName: in.UserDisplayName,
		CreatedAt:   now,
	}
	tm := public.Team{
		ID:          public.NewTeamID(),
		Slug:        in.TeamSlug,
		DisplayName: in.TeamDisplayName,
		CreatedBy:   u.ID,
		CreatedAt:   now,
	}
	s.users = append(s.users, u)
	s.teams[tm.ID] = tm
	return public.CreateUserAndTeamResult{
		User: u,
		Team: tm,
		Membership: public.TeamMember{
			TeamID:   tm.ID,
			UserID:   u.ID,
			Role:     public.RoleOwner,
			JoinedAt: now,
		},
	}, nil
}

func (s *stubIAMService) GetCurrentTeam(_ context.Context, teamID public.TeamID) (public.Team, error) {
	tm, ok := s.teams[teamID]
	if !ok {
		return public.Team{}, apperr.New(apperr.KindNotFound, public.CodeTeamNotFound, "team not found")
	}
	return tm, nil
}

func (s *stubIAMService) AddMember(_ context.Context, in public.AddMemberInput) (public.TeamMember, error) {
	if !in.Role.Valid() {
		return public.TeamMember{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid role")
	}
	return public.TeamMember{
		TeamID:   in.TeamID,
		UserID:   in.UserID,
		Role:     in.Role,
		JoinedAt: time.Date(2026, 11, 30, 10, 5, 0, 0, time.UTC),
	}, nil
}

func (s *stubIAMService) ListAdminUsers(_ context.Context, _ int32) ([]public.User, error) {
	return s.users, nil
}

func TestIAMConnectTransportRoundTrip(t *testing.T) {
	t.Parallel()

	stub := &stubIAMService{teams: make(map[public.TeamID]public.Team)}
	h := transport.NewHandler(stub)

	pubReg := rpckit.NewRegistrar()
	pubRouter := httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)

	adminReg := rpckit.NewRegistrar()
	adminRouter := httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)

	var activeTeamUUID uuid.UUID
	var activeActorUUID uuid.UUID

	pubSrv := httptest.NewServer(httpkit.EdgeMiddleware(
		pubRouter,
		httpkit.DefaultEdgeConfig(),
		httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
			if r.Header.Get("Authorization") == "Bearer owner-tok" {
				return authctx.AuthContext{
					Plane:       authctx.PlaneCustomer,
					ActorID:     activeActorUUID,
					TeamID:      activeTeamUUID,
					Permissions: public.PermissionsForRole(public.RoleOwner),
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

	pubClient := iamv1connect.NewIAMServiceClient(pubSrv.Client(), pubSrv.URL)

	// 1. Public BootstrapTeam succeeds anonymously.
	bootResp, err := pubClient.BootstrapTeam(t.Context(), connect.NewRequest(&iamv1.BootstrapTeamRequest{
		Email:           "ada@memoh.ai",
		UserDisplayName: "Ada Lovelace",
		TeamSlug:        "ada-labs",
		TeamDisplayName: "Ada Labs",
	}))
	if err != nil {
		t.Fatalf("BootstrapTeam failed: %v", err)
	}
	if bootResp.Msg.GetRole() != string(public.RoleOwner) || bootResp.Msg.GetTeam().GetSlug() != "ada-labs" {
		t.Fatalf("unexpected BootstrapTeam response: %+v", bootResp.Msg)
	}

	parsedTeamID, err := public.ParseTeamID(bootResp.Msg.GetTeam().GetId())
	if err != nil {
		t.Fatalf("ParseTeamID: %v", err)
	}
	parsedUserID, err := public.ParseUserID(bootResp.Msg.GetUser().GetId())
	if err != nil {
		t.Fatalf("ParseUserID: %v", err)
	}
	activeTeamUUID = parsedTeamID.UUID()
	activeActorUUID = parsedUserID.UUID()

	// 2. GetCurrentTeam succeeds for authenticated owner.
	getReq := connect.NewRequest(&iamv1.GetCurrentTeamRequest{})
	getReq.Header().Set("Authorization", "Bearer owner-tok")
	getResp, err := pubClient.GetCurrentTeam(t.Context(), getReq)
	if err != nil {
		t.Fatalf("GetCurrentTeam failed: %v", err)
	}
	if getResp.Msg.GetTeam().GetId() != parsedTeamID.String() {
		t.Fatalf("unexpected GetCurrentTeam response: %+v", getResp.Msg)
	}

	// 3. AddTeamMember validates user_id and succeeds for valid UserID + Role.
	badMemberReq := connect.NewRequest(&iamv1.AddTeamMemberRequest{UserId: "not-a-typeid", Role: "MEMBER"})
	badMemberReq.Header().Set("Authorization", "Bearer owner-tok")
	_, err = pubClient.AddTeamMember(t.Context(), badMemberReq)
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for bad user_id, got %v", connect.CodeOf(err))
	}
	if ed, ok := rpckit.ExtractErrorDetail(err); !ok || ed.GetCode() != public.CodeInvalidInput {
		t.Fatalf("expected ErrorDetail %q, got %+v", public.CodeInvalidInput, ed)
	}

	colleagueID := public.NewUserID()
	addReq := connect.NewRequest(&iamv1.AddTeamMemberRequest{UserId: colleagueID.String(), Role: "member"})
	addReq.Header().Set("Authorization", "Bearer owner-tok")
	addResp, err := pubClient.AddTeamMember(t.Context(), addReq)
	if err != nil {
		t.Fatalf("AddTeamMember failed: %v", err)
	}
	if addResp.Msg.GetMember().GetUserId() != colleagueID.String() || addResp.Msg.GetMember().GetRole() != string(public.RoleMember) {
		t.Fatalf("unexpected AddTeamMember response: %+v", addResp.Msg)
	}

	// 4. Staff ListUsers returns provisioned users.
	adminClient := iamv1connect.NewAdminIAMServiceClient(adminSrv.Client(), adminSrv.URL)
	listReq := connect.NewRequest(&iamv1.ListUsersRequest{Limit: 10})
	listReq.Header().Set("Authorization", "Bearer staff-ro")
	listResp, err := adminClient.ListUsers(t.Context(), listReq)
	if err != nil {
		t.Fatalf("ListUsers failed: %v", err)
	}
	if len(listResp.Msg.GetItems()) != 1 || listResp.Msg.GetItems()[0].GetEmail() != "ada@memoh.ai" {
		t.Fatalf("unexpected ListUsers response: %+v", listResp.Msg.GetItems())
	}
}
