// Package transport mounts customer and staff ConnectRPC services for the IAM domain.
package transport

import (
	"context"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/felinics/memoh/v2/domains/iam/public"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/iam/v1"
	"github.com/felinics/memoh/v2/gen/proto/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var (
	_ iamv1connect.IAMServiceHandler      = (*Handler)(nil)
	_ iamv1connect.AdminIAMServiceHandler = (*Handler)(nil)
)

// Service defines the narrow IAM domain orchestration contract invoked by ConnectRPC handlers.
type Service interface {
	CreateUserAndTeam(ctx context.Context, in public.CreateUserAndTeamInput) (public.CreateUserAndTeamResult, error)
	GetCurrentTeam(ctx context.Context, teamID public.TeamID) (public.Team, error)
	AddMember(ctx context.Context, in public.AddMemberInput) (public.TeamMember, error)
	ListAdminUsers(ctx context.Context, limit int32) ([]public.User, error)
}

// Handler exposes ConnectRPC procedures for IAM onboarding, current-team lookup, membership management, and staff user listing.
type Handler struct {
	svc Service
}

// NewHandler constructs an IAM ConnectRPC Handler.
func NewHandler(svc Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterPublic mounts customer-plane IAMService procedures onto reg and router.
func (h *Handler) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := iamv1.File_iam_v1_iam_proto.Services().ByName("IAMService")
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamv1connect.NewIAMServiceHandler(h, opts...)
	})
}

// RegisterAdmin mounts staff read-only AdminIAMService procedures onto reg and router.
func (h *Handler) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := iamv1.File_iam_v1_iam_proto.Services().ByName("AdminIAMService")
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return iamv1connect.NewAdminIAMServiceHandler(h, opts...)
	})
}

// BootstrapTeam provisions a new user and initial team with OWNER membership.
func (h *Handler) BootstrapTeam(
	ctx context.Context,
	req *connect.Request[iamv1.BootstrapTeamRequest],
) (*connect.Response[iamv1.BootstrapTeamResponse], error) {
	res, err := h.svc.CreateUserAndTeam(ctx, public.CreateUserAndTeamInput{
		Email:           req.Msg.GetEmail(),
		UserDisplayName: req.Msg.GetUserDisplayName(),
		TeamSlug:        req.Msg.GetTeamSlug(),
		TeamDisplayName: req.Msg.GetTeamDisplayName(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.BootstrapTeamResponse{
		User: toProtoUser(res.User),
		Team: toProtoTeam(res.Team),
		Role: string(res.Membership.Role),
	}), nil
}

// GetCurrentTeam returns the authenticated principal's active team.
func (h *Handler) GetCurrentTeam(
	ctx context.Context,
	_ *connect.Request[iamv1.GetCurrentTeamRequest],
) (*connect.Response[iamv1.GetCurrentTeamResponse], error) {
	ac, err := authctx.RequireTeam(ctx)
	if err != nil {
		return nil, err
	}
	team, err := h.svc.GetCurrentTeam(ctx, public.TeamIDFromUUID(ac.TeamID))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.GetCurrentTeamResponse{
		Team: toProtoTeam(team),
	}), nil
}

// AddTeamMember adds a user to the authenticated principal's active team.
func (h *Handler) AddTeamMember(
	ctx context.Context,
	req *connect.Request[iamv1.AddTeamMemberRequest],
) (*connect.Response[iamv1.AddTeamMemberResponse], error) {
	ac, err := authctx.RequireTeam(ctx)
	if err != nil {
		return nil, err
	}
	userID, parseErr := public.ParseUserID(strings.TrimSpace(req.Msg.GetUserId()))
	if parseErr != nil || userID.IsZero() {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "valid user_id is required")
	}
	role := public.Role(strings.ToUpper(strings.TrimSpace(req.Msg.GetRole())))
	member, err := h.svc.AddMember(ctx, public.AddMemberInput{
		TeamID: public.TeamIDFromUUID(ac.TeamID),
		UserID: userID,
		Role:   role,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.AddTeamMemberResponse{
		Member: toProtoTeamMember(member),
	}), nil
}

// ListUsers lists customer identities on the isolated staff plane.
func (h *Handler) ListUsers(
	ctx context.Context,
	req *connect.Request[iamv1.ListUsersRequest],
) (*connect.Response[iamv1.ListUsersResponse], error) {
	users, err := h.svc.ListAdminUsers(ctx, req.Msg.GetLimit())
	if err != nil {
		return nil, err
	}
	items := make([]*iamv1.User, 0, len(users))
	for _, u := range users {
		items = append(items, toProtoUser(u))
	}
	return connect.NewResponse(&iamv1.ListUsersResponse{
		Items: items,
	}), nil
}

func toProtoUser(u public.User) *iamv1.User {
	return &iamv1.User{
		Id:          u.ID.String(),
		Email:       u.Email,
		DisplayName: u.DisplayName,
		CreatedAt:   timestamppb.New(u.CreatedAt),
	}
}

func toProtoTeam(t public.Team) *iamv1.Team {
	return &iamv1.Team{
		Id:          t.ID.String(),
		Slug:        t.Slug,
		DisplayName: t.DisplayName,
		CreatedBy:   t.CreatedBy.String(),
		CreatedAt:   timestamppb.New(t.CreatedAt),
	}
}

func toProtoTeamMember(m public.TeamMember) *iamv1.TeamMember {
	return &iamv1.TeamMember{
		TeamId:   m.TeamID.String(),
		UserId:   m.UserID.String(),
		Role:     string(m.Role),
		JoinedAt: timestamppb.New(m.JoinedAt),
	}
}
