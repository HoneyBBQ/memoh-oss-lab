package transport

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

var _ iamv1connect.TeamServiceHandler = (*TeamHandler)(nil)

// TeamHandler serves customer-plane TeamService RPCs.
type TeamHandler struct {
	svc TeamService
}

// GetCurrentTeam returns the authenticated principal's active team, role, and resolved permissions.
func (h *TeamHandler) GetCurrentTeam(
	ctx context.Context,
	_ *connect.Request[iamv1.GetCurrentTeamRequest],
) (*connect.Response[iamv1.GetCurrentTeamResponse], error) {
	ac, err := authctx.RequireTeam(ctx)
	if err != nil {
		return nil, err
	}
	team, role, err := h.svc.GetCurrentTeam(ctx, public.TeamIDFromUUID(ac.TeamID))
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.GetCurrentTeamResponse{
		Team:        toProtoTeam(team),
		MyRole:      string(role),
		Permissions: permissionStrings(ac.Permissions),
	}), nil
}

// ListMyTeams returns the caller's memberships from the account-level self-read scope with optional status filtering.
func (h *TeamHandler) ListMyTeams(ctx context.Context, req *connect.Request[iamv1.ListMyTeamsRequest]) (*connect.Response[iamv1.ListMyTeamsResponse], error) {
	statuses := make([]public.TeamStatus, 0, len(req.Msg.GetStatuses()))
	for _, s := range req.Msg.GetStatuses() {
		statuses = append(statuses, public.TeamStatus(strings.ToUpper(strings.TrimSpace(s))))
	}
	out, err := h.svc.ListMyTeams(ctx, userActor(ctx), statuses)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListMyTeamsResponse{Items: mapItems(out, toProtoMembership)}), nil
}

// CreateTeam creates a team owned by the authenticated customer.
func (h *TeamHandler) CreateTeam(ctx context.Context, req *connect.Request[iamv1.CreateTeamRequest]) (*connect.Response[iamv1.CreateTeamResponse], error) {
	out, err := h.svc.CreateTeam(ctx, public.CreateTeamInput{
		OwnerID:     userActor(ctx),
		Slug:        req.Msg.GetSlug(),
		DisplayName: req.Msg.GetDisplayName(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.CreateTeamResponse{Membership: toProtoMembership(out)}), nil
}

// UpdateTeam updates mutable profile fields (display_name and/or slug) on the selected team.
func (h *TeamHandler) UpdateTeam(ctx context.Context, req *connect.Request[iamv1.UpdateTeamRequest]) (*connect.Response[iamv1.UpdateTeamResponse], error) {
	actor, err := userTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.svc.UpdateTeam(ctx, public.UpdateTeamInput{
		TeamActor:   actor,
		DisplayName: req.Msg.DisplayName,
		Slug:        req.Msg.Slug,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.UpdateTeamResponse{Team: toProtoTeam(out)}), nil
}

// ScheduleTeamDeletion begins the selected team's restoration window.
func (h *TeamHandler) ScheduleTeamDeletion(ctx context.Context, _ *connect.Request[iamv1.ScheduleTeamDeletionRequest]) (*connect.Response[iamv1.ScheduleTeamDeletionResponse], error) {
	actor, err := browserTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	team, err := h.svc.ScheduleTeamDeletion(ctx, actor)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ScheduleTeamDeletionResponse{Team: toProtoTeam(team)}), nil
}

// RestoreTeam reactivates the selected team during the grace period.
func (h *TeamHandler) RestoreTeam(ctx context.Context, _ *connect.Request[iamv1.RestoreTeamRequest]) (*connect.Response[iamv1.RestoreTeamResponse], error) {
	actor, err := browserTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	team, err := h.svc.RestoreTeam(ctx, actor)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RestoreTeamResponse{Team: toProtoTeam(team)}), nil
}

// LeaveTeam leaves the selected team as the authenticated user.
func (h *TeamHandler) LeaveTeam(ctx context.Context, _ *connect.Request[iamv1.LeaveTeamRequest]) (*connect.Response[iamv1.LeaveTeamResponse], error) {
	actor, err := userTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.svc.LeaveTeam(ctx, actor); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.LeaveTeamResponse{}), nil
}

// TransferTeamOwnership transfers ownership of the selected team to another member.
func (h *TeamHandler) TransferTeamOwnership(ctx context.Context, req *connect.Request[iamv1.TransferTeamOwnershipRequest]) (*connect.Response[iamv1.TransferTeamOwnershipResponse], error) {
	member, err := browserTeamMemberInput(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	out, err := h.svc.TransferOwnership(ctx, member)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.TransferTeamOwnershipResponse{Member: toProtoTeamMember(out)}), nil
}

// ListTeamMembers returns filtered, keyset-paginated memberships in the selected team.
func (h *TeamHandler) ListTeamMembers(ctx context.Context, req *connect.Request[iamv1.ListTeamMembersRequest]) (*connect.Response[iamv1.ListTeamMembersResponse], error) {
	actor, err := teamActor(ctx)
	if err != nil {
		return nil, err
	}
	roles := make([]public.Role, 0, len(req.Msg.GetRoles()))
	for _, r := range req.Msg.GetRoles() {
		roles = append(roles, parseRole(r))
	}
	out, err := h.svc.ListTeamMembers(ctx, public.ListTeamMembersInput{
		TeamActor: actor,
		Roles:     roles,
		Query:     req.Msg.GetQuery(),
		Limit:     req.Msg.GetLimit(),
		PageToken: req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListTeamMembersResponse{
		Items:         mapItems(out.Items, toProtoTeamMember),
		NextPageToken: out.NextPageToken,
	}), nil
}

// UpdateTeamMemberRole changes the role of a member in the selected team.
func (h *TeamHandler) UpdateTeamMemberRole(ctx context.Context, req *connect.Request[iamv1.UpdateTeamMemberRoleRequest]) (*connect.Response[iamv1.UpdateTeamMemberRoleResponse], error) {
	member, err := teamMemberInput(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	out, err := h.svc.UpdateMemberRole(ctx, public.UpdateMemberRoleInput{
		TeamMemberInput: member,
		Role:            parseRole(req.Msg.GetRole()),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.UpdateTeamMemberRoleResponse{Member: toProtoTeamMember(out)}), nil
}

// RemoveTeamMember removes a member from the selected team.
func (h *TeamHandler) RemoveTeamMember(ctx context.Context, req *connect.Request[iamv1.RemoveTeamMemberRequest]) (*connect.Response[iamv1.RemoveTeamMemberResponse], error) {
	member, err := teamMemberInput(ctx, req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	if err := h.svc.RemoveMember(ctx, member); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RemoveTeamMemberResponse{}), nil
}

// CreateTeamInvitation creates an invitation and delivers it by email or returns a one-time manual invite path.
func (h *TeamHandler) CreateTeamInvitation(ctx context.Context, req *connect.Request[iamv1.CreateTeamInvitationRequest]) (*connect.Response[iamv1.CreateTeamInvitationResponse], error) {
	actor, err := userTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.svc.CreateInvitation(ctx, public.CreateInvitationInput{
		TeamActor: actor,
		Email:     req.Msg.GetEmail(),
		Role:      parseRole(req.Msg.GetRole()),
		Locale:    req.Msg.GetLocale(),
	})
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.CreateTeamInvitationResponse{
		Invitation:       toProtoInvitation(out.Invitation),
		DeliveryMode:     toProtoInvitationDeliveryMode(out.DeliveryMode),
		ManualInvitePath: out.ManualInvitePath,
	}), nil
}

// ListTeamInvitations lists filtered, keyset-paginated invitation metadata in the selected team.
func (h *TeamHandler) ListTeamInvitations(ctx context.Context, req *connect.Request[iamv1.ListTeamInvitationsRequest]) (*connect.Response[iamv1.ListTeamInvitationsResponse], error) {
	actor, err := teamActor(ctx)
	if err != nil {
		return nil, err
	}
	statuses := make([]public.InvitationStatus, 0, len(req.Msg.GetStatuses()))
	for _, s := range req.Msg.GetStatuses() {
		statuses = append(statuses, public.InvitationStatus(strings.ToUpper(strings.TrimSpace(s))))
	}
	out, err := h.svc.ListInvitations(ctx, public.ListTeamInvitationsInput{
		TeamActor: actor,
		Statuses:  statuses,
		Query:     req.Msg.GetQuery(),
		Limit:     req.Msg.GetLimit(),
		PageToken: req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListTeamInvitationsResponse{
		Items:         mapItems(out.Items, toProtoInvitation),
		NextPageToken: out.NextPageToken,
	}), nil
}

// ResendTeamInvitation rotates the token, extends expiry, and re-dispatches by email or returns a new manual invite path.
func (h *TeamHandler) ResendTeamInvitation(ctx context.Context, req *connect.Request[iamv1.ResendTeamInvitationRequest]) (*connect.Response[iamv1.ResendTeamInvitationResponse], error) {
	actor, err := userTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	invitationID, err := parseID(req.Msg.GetInvitationId(), "invitation_id")
	if err != nil {
		return nil, err
	}
	out, err := h.svc.ResendInvitation(ctx, public.ResendInvitationInput{
		TeamActor:    actor,
		InvitationID: invitationID,
		Locale:       req.Msg.GetLocale(),
	})
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.ResendTeamInvitationResponse{
		Invitation:       toProtoInvitation(out.Invitation),
		DeliveryMode:     toProtoInvitationDeliveryMode(out.DeliveryMode),
		ManualInvitePath: out.ManualInvitePath,
	}), nil
}

// RevokeTeamInvitation revokes an invitation in the selected team.
func (h *TeamHandler) RevokeTeamInvitation(ctx context.Context, req *connect.Request[iamv1.RevokeTeamInvitationRequest]) (*connect.Response[iamv1.RevokeTeamInvitationResponse], error) {
	actor, err := userTeamActor(ctx)
	if err != nil {
		return nil, err
	}
	invitationID, err := parseID(req.Msg.GetInvitationId(), "invitation_id")
	if err != nil {
		return nil, err
	}
	out, err := h.svc.RevokeInvitation(ctx, public.RevokeInvitationInput{
		TeamActor:    actor,
		InvitationID: invitationID,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RevokeTeamInvitationResponse{Invitation: toProtoInvitation(out)}), nil
}

// InspectInvitation returns public, PII-masked metadata for a raw invitation token.
func (h *TeamHandler) InspectInvitation(ctx context.Context, req *connect.Request[iamv1.InspectInvitationRequest]) (*connect.Response[iamv1.InspectInvitationResponse], error) {
	out, err := h.svc.InspectInvitation(ctx, public.InspectInvitationInput{
		Token:    req.Msg.GetToken(),
		ClientIP: httpkit.RequestMetaFromContext(ctx).ClientIP,
	})
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.InspectInvitationResponse{
		TeamName:    out.TeamName,
		TeamSlug:    out.TeamSlug,
		Role:        string(out.Role),
		MaskedEmail: out.MaskedEmail,
		Status:      string(out.Status),
		ExpiresAt:   timestamppb.New(out.ExpiresAt),
	}), nil
}

// AcceptInvitation accepts an invitation bound to the current verified email.
func (h *TeamHandler) AcceptInvitation(ctx context.Context, req *connect.Request[iamv1.AcceptInvitationRequest]) (*connect.Response[iamv1.AcceptInvitationResponse], error) {
	out, err := h.svc.AcceptInvitation(ctx, public.RespondInvitationInput{
		UserID: userActor(ctx),
		Token:  req.Msg.GetInviteToken(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.AcceptInvitationResponse{Membership: toProtoMembership(out)}), nil
}

// DeclineInvitation declines an invitation bound to the current verified email without joining the team.
func (h *TeamHandler) DeclineInvitation(ctx context.Context, req *connect.Request[iamv1.DeclineInvitationRequest]) (*connect.Response[iamv1.DeclineInvitationResponse], error) {
	userID, err := customerUserPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.svc.DeclineInvitation(ctx, public.RespondInvitationInput{
		UserID: userID,
		Token:  req.Msg.GetToken(),
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.DeclineInvitationResponse{}), nil
}

func toProtoInvitationDeliveryMode(mode public.InvitationDeliveryMode) iamv1.InvitationDeliveryMode {
	switch mode {
	case public.InvitationDeliveryModeEmail:
		return iamv1.InvitationDeliveryMode_INVITATION_DELIVERY_MODE_EMAIL
	case public.InvitationDeliveryModeManualLink:
		return iamv1.InvitationDeliveryMode_INVITATION_DELIVERY_MODE_MANUAL_LINK
	default:
		return iamv1.InvitationDeliveryMode_INVITATION_DELIVERY_MODE_UNSPECIFIED
	}
}
