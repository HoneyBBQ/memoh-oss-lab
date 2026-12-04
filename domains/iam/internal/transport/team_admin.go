package transport

import (
	"context"

	"connectrpc.com/connect"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
)

var _ iamadminv1connect.TeamServiceHandler = (*AdminTeamHandler)(nil)

// AdminTeamHandler serves staff-plane memoh.iam.admin.v1.TeamService RPCs.
type AdminTeamHandler struct {
	svc AdminTeamService
}

// ListTeams searches teams with server-side filters and keyset pagination on the isolated staff plane.
func (h *AdminTeamHandler) ListTeams(
	ctx context.Context,
	req *connect.Request[iamadminv1.ListTeamsRequest],
) (*connect.Response[iamadminv1.ListTeamsResponse], error) {
	f, err := parseAdminCreatedFilter(req.Msg)
	if err != nil {
		return nil, err
	}
	res, err := h.svc.ListTeams(ctx, ports.AdminListTeamsInput{
		Statuses: f.statuses, Query: f.query, CreatedFrom: f.createdFrom, CreatedTo: f.createdTo,
		Limit: f.limit, Cursor: f.cursor, Reason: f.reason,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ListTeamsResponse{
		Items:         mapItems(res.Teams, toProtoTeam),
		NextPageToken: res.NextCursor,
	}), nil
}

// GetTeam inspects a team and its members on the isolated staff plane.
func (h *AdminTeamHandler) GetTeam(
	ctx context.Context,
	req *connect.Request[iamadminv1.GetTeamRequest],
) (*connect.Response[iamadminv1.GetTeamResponse], error) {
	teamID, err := parseTeamIDParam(req.Msg.GetTeamId())
	if err != nil {
		return nil, err
	}
	team, members, err := h.svc.GetTeam(ctx, teamID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.GetTeamResponse{
		Team:    toProtoTeam(team),
		Members: mapItems(members, toProtoTeamMember),
	}), nil
}

// SuspendTeam suspends an active team on the isolated staff plane.
func (h *AdminTeamHandler) SuspendTeam(
	ctx context.Context,
	req *connect.Request[iamadminv1.SuspendTeamRequest],
) (*connect.Response[iamadminv1.SuspendTeamResponse], error) {
	teamID, err := parseTeamIDParam(req.Msg.GetTeamId())
	if err != nil {
		return nil, err
	}
	team, err := h.svc.SuspendTeam(ctx, teamID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.SuspendTeamResponse{
		Team: toProtoTeam(team),
	}), nil
}

// UnsuspendTeam restores a suspended team back to ACTIVE.
func (h *AdminTeamHandler) UnsuspendTeam(
	ctx context.Context,
	req *connect.Request[iamadminv1.UnsuspendTeamRequest],
) (*connect.Response[iamadminv1.UnsuspendTeamResponse], error) {
	teamID, err := parseTeamIDParam(req.Msg.GetTeamId())
	if err != nil {
		return nil, err
	}
	team, err := h.svc.UnsuspendTeam(ctx, teamID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.UnsuspendTeamResponse{
		Team: toProtoTeam(team),
	}), nil
}
