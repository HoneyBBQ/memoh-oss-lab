package transport

import (
	"context"
	"strings"

	"connectrpc.com/connect"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
)

var _ iamadminv1connect.AccountServiceHandler = (*AdminAccountHandler)(nil)

// AdminAccountHandler serves staff-plane memoh.iam.admin.v1.AccountService RPCs.
type AdminAccountHandler struct {
	svc AdminAccountService
}

// ListUsers lists filtered, keyset-paginated customer identities on the isolated staff plane.
func (h *AdminAccountHandler) ListUsers(
	ctx context.Context,
	req *connect.Request[iamadminv1.ListUsersRequest],
) (*connect.Response[iamadminv1.ListUsersResponse], error) {
	f, err := parseAdminCreatedFilter(req.Msg)
	if err != nil {
		return nil, err
	}
	res, err := h.svc.ListUsers(ctx, ports.AdminListUsersInput{
		Statuses: f.statuses, Query: f.query, CreatedFrom: f.createdFrom, CreatedTo: f.createdTo,
		Limit: f.limit, Cursor: f.cursor,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ListUsersResponse{
		Items:         mapItems(res.Users, toProtoUser),
		NextPageToken: res.NextCursor,
	}), nil
}

// GetUser looks up a single customer identity by user_id or email on the isolated staff plane.
func (h *AdminAccountHandler) GetUser(
	ctx context.Context,
	req *connect.Request[iamadminv1.GetUserRequest],
) (*connect.Response[iamadminv1.GetUserResponse], error) {
	rawID := strings.TrimSpace(req.Msg.GetUserId())
	rawEmail := strings.TrimSpace(req.Msg.GetEmail())
	if (rawID == "") == (rawEmail == "") {
		return nil, invalid("exactly one of user_id or email is required")
	}
	var userID *public.UserID
	if rawID != "" {
		parsed, err := parseMemberUserID(rawID)
		if err != nil {
			return nil, err
		}
		userID = &parsed
	}
	user, err := h.svc.GetUser(ctx, ports.AdminGetUserInput{
		UserID: userID,
		Email:  rawEmail,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.GetUserResponse{
		User: toProtoUser(user),
	}), nil
}

// ListUserTeams lists keyset-paginated team memberships for a customer user on the isolated staff plane.
func (h *AdminAccountHandler) ListUserTeams(
	ctx context.Context,
	req *connect.Request[iamadminv1.ListUserTeamsRequest],
) (*connect.Response[iamadminv1.ListUserTeamsResponse], error) {
	userID, err := parseUserIDParam(req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	res, err := h.svc.ListUserTeams(ctx, ports.AdminListUserTeamsInput{
		UserID:    userID,
		Statuses:  req.Msg.GetStatuses(),
		Limit:     req.Msg.GetLimit(),
		PageToken: req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ListUserTeamsResponse{
		Items:         mapItems(res.Items, toProtoMembership),
		NextPageToken: res.NextPageToken,
	}), nil
}

// SuspendUser suspends an active customer account and revokes all active sessions.
func (h *AdminAccountHandler) SuspendUser(
	ctx context.Context,
	req *connect.Request[iamadminv1.SuspendUserRequest],
) (*connect.Response[iamadminv1.SuspendUserResponse], error) {
	userID, err := parseUserIDParam(req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	user, revoked, err := h.svc.SuspendUser(ctx, userID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.SuspendUserResponse{
		User:            toProtoUser(user),
		RevokedSessions: revoked,
	}), nil
}

// UnsuspendUser restores a suspended customer account back to ACTIVE.
func (h *AdminAccountHandler) UnsuspendUser(
	ctx context.Context,
	req *connect.Request[iamadminv1.UnsuspendUserRequest],
) (*connect.Response[iamadminv1.UnsuspendUserResponse], error) {
	userID, err := parseUserIDParam(req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	user, err := h.svc.UnsuspendUser(ctx, userID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.UnsuspendUserResponse{
		User: toProtoUser(user),
	}), nil
}

// RevokeUserSessions revokes all active customer sessions for a user on the isolated staff plane.
func (h *AdminAccountHandler) RevokeUserSessions(
	ctx context.Context,
	req *connect.Request[iamadminv1.RevokeUserSessionsRequest],
) (*connect.Response[iamadminv1.RevokeUserSessionsResponse], error) {
	userID, err := parseUserIDParam(req.Msg.GetUserId())
	if err != nil {
		return nil, err
	}
	revoked, err := h.svc.RevokeUserSessions(ctx, userID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.RevokeUserSessionsResponse{
		RevokedSessions: revoked,
	}), nil
}
