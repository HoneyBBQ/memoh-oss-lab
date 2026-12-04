package transport

import (
	"context"

	"connectrpc.com/connect"

	templatev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

// GetStatus verifies complete-mediation authorization and RLS team scope for the template domain.
func (h *Handler) GetStatus(
	ctx context.Context,
	_ *connect.Request[templatev1.GetStatusRequest],
) (*connect.Response[templatev1.GetStatusResponse], error) {
	ac, err := authctx.RequireTeam(ctx)
	if err != nil {
		return nil, err
	}
	items, err := h.svc.ListItems(ctx, ac.TeamID, pagination.DefaultLimit)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&templatev1.GetStatusResponse{
		Status: "ok",
		TeamId: ac.TeamID.String(),
		Items:  toProtoItems(items),
	}), nil
}
