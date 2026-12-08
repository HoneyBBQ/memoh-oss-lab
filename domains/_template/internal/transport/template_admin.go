package transport

import (
	"context"

	templateadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1"
	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

type adminHandler struct {
	svc Service
}

// ListItems lists template items across teams on the isolated staff read-only plane.
func (h *adminHandler) ListItems(
	ctx context.Context,
	req *templateadminv1.ListItemsRequest,
) (*templateadminv1.ListItemsResponse, error) {
	if err := authctx.Authorize(ctx, authctx.StaffReadOnly); err != nil {
		return nil, err
	}
	page, err := h.svc.ListAdminItems(ctx, ports.AdminListItemsInput{
		TeamID:    req.GetTeamId(),
		Query:     req.GetQuery(),
		Limit:     req.GetLimit(),
		PageToken: req.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return &templateadminv1.ListItemsResponse{
		Items:         toProtoItems(page.Items),
		NextPageToken: page.NextPageToken,
	}, nil
}
