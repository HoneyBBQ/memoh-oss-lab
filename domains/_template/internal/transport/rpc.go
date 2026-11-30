// Package transport implements ConnectRPC handlers for the template domain without importing store or kernel/db.
package transport

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/felinics/memoh/v2/domains/_template/internal/service"
	"github.com/felinics/memoh/v2/domains/_template/public"
	templatev1 "github.com/felinics/memoh/v2/gen/proto/template/v1"
	"github.com/felinics/memoh/v2/gen/proto/template/v1/templatev1connect"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var _ templatev1connect.TemplateServiceHandler = (*Handler)(nil)

// Handler binds template ConnectRPC procedures to Service without importing store or kernel/db.
type Handler struct {
	svc *service.Service
}

// NewHandler constructs a transport Handler.
func NewHandler(svc *service.Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterRPC mounts customer-plane ConnectRPC procedures onto publicReg and router.
func (h *Handler) RegisterRPC(publicReg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if publicReg == nil {
		return
	}
	sd := templatev1.File_template_v1_template_proto.Services().ByName("TemplateService")
	publicReg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return templatev1connect.NewTemplateServiceHandler(h, opts...)
	})
}

// RegisterAdminRPC is reserved for optional staff read-only ConnectRPC services.
func (h *Handler) RegisterAdminRPC(*rpckit.ServiceRegistrar, *httpkit.Router) {}

// GetStatus verifies complete-mediation authorization and RLS team scope for the template domain.
func (h *Handler) GetStatus(
	ctx context.Context,
	_ *connect.Request[templatev1.GetStatusRequest],
) (*connect.Response[templatev1.GetStatusResponse], error) {
	ac, err := authctx.RequireTeam(ctx)
	if err != nil {
		return nil, err
	}
	items, err := h.svc.ListItems(ctx, ac.TeamID, 50)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&templatev1.GetStatusResponse{
		Status: "ok",
		TeamId: ac.TeamID.String(),
		Items:  toProtoItems(items),
	}), nil
}

func toProtoItems(items []public.Item) []*templatev1.Item {
	out := make([]*templatev1.Item, 0, len(items))
	for _, it := range items {
		out = append(out, &templatev1.Item{
			Id:        it.ID.String(),
			TeamId:    it.TeamID.String(),
			Name:      it.Name,
			CreatedBy: it.CreatedBy.String(),
			CreatedAt: timestamppb.New(it.CreatedAt),
		})
	}
	return out
}
