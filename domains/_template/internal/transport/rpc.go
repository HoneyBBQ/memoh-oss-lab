// Package transport implements ConnectRPC handlers for the template domain without importing store or kernel/db.
package transport

import (
	"context"
	"net/http"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	templateadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/admin/v1/templateadminv1connect"
	templatev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/template/v1/templatev1connect"
	"github.com/felinics/memoh/v2/domains/_template/internal/ports"
	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var (
	_ templatev1connect.TemplateServiceHandler      = (*Handler)(nil)
	_ templateadminv1connect.TemplateServiceHandler = (*adminHandler)(nil)
)

// Service defines the narrow domain capability surface consumed by the template RPC transport.
type Service interface {
	ListItems(ctx context.Context, teamID uuid.UUID, limit int32) ([]public.Item, error)
	ListAdminItems(ctx context.Context, in ports.AdminListItemsInput) (ports.AdminListItemsPage, error)
}

// Handler binds template ConnectRPC procedures to Service without importing store or kernel/db.
type Handler struct {
	svc Service
}

// NewHandler constructs a transport Handler.
func NewHandler(svc Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterPublic mounts customer-plane ConnectRPC procedures onto publicReg and router.
func (h *Handler) RegisterPublic(publicReg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if publicReg == nil {
		return
	}
	sd := templatev1.File_memoh_template_v1_template_proto.Services().ByName("TemplateService")
	publicReg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return templatev1connect.NewTemplateServiceHandler(h, opts...)
	})
}

// RegisterAdmin mounts staff-plane ConnectRPC procedures onto adminReg and router.
func (h *Handler) RegisterAdmin(adminReg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if adminReg == nil {
		return
	}
	sd := templateadminv1.File_memoh_template_admin_v1_template_proto.Services().ByName("TemplateService")
	adminReg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return templateadminv1connect.NewTemplateServiceHandler(h.AdminHandler(), opts...)
	})
}

// AdminHandler returns the staff-plane ConnectRPC handler bound to the same Service.
func (h *Handler) AdminHandler() templateadminv1connect.TemplateServiceHandler {
	return &adminHandler{svc: h.svc}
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
