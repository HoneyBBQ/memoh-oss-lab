// Package transport mounts customer and staff ConnectRPC services for the audit domain.
package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/felinics/memoh/v2/domains/audit/public"
	auditv1 "github.com/felinics/memoh/v2/gen/proto/audit/v1"
	"github.com/felinics/memoh/v2/gen/proto/audit/v1/auditv1connect"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var (
	_ auditv1connect.AuditServiceHandler      = (*Handler)(nil)
	_ auditv1connect.AdminAuditServiceHandler = (*Handler)(nil)
)

// Service defines the narrow domain orchestration contract invoked by audit ConnectRPC handlers.
type Service interface {
	ListTeamEvents(ctx context.Context, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error)
	ListAdminEvents(ctx context.Context, teamID uuid.UUID, action string, limit int32) ([]public.TeamEvent, error)
}

// Handler exposes ConnectRPC procedures for customer and staff audit event queries.
type Handler struct {
	svc Service
}

// NewHandler constructs an audit ConnectRPC Handler.
func NewHandler(svc Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterPublic mounts customer-plane AuditService procedures onto reg and router.
func (h *Handler) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := auditv1.File_audit_v1_audit_proto.Services().ByName("AuditService")
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return auditv1connect.NewAuditServiceHandler(h, opts...)
	})
}

// RegisterAdmin mounts staff read-only AdminAuditService procedures onto reg and router.
func (h *Handler) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := auditv1.File_audit_v1_audit_proto.Services().ByName("AdminAuditService")
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return auditv1connect.NewAdminAuditServiceHandler(h, opts...)
	})
}

// ListTeamEvents lists immutable audit events for the authenticated caller's active team.
func (h *Handler) ListTeamEvents(
	ctx context.Context,
	req *connect.Request[auditv1.ListTeamEventsRequest],
) (*connect.Response[auditv1.ListTeamEventsResponse], error) {
	ac, err := authctx.RequireTeam(ctx)
	if err != nil {
		return nil, err
	}
	events, err := h.svc.ListTeamEvents(ctx, ac.TeamID, req.Msg.GetAction(), req.Msg.GetLimit())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&auditv1.ListTeamEventsResponse{
		Items: toProtoTeamEvents(events),
	}), nil
}

// ListAllTeamEvents lists immutable team audit events across teams for authorized staff.
func (h *Handler) ListAllTeamEvents(
	ctx context.Context,
	req *connect.Request[auditv1.ListAllTeamEventsRequest],
) (*connect.Response[auditv1.ListAllTeamEventsResponse], error) {
	var teamFilter uuid.UUID
	if rawTeam := strings.TrimSpace(req.Msg.GetTeamId()); rawTeam != "" {
		parsed, err := uuid.Parse(rawTeam)
		if err != nil {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid team_id UUID filter")
		}
		teamFilter = parsed
	}
	events, err := h.svc.ListAdminEvents(ctx, teamFilter, req.Msg.GetAction(), req.Msg.GetLimit())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&auditv1.ListAllTeamEventsResponse{
		Items: toProtoTeamEvents(events),
	}), nil
}

func toProtoTeamEvents(events []public.TeamEvent) []*auditv1.TeamEvent {
	out := make([]*auditv1.TeamEvent, 0, len(events))
	for _, evt := range events {
		out = append(out, &auditv1.TeamEvent{
			Id:           evt.ID.String(),
			TeamId:       evt.TeamID.String(),
			ActorType:    string(evt.ActorType),
			ActorId:      evt.ActorID.String(),
			Action:       evt.Action,
			TargetType:   evt.TargetType,
			TargetId:     evt.TargetID,
			MetadataJson: marshalMetadataJSON(evt.Metadata),
			OccurredAt:   timestamppb.New(evt.OccurredAt),
		})
	}
	return out
}

func marshalMetadataJSON(meta map[string]any) []byte {
	if len(meta) == 0 {
		return []byte("{}")
	}
	rawJSON, err := json.Marshal(meta)
	if err != nil || !json.Valid(rawJSON) {
		return []byte("{}")
	}
	return rawJSON
}
