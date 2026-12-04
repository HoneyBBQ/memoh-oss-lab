package transport

import (
	"context"
	"strings"

	"connectrpc.com/connect"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

var _ iamadminv1connect.AuthServiceHandler = (*AdminAuthHandler)(nil)

// AdminAuthHandler serves staff-plane memoh.iam.admin.v1.AuthService RPCs (waitlist moderation and auth security events).
type AdminAuthHandler struct {
	svc AdminAuthService
}

// ListWaitlistEntries pages through the staff admission backlog with server-side filters and keyset cursors.
func (h *AdminAuthHandler) ListWaitlistEntries(
	ctx context.Context,
	req *connect.Request[iamadminv1.ListWaitlistEntriesRequest],
) (*connect.Response[iamadminv1.ListWaitlistEntriesResponse], error) {
	createdFrom, createdTo, err := optionalTimestampRange(req.Msg.GetCreatedFrom(), req.Msg.GetCreatedTo(), "created_from", "created_to")
	if err != nil {
		return nil, err
	}
	statuses := make([]public.WaitlistStatus, 0, len(req.Msg.GetStatuses()))
	for _, s := range req.Msg.GetStatuses() {
		statuses = append(statuses, public.WaitlistStatus(strings.ToUpper(strings.TrimSpace(s))))
	}
	out, err := h.svc.ListWaitlistEntries(ctx, public.ListWaitlistInput{
		Statuses:    statuses,
		Query:       req.Msg.GetQuery(),
		CreatedFrom: createdFrom,
		CreatedTo:   createdTo,
		Limit:       req.Msg.GetLimit(),
		PageToken:   req.Msg.GetPageToken(),
		Reason:      req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ListWaitlistEntriesResponse{
		Items:         mapItems(out.Items, toProtoWaitlist),
		NextPageToken: out.NextPageToken,
	}), nil
}

// ApproveWaitlistEntry records staff approval for an admission request.
func (h *AdminAuthHandler) ApproveWaitlistEntry(
	ctx context.Context,
	req *connect.Request[iamadminv1.ApproveWaitlistEntryRequest],
) (*connect.Response[iamadminv1.ApproveWaitlistEntryResponse], error) {
	out, err := h.decideWaitlist(ctx, req.Msg.GetEntryId(), req.Msg.GetReason(), true)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ApproveWaitlistEntryResponse{Entry: toProtoWaitlist(out)}), nil
}

// RejectWaitlistEntry records staff rejection for an admission request.
func (h *AdminAuthHandler) RejectWaitlistEntry(
	ctx context.Context,
	req *connect.Request[iamadminv1.RejectWaitlistEntryRequest],
) (*connect.Response[iamadminv1.RejectWaitlistEntryResponse], error) {
	out, err := h.decideWaitlist(ctx, req.Msg.GetEntryId(), req.Msg.GetReason(), false)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.RejectWaitlistEntryResponse{Entry: toProtoWaitlist(out)}), nil
}

// ListAuthSecurityEvents lists filtered, keyset-paginated immutable auth security events on the isolated staff plane.
func (h *AdminAuthHandler) ListAuthSecurityEvents(
	ctx context.Context,
	req *connect.Request[iamadminv1.ListAuthSecurityEventsRequest],
) (*connect.Response[iamadminv1.ListAuthSecurityEventsResponse], error) {
	actorID, teamID, err := parseSecurityEventEntityFilters(req.Msg.GetActorId(), req.Msg.GetContextTeamId())
	if err != nil {
		return nil, err
	}
	occurredFrom, occurredTo, err := optionalTimestampRange(req.Msg.GetOccurredFrom(), req.Msg.GetOccurredTo(), "occurred_from", "occurred_to")
	if err != nil {
		return nil, err
	}
	res, err := h.svc.ListAuthSecurityEvents(ctx, ports.AdminListAuthSecurityEventsInput{
		ActorType:     req.Msg.GetActorType(),
		ActorID:       actorID,
		ContextTeamID: teamID,
		Actions:       req.Msg.GetActions(),
		Outcomes:      req.Msg.GetOutcomes(),
		TargetType:    req.Msg.GetTargetType(),
		TargetID:      req.Msg.GetTargetId(),
		OccurredFrom:  occurredFrom,
		OccurredTo:    occurredTo,
		Limit:         req.Msg.GetLimit(),
		Cursor:        req.Msg.GetPageToken(),
		Reason:        req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ListAuthSecurityEventsResponse{
		Items:         mapItems(res.Events, toProtoAuthSecurityEvent),
		NextPageToken: res.NextCursor,
	}), nil
}

func (h *AdminAuthHandler) decideWaitlist(ctx context.Context, entryID, reason string, approved bool) (public.WaitlistEntry, error) {
	id, err := parseID(entryID, "entry_id")
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	ac, _ := authctx.FromContext(ctx)
	return h.svc.DecideWaitlistEntry(ctx, public.DecideWaitlistInput{
		EntryID:  id,
		StaffID:  ac.ActorID,
		Reason:   reason,
		Approved: approved,
	})
}
