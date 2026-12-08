package transport

import (
	"context"
	"strings"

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
	req *iamadminv1.ListWaitlistEntriesRequest,
) (*iamadminv1.ListWaitlistEntriesResponse, error) {
	createdFrom, createdTo, err := optionalTimestampRange(req.GetCreatedFrom(), req.GetCreatedTo(), "created_from", "created_to")
	if err != nil {
		return nil, err
	}
	statuses := make([]public.WaitlistStatus, 0, len(req.GetStatuses()))
	for _, s := range req.GetStatuses() {
		statuses = append(statuses, public.WaitlistStatus(strings.ToUpper(strings.TrimSpace(s))))
	}
	out, err := h.svc.ListWaitlistEntries(ctx, public.ListWaitlistInput{
		Statuses:    statuses,
		Query:       req.GetQuery(),
		CreatedFrom: createdFrom,
		CreatedTo:   createdTo,
		Limit:       req.GetLimit(),
		PageToken:   req.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return &iamadminv1.ListWaitlistEntriesResponse{
		Items:         mapItems(out.Items, toProtoWaitlist),
		NextPageToken: out.NextPageToken,
	}, nil
}

// ApproveWaitlistEntry records staff approval for an admission request.
func (h *AdminAuthHandler) ApproveWaitlistEntry(
	ctx context.Context,
	req *iamadminv1.ApproveWaitlistEntryRequest,
) (*iamadminv1.ApproveWaitlistEntryResponse, error) {
	out, err := h.decideWaitlist(ctx, req.GetEntryId(), req.GetReason(), true, nil, false)
	if err != nil {
		return nil, err
	}
	return &iamadminv1.ApproveWaitlistEntryResponse{Entry: toProtoWaitlist(out)}, nil
}

// RejectWaitlistEntry records staff rejection for an admission request.
func (h *AdminAuthHandler) RejectWaitlistEntry(
	ctx context.Context,
	req *iamadminv1.RejectWaitlistEntryRequest,
) (*iamadminv1.RejectWaitlistEntryResponse, error) {
	var cooldownHours *int32
	if req != nil && req.CooldownHours != nil {
		cooldownHours = new(req.GetCooldownHours())
	}
	out, err := h.decideWaitlist(ctx, req.GetEntryId(), req.GetReason(), false, cooldownHours, req.GetPermanent())
	if err != nil {
		return nil, err
	}
	return &iamadminv1.RejectWaitlistEntryResponse{Entry: toProtoWaitlist(out)}, nil
}

// ListAuthSecurityEvents lists filtered, keyset-paginated immutable auth security events on the isolated staff plane.
func (h *AdminAuthHandler) ListAuthSecurityEvents(
	ctx context.Context,
	req *iamadminv1.ListAuthSecurityEventsRequest,
) (*iamadminv1.ListAuthSecurityEventsResponse, error) {
	actorID, teamID, err := parseSecurityEventEntityFilters(req.GetActorId(), req.GetContextTeamId())
	if err != nil {
		return nil, err
	}
	occurredFrom, occurredTo, err := optionalTimestampRange(req.GetOccurredFrom(), req.GetOccurredTo(), "occurred_from", "occurred_to")
	if err != nil {
		return nil, err
	}
	res, err := h.svc.ListAuthSecurityEvents(ctx, ports.AdminListAuthSecurityEventsInput{
		ActorType:     req.GetActorType(),
		ActorID:       actorID,
		ContextTeamID: teamID,
		Actions:       req.GetActions(),
		Outcomes:      req.GetOutcomes(),
		TargetType:    req.GetTargetType(),
		TargetID:      req.GetTargetId(),
		RequestID:     req.GetRequestId(),
		TraceID:       req.GetTraceId(),
		OccurredFrom:  occurredFrom,
		OccurredTo:    occurredTo,
		Limit:         req.GetLimit(),
		Cursor:        req.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return &iamadminv1.ListAuthSecurityEventsResponse{
		Items:         mapItems(res.Events, toProtoAuthSecurityEvent),
		NextPageToken: res.NextCursor,
	}, nil
}

// GetAdmissionSettings returns the effective customer admission mode and persisted override metadata.
func (h *AdminAuthHandler) GetAdmissionSettings(
	ctx context.Context,
	_ *iamadminv1.GetAdmissionSettingsRequest,
) (*iamadminv1.GetAdmissionSettingsResponse, error) {
	settings, err := h.svc.GetAdmissionSettings(ctx)
	if err != nil {
		return nil, err
	}
	return &iamadminv1.GetAdmissionSettingsResponse{
		Settings: toProtoAdmissionSettings(settings),
	}, nil
}

// UpdateAdmissionSettings persists or clears the runtime customer admission mode override.
func (h *AdminAuthHandler) UpdateAdmissionSettings(
	ctx context.Context,
	req *iamadminv1.UpdateAdmissionSettingsRequest,
) (*iamadminv1.UpdateAdmissionSettingsResponse, error) {
	mode, err := fromProtoAdminAdmissionMode(req.GetAdmissionMode())
	if err != nil {
		return nil, err
	}
	ac, _ := authctx.FromContext(ctx)
	settings, err := h.svc.UpdateAdmissionSettings(ctx, public.UpdateAdmissionSettingsInput{
		StaffID:       ac.ActorID,
		AdmissionMode: mode,
		ClearOverride: req.GetClearOverride(),
		Reason:        req.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return &iamadminv1.UpdateAdmissionSettingsResponse{
		Settings: toProtoAdmissionSettings(settings),
	}, nil
}

func (h *AdminAuthHandler) decideWaitlist(
	ctx context.Context,
	entryID, reason string,
	approved bool,
	cooldownHours *int32,
	permanent bool,
) (public.WaitlistEntry, error) {
	id, err := parseID(entryID, "entry_id")
	if err != nil {
		return public.WaitlistEntry{}, err
	}
	ac, _ := authctx.FromContext(ctx)
	return h.svc.DecideWaitlistEntry(ctx, public.DecideWaitlistInput{
		EntryID:       id,
		StaffID:       ac.ActorID,
		Reason:        reason,
		Approved:      approved,
		CooldownHours: cooldownHours,
		Permanent:     permanent,
	})
}
