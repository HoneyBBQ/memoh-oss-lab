package transport

import (
	"context"
	"strings"
	"uuid"

	"connectrpc.com/connect"

	notificationsadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1"
	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

// CreateAnnouncement creates a bounded site-wide maintenance or release banner on the staff plane.
func (a *adminHandler) CreateAnnouncement(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.CreateAnnouncementRequest],
) (*connect.Response[notificationsadminv1.CreateAnnouncementResponse], error) {
	ac, ok := authctx.FromContext(ctx)
	if !ok || ac.Plane != authctx.PlaneStaff || ac.ActorID == uuid.Nil() {
		return nil, apperr.New(apperr.KindPermissionDenied, authctx.CodeStaffOnly, "staff identity required")
	}
	startsAt, endsAt := protoTimeRange(req.Msg.GetStartsAt(), req.Msg.GetEndsAt())
	locales, err := parseProtoAnnouncementLocales(req.Msg.GetLocales())
	if err != nil {
		return nil, err
	}
	created, err := a.h.admin.CreateAnnouncement(a.h.withRequestLocale(ctx), public.CreateAnnouncementInput{
		StaffActorID: ac.ActorID,
		Severity:     public.Severity(strings.ToUpper(strings.TrimSpace(req.Msg.GetSeverity()))),
		Locales:      locales,
		ActionPath:   req.Msg.GetActionPath(),
		StartsAt:     startsAt,
		EndsAt:       endsAt,
		AuditReason:  req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsadminv1.CreateAnnouncementResponse{
		Announcement: toProtoAnnouncement(created),
	}), nil
}

// ListAnnouncements lists keyset-paginated, server-filtered site-wide announcements on the isolated staff plane.
func (a *adminHandler) ListAnnouncements(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.ListAnnouncementsRequest],
) (*connect.Response[notificationsadminv1.ListAnnouncementsResponse], error) {
	severities := make([]public.Severity, 0, len(req.Msg.GetSeverities()))
	for _, raw := range req.Msg.GetSeverities() {
		severities = append(severities, public.Severity(raw))
	}
	page, err := a.h.admin.ListAnnouncements(a.h.withRequestLocale(ctx), public.ListAnnouncementsParams{
		Severities:     severities,
		Enabled:        req.Msg.Enabled,
		LifecycleState: req.Msg.GetLifecycleState(),
		Limit:          req.Msg.GetLimit(),
		PageToken:      req.Msg.GetPageToken(),
		Reason:         req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*notificationsv1.Announcement, 0, len(page.Items))
	for _, ann := range page.Items {
		out = append(out, toProtoAnnouncement(ann))
	}
	return connect.NewResponse(&notificationsadminv1.ListAnnouncementsResponse{
		Items:         out,
		NextPageToken: page.NextPageToken,
	}), nil
}

// UpdateAnnouncement updates copy, schedule, severity, or enabled flag for an announcement on the staff plane.
func (a *adminHandler) UpdateAnnouncement(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.UpdateAnnouncementRequest],
) (*connect.Response[notificationsadminv1.UpdateAnnouncementResponse], error) {
	id, err := parseTypedID(req.Msg.GetAnnouncementId(), fieldAnnouncementID, public.ParseAnnouncementID, public.AnnouncementIDFromUUID)
	if err != nil {
		return nil, err
	}
	startsAt, endsAt := protoTimeRange(req.Msg.GetStartsAt(), req.Msg.GetEndsAt())
	locales, err := parseProtoAnnouncementLocales(req.Msg.GetLocales())
	if err != nil {
		return nil, err
	}
	updated, err := a.h.admin.UpdateAnnouncement(a.h.withRequestLocale(ctx), public.UpdateAnnouncementInput{
		ID:         id,
		Severity:   public.Severity(strings.ToUpper(strings.TrimSpace(req.Msg.GetSeverity()))),
		Locales:    locales,
		ActionPath: req.Msg.GetActionPath(),
		StartsAt:   startsAt,
		EndsAt:     endsAt,
		Enabled:    req.Msg.GetEnabled(),
		Reason:     req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsadminv1.UpdateAnnouncementResponse{
		Announcement: toProtoAnnouncement(updated),
	}), nil
}

// DisableAnnouncement disables a site-wide announcement by ID on the isolated staff plane.
func (a *adminHandler) DisableAnnouncement(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.DisableAnnouncementRequest],
) (*connect.Response[notificationsadminv1.DisableAnnouncementResponse], error) {
	id, err := parseTypedID(req.Msg.GetAnnouncementId(), fieldAnnouncementID, public.ParseAnnouncementID, public.AnnouncementIDFromUUID)
	if err != nil {
		return nil, err
	}
	updated, err := a.h.admin.DisableAnnouncement(a.h.withRequestLocale(ctx), id, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsadminv1.DisableAnnouncementResponse{
		Announcement: toProtoAnnouncement(updated),
	}), nil
}

// ListDeliveries lists keyset-paginated zero-PII notification delivery records on the isolated staff plane.
func (a *adminHandler) ListDeliveries(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.ListDeliveriesRequest],
) (*connect.Response[notificationsadminv1.ListDeliveriesResponse], error) {
	streams := make([]public.Stream, 0, len(req.Msg.GetStreams()))
	for _, raw := range req.Msg.GetStreams() {
		streams = append(streams, public.Stream(raw))
	}
	statuses := make([]public.DeliveryStatus, 0, len(req.Msg.GetStatuses()))
	for _, raw := range req.Msg.GetStatuses() {
		statuses = append(statuses, public.DeliveryStatus(raw))
	}

	page, err := a.h.admin.ListDeliveries(ctx, public.ListDeliveriesParams{
		Streams:        streams,
		Statuses:       statuses,
		RecipientEmail: req.Msg.GetRecipientEmail(),
		TemplateID:     req.Msg.GetTemplateId(),
		ErrorCode:      req.Msg.GetErrorCode(),
		CreatedFrom:    optionalProtoTime(req.Msg.GetCreatedFrom()),
		CreatedTo:      optionalProtoTime(req.Msg.GetCreatedTo()),
		Limit:          req.Msg.GetLimit(),
		PageToken:      req.Msg.GetPageToken(),
		Reason:         req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*notificationsadminv1.DeliveryRecord, 0, len(page.Items))
	for _, d := range page.Items {
		out = append(out, toProtoDelivery(d))
	}
	return connect.NewResponse(&notificationsadminv1.ListDeliveriesResponse{
		Items:         out,
		NextPageToken: page.NextPageToken,
	}), nil
}

// ListSuppressions lists keyset-paginated zero-PII recipient suppression records on the isolated staff plane.
func (a *adminHandler) ListSuppressions(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.ListSuppressionsRequest],
) (*connect.Response[notificationsadminv1.ListSuppressionsResponse], error) {
	reasons := make([]public.SuppressionReason, 0, len(req.Msg.GetSuppressionReasons()))
	for _, raw := range req.Msg.GetSuppressionReasons() {
		reasons = append(reasons, public.SuppressionReason(raw))
	}

	page, err := a.h.admin.ListSuppressions(ctx, public.ListSuppressionsParams{
		RecipientEmail:     req.Msg.GetRecipientEmail(),
		SuppressionReasons: reasons,
		CreatedFrom:        optionalProtoTime(req.Msg.GetCreatedFrom()),
		CreatedTo:          optionalProtoTime(req.Msg.GetCreatedTo()),
		Limit:              req.Msg.GetLimit(),
		PageToken:          req.Msg.GetPageToken(),
		Reason:             req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*notificationsadminv1.Suppression, 0, len(page.Items))
	for _, sup := range page.Items {
		out = append(out, toProtoSuppression(sup))
	}
	return connect.NewResponse(&notificationsadminv1.ListSuppressionsResponse{
		Items:         out,
		NextPageToken: page.NextPageToken,
	}), nil
}

// DeleteSuppression removes an email suppression entry by email or raw HMAC hex on the isolated staff plane.
func (a *adminHandler) DeleteSuppression(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.DeleteSuppressionRequest],
) (*connect.Response[notificationsadminv1.DeleteSuppressionResponse], error) {
	deleted, err := a.h.admin.DeleteSuppression(ctx, req.Msg.GetRecipientEmail(), req.Msg.GetRecipientHmacHex(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsadminv1.DeleteSuppressionResponse{Deleted: deleted}), nil
}

// SendOperationalNotice dispatches a bounded staff-authored operational notice email via operational.notice.v1.
func (a *adminHandler) SendOperationalNotice(
	ctx context.Context,
	req *connect.Request[notificationsadminv1.SendOperationalNoticeRequest],
) (*connect.Response[notificationsadminv1.SendOperationalNoticeResponse], error) {
	ac, ok := authctx.FromContext(ctx)
	if !ok || ac.Plane != authctx.PlaneStaff || ac.ActorID == uuid.Nil() {
		return nil, apperr.New(apperr.KindPermissionDenied, authctx.CodeStaffOnly, "staff identity required")
	}
	userIDs, err := parseUserIDs(req.Msg.GetUserIds())
	if err != nil {
		return nil, err
	}
	res, err := a.h.admin.SendOperationalNotice(a.h.withRequestLocale(ctx), public.SendOperationalNoticeInput{
		StaffActorID:    ac.ActorID,
		Title:           req.Msg.GetTitle(),
		MarkdownBody:    req.Msg.GetMarkdownBody(),
		ActionPath:      req.Msg.GetActionPath(),
		ActionLabel:     req.Msg.GetActionLabel(),
		RecipientEmails: req.Msg.GetRecipientEmails(),
		UserIDs:         userIDs,
		Locale:          req.Msg.GetLocale(),
		Mandatory:       req.Msg.GetMandatory(),
		IdempotencyKey:  req.Msg.GetIdempotencyKey(),
		Reason:          req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsadminv1.SendOperationalNoticeResponse{
		EnqueuedCount: res.EnqueuedCount,
		SkippedCount:  res.SkippedCount,
	}), nil
}
