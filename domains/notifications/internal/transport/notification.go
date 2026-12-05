package transport

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"connectrpc.com/connect"

	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

// GetUnreadCount returns the unread badge count for the authenticated customer user.
func (h *Handler) GetUnreadCount(
	ctx context.Context,
	req *connect.Request[notificationsv1.GetUnreadCountRequest],
) (*connect.Response[notificationsv1.GetUnreadCountResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	count, err := h.inbox.GetUnreadCount(ctx, userID, scopeTeam)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.GetUnreadCountResponse{UnreadCount: count}), nil
}

// ListInboxItems returns a keyset-paginated, server-filtered page of personal inbox items for the authenticated user.
func (h *Handler) ListInboxItems(
	ctx context.Context,
	req *connect.Request[notificationsv1.ListInboxItemsRequest],
) (*connect.Response[notificationsv1.ListInboxItemsResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}

	categories := make([]public.Category, 0, len(req.Msg.GetCategories()))
	for _, raw := range req.Msg.GetCategories() {
		categories = append(categories, public.Category(raw))
	}
	severities := make([]public.Severity, 0, len(req.Msg.GetSeverities()))
	for _, raw := range req.Msg.GetSeverities() {
		severities = append(severities, public.Severity(raw))
	}

	page, err := h.inbox.ListInboxItems(ctx, public.ListInboxItemsParams{
		RecipientUserID: userID,
		IsRead:          req.Msg.IsRead,
		ScopeTeamID:     scopeTeam,
		Categories:      categories,
		Severities:      severities,
		Limit:           req.Msg.GetLimit(),
		PageToken:       req.Msg.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	out := make([]*notificationsv1.InboxItem, 0, len(page.Items))
	for _, it := range page.Items {
		out = append(out, toProtoInboxItem(it))
	}
	return connect.NewResponse(&notificationsv1.ListInboxItemsResponse{
		Items:         out,
		NextPageToken: page.NextPageToken,
	}), nil
}

// MarkInboxItemRead marks one personal inbox item as read.
func (h *Handler) MarkInboxItemRead(
	ctx context.Context,
	req *connect.Request[notificationsv1.MarkInboxItemReadRequest],
) (*connect.Response[notificationsv1.MarkInboxItemReadResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	itemID, err := parseTypedID(req.Msg.GetItemId(), fieldItemID, public.ParseInboxItemID, public.InboxItemIDFromUUID)
	if err != nil {
		return nil, err
	}
	updated, err := h.inbox.MarkInboxItemRead(ctx, userID, itemID)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.MarkInboxItemReadResponse{Item: toProtoInboxItem(updated)}), nil
}

// MarkAllInboxRead marks all unread personal inbox items for the authenticated customer user as read.
func (h *Handler) MarkAllInboxRead(
	ctx context.Context,
	req *connect.Request[notificationsv1.MarkAllInboxReadRequest],
) (*connect.Response[notificationsv1.MarkAllInboxReadResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	n, err := h.inbox.MarkAllInboxRead(ctx, userID, scopeTeam)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.MarkAllInboxReadResponse{MarkedCount: n}), nil
}

// DeleteInboxItem deletes one personal inbox item owned by the authenticated customer user.
func (h *Handler) DeleteInboxItem(
	ctx context.Context,
	req *connect.Request[notificationsv1.DeleteInboxItemRequest],
) (*connect.Response[notificationsv1.DeleteInboxItemResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	itemID, err := parseTypedID(req.Msg.GetItemId(), fieldItemID, public.ParseInboxItemID, public.InboxItemIDFromUUID)
	if err != nil {
		return nil, err
	}
	if err := h.inbox.DeleteInboxItem(ctx, userID, itemID); err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.DeleteInboxItemResponse{}), nil
}

// GetPreferences returns effective canonical-channel notification preferences and category metadata for the authenticated customer user.
func (h *Handler) GetPreferences(
	ctx context.Context,
	req *connect.Request[notificationsv1.GetPreferencesRequest],
) (*connect.Response[notificationsv1.GetPreferencesResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	view, err := h.inbox.GetPreferences(ctx, userID, scopeTeam)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.GetPreferencesResponse{
		Items:      toProtoPreferences(view.Items),
		Categories: toProtoPreferenceCategories(view.Categories),
	}), nil
}

// UpdatePreferences updates or resets non-mandatory canonical-channel notification preferences for the authenticated customer user.
func (h *Handler) UpdatePreferences(
	ctx context.Context,
	req *connect.Request[notificationsv1.UpdatePreferencesRequest],
) (*connect.Response[notificationsv1.UpdatePreferencesResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	if req.Msg.GetResetToDefault() {
		if len(req.Msg.GetPatches()) > 0 {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "cannot specify patches when reset_to_default is true")
		}
		view, resetErr := h.inbox.ResetPreferences(ctx, userID, scopeTeam)
		if resetErr != nil {
			return nil, resetErr
		}
		return connect.NewResponse(&notificationsv1.UpdatePreferencesResponse{
			Items:      toProtoPreferences(view.Items),
			Categories: toProtoPreferenceCategories(view.Categories),
		}), nil
	}
	patches := make([]public.PreferencePatch, 0, len(req.Msg.GetPatches()))
	for _, p := range req.Msg.GetPatches() {
		patches = append(patches, public.PreferencePatch{
			Category:       public.Category(strings.ToUpper(strings.TrimSpace(p.GetCategory()))),
			Channels:       maps.Clone(p.GetChannels()),
			ResetToDefault: p.GetResetToDefault(),
		})
	}
	view, err := h.inbox.UpdatePreferences(ctx, userID, scopeTeam, patches)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.UpdatePreferencesResponse{
		Items:      toProtoPreferences(view.Items),
		Categories: toProtoPreferenceCategories(view.Categories),
	}), nil
}

// ListActiveAnnouncements returns active site-wide maintenance or release banners on the public plane,
// excluding banners dismissed by the authenticated customer caller.
func (h *Handler) ListActiveAnnouncements(
	ctx context.Context,
	_ *connect.Request[notificationsv1.ListActiveAnnouncementsRequest],
) (*connect.Response[notificationsv1.ListActiveAnnouncementsResponse], error) {
	items, err := h.inbox.ListActiveAnnouncements(h.withRequestLocale(ctx))
	if err != nil {
		return nil, err
	}
	out := make([]*notificationsv1.Announcement, 0, len(items))
	for _, ann := range items {
		out = append(out, toProtoAnnouncement(ann))
	}
	return connect.NewResponse(&notificationsv1.ListActiveAnnouncementsResponse{Items: out}), nil
}

// DismissAnnouncement idempotently dismisses a site-wide announcement for the authenticated customer user.
func (h *Handler) DismissAnnouncement(
	ctx context.Context,
	req *connect.Request[notificationsv1.DismissAnnouncementRequest],
) (*connect.Response[notificationsv1.DismissAnnouncementResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	annID, err := parseTypedID(req.Msg.GetAnnouncementId(), fieldAnnouncementID, public.ParseAnnouncementID, public.AnnouncementIDFromUUID)
	if err != nil {
		return nil, err
	}
	if err := h.inbox.DismissAnnouncement(ctx, userID, annID); err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.DismissAnnouncementResponse{}), nil
}

func (h *Handler) checkUnsubscribeRateLimit(ctx context.Context, _ *http.Request) error {
	if h.unsub == nil {
		return nil
	}
	token := strings.TrimSpace(httpkit.WebhookPathValue(ctx, unsubscribeTokenParam))
	clientIP := strings.TrimSpace(httpkit.RequestMetaFromContext(ctx).ClientIP)
	return h.unsub.CheckUnsubscribeRateLimit(ctx, token, clientIP)
}

func (h *Handler) verifyUnsubscribeRequest(r *http.Request, _ []byte) error {
	if h.unsub == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "unsubscribe service is not configured")
	}
	ctx := r.Context()
	token := strings.TrimSpace(httpkit.WebhookPathValue(ctx, unsubscribeTokenParam))
	claims, err := h.unsub.VerifyUnsubscribeToken(token)
	if err != nil {
		return err
	}
	httpkit.SetWebhookVerified(ctx, claims)
	return nil
}

func (h *Handler) applyOneClickUnsubscribe(ctx context.Context, _ http.Header, rawBody []byte) error {
	// RFC 8058 §3.1: receivers send "List-Unsubscribe=One-Click" as form data in POST body; empty POST is also accepted.
	bodyStr := strings.TrimSpace(string(rawBody))
	if bodyStr != "" {
		vals, parseErr := url.ParseQuery(bodyStr)
		if parseErr != nil || vals.Get(rfc8058FormKey) != rfc8058FormValue {
			return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "RFC 8058 body must equal List-Unsubscribe=One-Click")
		}
	}
	claims, ok := httpkit.WebhookVerified[domain.UnsubscribeClaims](ctx)
	if !ok {
		return apperr.New(apperr.KindUnauthenticated, public.CodeInvalidUnsubscribeToken, "missing verified unsubscribe token claims")
	}
	return h.unsub.ApplyVerifiedUnsubscribe(ctx, claims)
}
