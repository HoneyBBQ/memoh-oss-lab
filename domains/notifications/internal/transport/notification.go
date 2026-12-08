package transport

import (
	"context"

	"connectrpc.com/connect"

	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/domains/notifications/public"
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
	scopeTeam, hasTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	count, err := h.inbox.GetUnreadCount(ctx, userID, optionalUUIDPtr(scopeTeam, hasTeam))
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
	scopeTeam, hasTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	readState, err := fromProtoReadStateFilter(req.Msg.GetReadState())
	if err != nil {
		return nil, err
	}

	categories := make([]public.Category, 0, len(req.Msg.GetCategories()))
	for _, raw := range req.Msg.GetCategories() {
		categories = append(categories, public.Category(raw))
	}
	severities := make([]public.Severity, 0, len(req.Msg.GetSeverities()))
	for _, raw := range req.Msg.GetSeverities() {
		sev, sevErr := fromProtoSeverity(raw)
		if sevErr != nil {
			return nil, sevErr
		}
		severities = append(severities, sev)
	}

	readCtx := h.withRequestLocale(ctx, req.Header().Get(httpkit.HeaderAcceptLanguage))
	page, err := h.inbox.ListInboxItems(readCtx, public.ListInboxItemsParams{
		RecipientUserID: userID,
		ScopeTeamID:     optionalUUIDPtr(scopeTeam, hasTeam),
		ReadState:       readState,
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
	readCtx := h.withRequestLocale(ctx, req.Header().Get(httpkit.HeaderAcceptLanguage))
	updated, err := h.inbox.MarkInboxItemRead(readCtx, userID, itemID)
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
	scopeTeam, hasTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	n, err := h.inbox.MarkAllInboxRead(ctx, userID, optionalUUIDPtr(scopeTeam, hasTeam))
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

// GetPreferences returns effective 4NF notification preferences across all registered categories and channels.
func (h *Handler) GetPreferences(
	ctx context.Context,
	req *connect.Request[notificationsv1.GetPreferencesRequest],
) (*connect.Response[notificationsv1.GetPreferencesResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, hasTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	views, err := h.inbox.GetPreferences(ctx, userID, optionalUUIDPtr(scopeTeam, hasTeam))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.GetPreferencesResponse{
		Preferences: toProtoCategoryPreferences(views),
	}), nil
}

// UpdatePreferences applies atomic per-(category, channel) preference patches for the authenticated customer user.
func (h *Handler) UpdatePreferences(
	ctx context.Context,
	req *connect.Request[notificationsv1.UpdatePreferencesRequest],
) (*connect.Response[notificationsv1.UpdatePreferencesResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, hasTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	patches := make([]public.ChannelPreferencePatch, 0, len(req.Msg.GetPatches()))
	for _, rawPatch := range req.Msg.GetPatches() {
		patch, parseErr := fromProtoPreferencePatch(rawPatch)
		if parseErr != nil {
			return nil, parseErr
		}
		patches = append(patches, patch)
	}
	views, err := h.inbox.UpdatePreferences(ctx, userID, optionalUUIDPtr(scopeTeam, hasTeam), patches)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.UpdatePreferencesResponse{
		Preferences: toProtoCategoryPreferences(views),
	}), nil
}

// ResetPreferences removes persisted 4NF preference overrides at the requested scope (all categories or one category).
func (h *Handler) ResetPreferences(
	ctx context.Context,
	req *connect.Request[notificationsv1.ResetPreferencesRequest],
) (*connect.Response[notificationsv1.ResetPreferencesResponse], error) {
	userID, err := requireCustomerActorID(ctx)
	if err != nil {
		return nil, err
	}
	scopeTeam, hasTeam, err := parseOptionalScopeTeamID(req.Msg.GetScopeTeamId())
	if err != nil {
		return nil, err
	}
	category, hasCategory, err := parseOptionalCategory(req.Msg.GetCategory())
	if err != nil {
		return nil, err
	}
	views, err := h.inbox.ResetPreferences(ctx, userID, optionalUUIDPtr(scopeTeam, hasTeam), optionalCategoryPtr(category, hasCategory))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&notificationsv1.ResetPreferencesResponse{
		Preferences: toProtoCategoryPreferences(views),
	}), nil
}
