// Package transport mounts customer/public ConnectRPC procedures for the OSS personal inbox
// and 4NF notification preference service.
package transport

import (
	"context"
	"net/http"
	"strings"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	serviceNotificationName = "NotificationService"
	fieldItemID             = "item_id"
)

var _ notificationsv1connect.NotificationServiceHandler = (*Handler)(nil)

// InboxService is the narrow customer-plane personal inbox and 4NF preference contract
// invoked by memoh.notifications.v1.NotificationService RPCs.
type InboxService interface {
	GetUnreadCount(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error)
	ListInboxItems(ctx context.Context, params public.ListInboxItemsParams) (public.InboxItemPage, error)
	MarkInboxItemRead(ctx context.Context, userID uuid.UUID, itemID public.InboxItemID) (public.InboxItem, error)
	MarkAllInboxRead(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error)
	DeleteInboxItem(ctx context.Context, userID uuid.UUID, itemID public.InboxItemID) error
	GetPreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) ([]public.CategoryPreferenceView, error)
	UpdatePreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID, patches []public.ChannelPreferencePatch) ([]public.CategoryPreferenceView, error)
	ResetPreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID, category *public.Category) ([]public.CategoryPreferenceView, error)
}

// Handler implements customer-plane memoh.notifications.v1.NotificationService RPCs.
type Handler struct {
	inbox         InboxService
	localeMatcher *i18n.Matcher
}

// NewHandler constructs a notifications transport Handler backed by InboxService.
func NewHandler(inbox InboxService, localeMatcher *i18n.Matcher) *Handler {
	if localeMatcher == nil {
		localeMatcher = i18n.DefaultMatcher()
	}
	return &Handler{
		inbox:         inbox,
		localeMatcher: localeMatcher,
	}
}

// RegisterPublic mounts memoh.notifications.v1.NotificationService onto reg and router.
func (h *Handler) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := notificationsv1.File_memoh_notifications_v1_notification_proto.Services().ByName(serviceNotificationName)
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return notificationsv1connect.NewNotificationServiceHandler(h, opts...)
	})
}

func (h *Handler) withRequestLocale(ctx context.Context, acceptLanguage string) context.Context {
	if _, ok := i18n.LocaleFromContext(ctx); ok {
		return ctx
	}
	header := strings.TrimSpace(acceptLanguage)
	if header == "" {
		header = strings.TrimSpace(httpkit.RequestMetaFromContext(ctx).AcceptLanguage)
	}
	if loc, ok := h.localeMatcher.MatchAcceptLanguage(header); ok {
		return i18n.WithLocale(ctx, loc)
	}
	return ctx
}

func requireCustomerActorID(ctx context.Context) (uuid.UUID, error) {
	ac, ok := authctx.FromContext(ctx)
	if !ok || ac.Plane != authctx.PlaneCustomer || ac.ActorID == uuid.Nil() {
		return uuid.Nil(), apperr.New(apperr.KindUnauthenticated, authctx.CodeUnauthenticated, "customer session required")
	}
	return ac.ActorID, nil
}

func parseOptionalScopeTeamID(raw string) (uuid.UUID, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return uuid.Nil(), false, nil
	}
	u, err := iampub.ParseTeamUUID(trimmed)
	if err != nil {
		return uuid.Nil(), false, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid scope_team_id")
	}
	return u, true, nil
}

func optionalUUIDPtr(u uuid.UUID, ok bool) *uuid.UUID {
	if !ok {
		return nil
	}
	return &u
}

func parseOptionalCategory(raw string) (public.Category, bool, error) {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", false, nil
	}
	cat := public.Category(trimmed)
	if !cat.Valid() {
		return "", false, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid category")
	}
	return cat, true, nil
}

func optionalCategoryPtr(cat public.Category, ok bool) *public.Category {
	if !ok {
		return nil
	}
	return &cat
}

func parseTypedID[T interface{ IsZero() bool }](
	raw, field string,
	parse func(string) (T, error),
	fromUUID func(uuid.UUID) T,
) (T, error) {
	var zero T
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zero, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid "+field)
	}
	if id, err := parse(trimmed); err == nil && !id.IsZero() {
		return id, nil
	}
	u, err := uuid.Parse(trimmed)
	if err != nil || u == uuid.Nil() {
		return zero, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid "+field)
	}
	return fromUUID(u), nil
}

func fromProtoReadStateFilter(f notificationsv1.ReadStateFilter) (public.ReadStateFilter, error) {
	switch f {
	case notificationsv1.ReadStateFilter_READ_STATE_FILTER_UNSPECIFIED:
		return public.ReadStateAll, nil
	case notificationsv1.ReadStateFilter_READ_STATE_FILTER_UNREAD:
		return public.ReadStateUnread, nil
	case notificationsv1.ReadStateFilter_READ_STATE_FILTER_READ:
		return public.ReadStateRead, nil
	default:
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid read_state filter")
	}
}

func fromProtoSeverity(s notificationsv1.Severity) (public.Severity, error) {
	switch s {
	case notificationsv1.Severity_SEVERITY_INFO:
		return public.SeverityInfo, nil
	case notificationsv1.Severity_SEVERITY_WARNING:
		return public.SeverityWarning, nil
	case notificationsv1.Severity_SEVERITY_CRITICAL:
		return public.SeverityCritical, nil
	case notificationsv1.Severity_SEVERITY_UNSPECIFIED:
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid severity filter")
	default:
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid severity filter")
	}
}

func fromProtoPreferencePatch(p *notificationsv1.ChannelPreferencePatch) (public.ChannelPreferencePatch, error) {
	if p == nil {
		return public.ChannelPreferencePatch{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "preference patch must not be null")
	}
	patch := public.ChannelPreferencePatch{
		Category: public.Category(strings.ToUpper(strings.TrimSpace(p.GetCategory()))),
		Channel:  public.Channel(strings.ToLower(strings.TrimSpace(p.GetChannel()))),
	}
	switch act := p.GetAction().(type) {
	case *notificationsv1.ChannelPreferencePatch_Enabled:
		enabled := act.Enabled
		patch.Enabled = &enabled
	case *notificationsv1.ChannelPreferencePatch_ResetToDefault:
		if !act.ResetToDefault {
			return public.ChannelPreferencePatch{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "reset_to_default must be true when selected")
		}
		patch.ResetToDefault = true
	default:
		return public.ChannelPreferencePatch{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "preference patch action is required")
	}
	return patch, nil
}

func toProtoSeverity(s public.Severity) notificationsv1.Severity {
	switch s {
	case public.SeverityInfo:
		return notificationsv1.Severity_SEVERITY_INFO
	case public.SeverityWarning:
		return notificationsv1.Severity_SEVERITY_WARNING
	case public.SeverityCritical:
		return notificationsv1.Severity_SEVERITY_CRITICAL
	default:
		return notificationsv1.Severity_SEVERITY_UNSPECIFIED
	}
}

func toProtoOptOutPolicy(p public.OptOutPolicy) notificationsv1.OptOutPolicy {
	switch p {
	case public.OptOutRequired:
		return notificationsv1.OptOutPolicy_OPT_OUT_POLICY_REQUIRED
	case public.OptOutConfigurable:
		return notificationsv1.OptOutPolicy_OPT_OUT_POLICY_CONFIGURABLE
	default:
		return notificationsv1.OptOutPolicy_OPT_OUT_POLICY_UNSPECIFIED
	}
}

func toProtoInboxItem(it public.InboxItem) *notificationsv1.InboxItem {
	var scopeTeam *string
	if it.ScopeTeamID != nil && *it.ScopeTeamID != uuid.Nil() {
		formatted := iampub.FormatTeamID(*it.ScopeTeamID)
		scopeTeam = &formatted
	}
	var actionPath *string
	if strings.TrimSpace(it.ActionPath) != "" {
		path := it.ActionPath
		actionPath = &path
	}
	var readAt *timestamppb.Timestamp
	if it.ReadAt != nil {
		readAt = timestamppb.New(*it.ReadAt)
	}
	return &notificationsv1.InboxItem{
		Id:              it.ID.String(),
		RecipientUserId: iampub.FormatUserID(it.RecipientUserID),
		ScopeTeamId:     scopeTeam,
		Category:        string(it.Category),
		Severity:        toProtoSeverity(it.Severity),
		Locale:          it.Locale,
		Title:           it.Title,
		Body:            it.Body,
		ActionPath:      actionPath,
		CreatedAt:       timestamppb.New(it.CreatedAt),
		ReadAt:          readAt,
	}
}

func toProtoCategoryPreferences(views []public.CategoryPreferenceView) []*notificationsv1.CategoryPreference {
	out := make([]*notificationsv1.CategoryPreference, 0, len(views))
	for _, view := range views {
		var scopeTeam *string
		if view.ScopeTeamID != nil && *view.ScopeTeamID != uuid.Nil() {
			formatted := iampub.FormatTeamID(*view.ScopeTeamID)
			scopeTeam = &formatted
		}
		channels := make([]*notificationsv1.ChannelPreference, 0, len(view.Channels))
		for _, ch := range view.Channels {
			var updatedAt *timestamppb.Timestamp
			if ch.UpdatedAt != nil && !ch.UpdatedAt.IsZero() {
				updatedAt = timestamppb.New(*ch.UpdatedAt)
			}
			channels = append(channels, &notificationsv1.ChannelPreference{
				Channel:        string(ch.Channel),
				Enabled:        ch.Enabled,
				DefaultEnabled: ch.DefaultEnabled,
				Inherited:      ch.Inherited,
				UpdatedAt:      updatedAt,
			})
		}
		out = append(out, &notificationsv1.CategoryPreference{
			Category:     string(view.Category),
			OptOutPolicy: toProtoOptOutPolicy(view.OptOutPolicy),
			ScopeTeamId:  scopeTeam,
			Channels:     channels,
		})
	}
	return out
}
