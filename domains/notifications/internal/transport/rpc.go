// Package transport mounts customer/public ConnectRPC procedures, staff admin announcements/ops,
// and the RFC 8058 POST /webhooks/v1/unsubscribe/{token} one-click endpoint.
package transport

import (
	"context"
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	notificationsadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/admin/v1/notificationsadminv1connect"
	notificationsv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/notifications/v1/notificationsv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	unsubscribeRoutePath    = "/webhooks/v1/unsubscribe/{token}"
	unsubscribeProviderName = "unsubscribe"
	unsubscribeMaxInFlight  = 64
	maxUnsubscribeBody      = 4096
	serviceNotificationName = "NotificationService"
	unsubscribeOpID         = "unsubscribeOneClick"
	rfc8058FormKey          = "List-Unsubscribe"
	rfc8058FormValue        = "One-Click"
	unsubscribeTokenParam   = "token"
)

var (
	_ notificationsv1connect.NotificationServiceHandler      = (*Handler)(nil)
	_ notificationsadminv1connect.NotificationServiceHandler = (*adminHandler)(nil)
)

// InboxService is the narrow customer/public inbox and preferences contract invoked by NotificationService RPCs.
type InboxService interface {
	GetUnreadCount(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error)
	ListInboxItems(ctx context.Context, params public.ListInboxItemsParams) (public.InboxItemPage, error)
	MarkInboxItemRead(ctx context.Context, userID uuid.UUID, itemID public.InboxItemID) (public.InboxItem, error)
	MarkAllInboxRead(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error)
	DeleteInboxItem(ctx context.Context, userID uuid.UUID, itemID public.InboxItemID) error
	GetPreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (public.PreferencesView, error)
	UpdatePreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID, patches []public.PreferencePatch) (public.PreferencesView, error)
	ResetPreferences(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (public.PreferencesView, error)
	ListActiveAnnouncements(ctx context.Context) ([]public.Announcement, error)
	DismissAnnouncement(ctx context.Context, userID uuid.UUID, announcementID public.AnnouncementID) error
}

// AdminService is the narrow staff-plane notifications management contract invoked by memoh.notifications.admin.v1.NotificationService RPCs.
type AdminService interface {
	CreateAnnouncement(ctx context.Context, in public.CreateAnnouncementInput) (public.Announcement, error)
	ListAnnouncements(ctx context.Context, params public.ListAnnouncementsParams) (public.AnnouncementPage, error)
	UpdateAnnouncement(ctx context.Context, in public.UpdateAnnouncementInput) (public.Announcement, error)
	DisableAnnouncement(ctx context.Context, id public.AnnouncementID, reason string) (public.Announcement, error)
	ListDeliveries(ctx context.Context, params public.ListDeliveriesParams) (public.DeliveryPage, error)
	ListSuppressions(ctx context.Context, params public.ListSuppressionsParams) (public.SuppressionPage, error)
	DeleteSuppression(ctx context.Context, rawEmail, rawHMACHex, reason string) (bool, error)
	SendOperationalNotice(ctx context.Context, in public.SendOperationalNoticeInput) (public.SendOperationalNoticeResult, error)
}

// UnsubscribeService is the narrow RFC 8058 one-click unsubscribe contract invoked by the public webhook route.
type UnsubscribeService interface {
	CheckUnsubscribeRateLimit(ctx context.Context, rawToken, clientIP string) error
	VerifyUnsubscribeToken(rawToken string) (domain.UnsubscribeClaims, error)
	ApplyVerifiedUnsubscribe(ctx context.Context, claims domain.UnsubscribeClaims) error
}

// Handler implements customer/public memoh.notifications.v1.NotificationService, wires staff memoh.notifications.admin.v1.NotificationService, and handles RFC 8058 unsubscribe.
type Handler struct {
	inbox         InboxService
	admin         AdminService
	unsub         UnsubscribeService
	localeMatcher *i18n.Matcher
}

type adminHandler struct {
	h *Handler
}

// NewHandler constructs a notifications transport Handler backed by narrow orthogonal service interfaces.
func NewHandler(inbox InboxService, admin AdminService, unsub UnsubscribeService, localeMatcher *i18n.Matcher) *Handler {
	if localeMatcher == nil {
		localeMatcher = i18n.DefaultMatcher()
	}
	return &Handler{
		inbox:         inbox,
		admin:         admin,
		unsub:         unsub,
		localeMatcher: localeMatcher,
	}
}

// Admin returns the staff-plane memoh.notifications.admin.v1.NotificationService handler.
func (h *Handler) Admin() notificationsadminv1connect.NotificationServiceHandler {
	return &adminHandler{h: h}
}

// RegisterPublic mounts memoh.notifications.v1.NotificationService and POST /webhooks/v1/unsubscribe/{token} onto reg and router.
func (h *Handler) RegisterPublic(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg != nil {
		sd := notificationsv1.File_memoh_notifications_v1_notification_proto.Services().ByName(serviceNotificationName)
		reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
			return notificationsv1connect.NewNotificationServiceHandler(h, opts...)
		})
	}
	if router != nil {
		router.RegisterWebhook(
			httpkit.WebhookSpec{
				OperationID:    unsubscribeOpID,
				Provider:       unsubscribeProviderName,
				Path:           unsubscribeRoutePath,
				MaxBodyBytes:   maxUnsubscribeBody,
				MaxInFlight:    unsubscribeMaxInFlight,
				RateLimitCheck: h.checkUnsubscribeRateLimit,
			},
			httpkit.SignatureVerifierFunc(h.verifyUnsubscribeRequest),
			h.applyOneClickUnsubscribe,
		)
	}
}

// RegisterAdmin mounts staff memoh.notifications.admin.v1.NotificationService onto reg and router.
func (h *Handler) RegisterAdmin(reg *rpckit.ServiceRegistrar, router *httpkit.Router) {
	if reg == nil {
		return
	}
	sd := notificationsadminv1.File_memoh_notifications_admin_v1_notification_proto.Services().ByName(serviceNotificationName)
	reg.MountRouter(router, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return notificationsadminv1connect.NewNotificationServiceHandler(h.Admin(), opts...)
	})
}

func (h *Handler) withRequestLocale(ctx context.Context) context.Context {
	if _, ok := i18n.LocaleFromContext(ctx); ok {
		return ctx
	}
	acceptLang := strings.TrimSpace(httpkit.RequestMetaFromContext(ctx).AcceptLanguage)
	if acceptLang == "" {
		return ctx
	}
	return i18n.WithLocale(ctx, h.localeMatcher.ResolveForAnonymousRequest(ctx, "", acceptLang))
}

func requireCustomerActorID(ctx context.Context) (uuid.UUID, error) {
	ac, ok := authctx.FromContext(ctx)
	if !ok || ac.Plane != authctx.PlaneCustomer || ac.ActorID == uuid.Nil() {
		return uuid.Nil(), apperr.New(apperr.KindUnauthenticated, authctx.CodeUnauthenticated, "customer session required")
	}
	return ac.ActorID, nil
}

func parseOptionalScopeTeamID(raw string) (*uuid.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil //nolint:nilnil // Empty scope_team_id represents unscoped personal preference.
	}
	u, err := iampub.ParseTeamUUID(trimmed)
	if err != nil {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid scope_team_id")
	}
	return &u, nil
}

func parseUserIDs(rawIDs []string) ([]uuid.UUID, error) {
	if len(rawIDs) == 0 {
		return nil, nil
	}
	out := make([]uuid.UUID, 0, len(rawIDs))
	for _, raw := range rawIDs {
		u, err := iampub.ParseUserUUID(raw)
		if err != nil {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid user_id")
		}
		out = append(out, u)
	}
	return out, nil
}

func parseInboxItemID(raw string) (public.InboxItemID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return public.InboxItemID{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid item_id")
	}
	if id, err := public.ParseInboxItemID(trimmed); err == nil && !id.IsZero() {
		return id, nil
	}
	u, err := uuid.Parse(trimmed)
	if err != nil || u == uuid.Nil() {
		return public.InboxItemID{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid item_id")
	}
	return public.InboxItemIDFromUUID(u), nil
}

func parseAnnouncementID(raw string) (public.AnnouncementID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return public.AnnouncementID{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid announcement_id")
	}
	if id, err := public.ParseAnnouncementID(trimmed); err == nil && !id.IsZero() {
		return id, nil
	}
	u, err := uuid.Parse(trimmed)
	if err != nil || u == uuid.Nil() {
		return public.AnnouncementID{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid announcement_id")
	}
	return public.AnnouncementIDFromUUID(u), nil
}

func parseProtoAnnouncementLocales(raw map[string]*notificationsv1.LocalizedAnnouncementText) (map[string]public.LocalizedText, error) {
	locales := make(map[string]public.LocalizedText, len(raw))
	for k, v := range raw {
		if v == nil {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "announcement locale entry must not be null")
		}
		locales[k] = public.LocalizedText{
			Title: v.GetTitle(),
			Body:  v.GetBody(),
		}
	}
	return locales, nil
}

func protoTimeRange(startsAtPB, endsAtPB *timestamppb.Timestamp) (time.Time, time.Time) {
	var startsAt, endsAt time.Time
	if startsAtPB != nil {
		startsAt = startsAtPB.AsTime()
	}
	if endsAtPB != nil {
		endsAt = endsAtPB.AsTime()
	}
	return startsAt, endsAt
}

func optionalProtoTime(ts *timestamppb.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	t := ts.AsTime().UTC()
	return &t
}

func toProtoInboxItem(it public.InboxItem) *notificationsv1.InboxItem {
	var scopeTeam string
	if it.ScopeTeamID != nil && *it.ScopeTeamID != uuid.Nil() {
		scopeTeam = iampub.FormatTeamID(*it.ScopeTeamID)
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
		Severity:        string(it.Severity),
		Locale:          it.Locale,
		Title:           it.Title,
		Body:            it.Body,
		ActionPath:      it.ActionPath,
		CreatedAt:       timestamppb.New(it.CreatedAt),
		ReadAt:          readAt,
	}
}

func toProtoPreferences(prefs []public.Preference) []*notificationsv1.NotificationPreference {
	out := make([]*notificationsv1.NotificationPreference, 0, len(prefs))
	for _, p := range prefs {
		var scopeTeam string
		if p.ScopeTeamID != nil && *p.ScopeTeamID != uuid.Nil() {
			scopeTeam = iampub.FormatTeamID(*p.ScopeTeamID)
		}
		var updatedAt *timestamppb.Timestamp
		if !p.UpdatedAt.IsZero() {
			updatedAt = timestamppb.New(p.UpdatedAt)
		}
		out = append(out, &notificationsv1.NotificationPreference{
			Category:    string(p.Category),
			ScopeTeamId: scopeTeam,
			Channels:    maps.Clone(p.Channels),
			UpdatedAt:   updatedAt,
		})
	}
	return out
}

func toProtoPreferenceCategories(cats []public.PreferenceCategoryMeta) []*notificationsv1.PreferenceCategoryMeta {
	out := make([]*notificationsv1.PreferenceCategoryMeta, 0, len(cats))
	for _, c := range cats {
		out = append(out, &notificationsv1.PreferenceCategoryMeta{
			Category:          string(c.Category),
			Mandatory:         c.Mandatory,
			SupportedChannels: slices.Clone(c.SupportedChannels),
			Inherited:         c.Inherited,
			DefaultChannels:   maps.Clone(c.DefaultChannels),
		})
	}
	return out
}

func toProtoAnnouncement(ann public.Announcement) *notificationsv1.Announcement {
	locales := make(map[string]*notificationsv1.LocalizedAnnouncementText, len(ann.Locales))
	for k, v := range ann.Locales {
		locales[k] = &notificationsv1.LocalizedAnnouncementText{
			Title: v.Title,
			Body:  v.Body,
		}
	}
	return &notificationsv1.Announcement{
		Id:             ann.ID.String(),
		Severity:       string(ann.Severity),
		Title:          ann.Title,
		Body:           ann.Body,
		ResolvedLocale: ann.ResolvedLocale,
		Locales:        locales,
		ActionPath:     ann.ActionPath,
		StartsAt:       timestamppb.New(ann.StartsAt),
		EndsAt:         timestamppb.New(ann.EndsAt),
		Enabled:        ann.Enabled,
		CreatedAt:      timestamppb.New(ann.CreatedAt),
	}
}

func toProtoDelivery(d public.DeliveryRecord) *notificationsadminv1.DeliveryRecord {
	return &notificationsadminv1.DeliveryRecord{
		Id:                d.ID.String(),
		CreatedAt:         timestamppb.New(d.CreatedAt),
		Stream:            string(d.Stream),
		RecipientMasked:   d.RecipientMasked,
		TemplateId:        d.TemplateID,
		ProviderMessageId: d.ProviderMessageID,
		Status:            string(d.Status),
		ErrorCode:         d.ErrorCode,
	}
}

func toProtoSuppression(sup public.SuppressionRecord) *notificationsadminv1.Suppression {
	var lastProbeAt *timestamppb.Timestamp
	if sup.LastProbeAt != nil {
		lastProbeAt = timestamppb.New(*sup.LastProbeAt)
	}
	return &notificationsadminv1.Suppression{
		RecipientHmacHex: hex.EncodeToString(sup.RecipientHMAC),
		Reason:           string(sup.Reason),
		CreatedAt:        timestamppb.New(sup.CreatedAt),
		LastProbeAt:      lastProbeAt,
	}
}
