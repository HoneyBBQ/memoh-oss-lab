package ports

import (
	"context"
	"time"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// InboxListQuery holds validated filter and keyset cursor parameters for ListInboxItems.
type InboxListQuery struct {
	RecipientUserID uuid.UUID
	IsRead          *bool
	ScopeTeamID     *uuid.UUID
	Categories      []string
	Severities      []string
	CursorTS        *time.Time
	CursorID        *uuid.UUID
	PageLimit       int32
}

// AnnouncementsListQuery holds validated filter and keyset cursor parameters for staff ListAnnouncements.
type AnnouncementsListQuery struct {
	Severities     []string
	Enabled        *bool
	LifecycleState string
	Now            time.Time
	CursorTS       *time.Time
	CursorID       *uuid.UUID
	PageLimit      int32
}

// DeliveriesListQuery holds validated filter and keyset cursor parameters for staff ListDeliveries.
type DeliveriesListQuery struct {
	Streams       []string
	Statuses      []string
	RecipientHMAC []byte
	TemplateID    string
	ErrorCode     string
	CreatedFrom   *time.Time
	CreatedTo     *time.Time
	CursorTS      *time.Time
	CursorID      *uuid.UUID
	PageLimit     int32
}

// SuppressionsListQuery holds validated filter and keyset cursor parameters for staff ListSuppressions.
type SuppressionsListQuery struct {
	RecipientHMAC       []byte
	SuppressionReasons  []string
	CreatedFrom         *time.Time
	CreatedTo           *time.Time
	CursorTS            *time.Time
	CursorRecipientHMAC []byte
	PageLimit           int32
}

// EmailStore is the narrow persistence port required by service/email.
type EmailStore interface {
	SetActorID(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error
	ClaimDeliveryDedup(ctx context.Context, exec db.GlobalExec, dedupKey string, deliveryID public.DeliveryID, now, staleBefore time.Time) (bool, error)
	MarkDeliveryDedupSent(ctx context.Context, exec db.GlobalExec, dedupKey string, deliveryID public.DeliveryID, now time.Time) error
	ReleaseDeliveryDedup(ctx context.Context, exec db.GlobalExec, dedupKey string, deliveryID public.DeliveryID) error
	InsertDelivery(ctx context.Context, exec db.GlobalExec, rec public.DeliveryRecord) error
	UpdateDeliveryStatusByProviderMessageID(ctx context.Context, exec db.GlobalExec, status public.DeliveryStatus, errorCode, providerMessageID string) (int64, error)
	GetSuppression(ctx context.Context, r db.GlobalReader, recipientHMAC []byte) (public.SuppressionRecord, bool, error)
	UpsertSuppression(ctx context.Context, exec db.GlobalExec, rec public.SuppressionRecord) error
	DeleteUnsubscribeSuppression(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte) (bool, error)
	TouchSuppressionProbe(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte, now, probeCutoff time.Time) (bool, error)
	AcquireCooldown(ctx context.Context, exec db.GlobalExec, cooldownKey string, expiresAt, now time.Time) (bool, error)
	DeleteCooldown(ctx context.Context, exec db.GlobalExec, cooldownKey string) error
	GetPreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error)
	GetEffectivePreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error)
	UpsertPreference(ctx context.Context, exec db.GlobalExec, userID, scopeTeamID uuid.UUID, category public.Category, channels map[string]bool, now time.Time) (public.Preference, error)
	PurgeExpiredCooldowns(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error)
	PurgeAgedDeliveryDedup(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error)
	PurgeAgedDeliveries(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error)
}

// InboxStore is the narrow persistence port required by service/inbox.
type InboxStore interface {
	SetActorID(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error
	InsertInboxItem(ctx context.Context, exec db.GlobalExec, item public.InboxItem, dedupKey string) (public.InboxItem, error)
	CountUnreadInboxItems(ctx context.Context, r db.GlobalReader, recipientUserID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error)
	ListInboxItems(ctx context.Context, r db.GlobalReader, query InboxListQuery) ([]public.InboxItem, error)
	MarkInboxItemRead(ctx context.Context, exec db.GlobalExec, recipientUserID uuid.UUID, itemID public.InboxItemID, readAt time.Time) (public.InboxItem, error)
	MarkAllInboxRead(ctx context.Context, exec db.GlobalExec, recipientUserID uuid.UUID, scopeTeamID *uuid.UUID, readAt time.Time) (int64, error)
	DeleteInboxItem(ctx context.Context, exec db.GlobalExec, recipientUserID uuid.UUID, itemID public.InboxItemID) (bool, error)
	ListPreferences(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID) ([]public.Preference, error)
	GetPreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error)
	GetEffectivePreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error)
	UpsertPreference(ctx context.Context, exec db.GlobalExec, userID, scopeTeamID uuid.UUID, category public.Category, channels map[string]bool, now time.Time) (public.Preference, error)
	DeletePreference(ctx context.Context, exec db.GlobalExec, userID, scopeTeamID uuid.UUID, category public.Category) (bool, error)
	DeleteScopePreferences(ctx context.Context, exec db.GlobalExec, userID, scopeTeamID uuid.UUID) (int64, error)
	DeleteUnsubscribeSuppression(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte) (bool, error)
	ListActiveAnnouncements(ctx context.Context, r db.GlobalReader, now time.Time, limit int32) ([]public.Announcement, error)
	AnnouncementExists(ctx context.Context, r db.GlobalReader, id public.AnnouncementID) (bool, error)
	UpsertAnnouncementDismissal(ctx context.Context, exec db.GlobalExec, userID uuid.UUID, id public.AnnouncementID, dismissedAt time.Time) error
	ListDismissedAnnouncementIDs(ctx context.Context, r db.GlobalReader, userID uuid.UUID, ids []public.AnnouncementID) ([]public.AnnouncementID, error)
}

// EventsStore is the narrow persistence port required by service/events.
type EventsStore interface {
	SetActorID(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error
	EraseUserNotifications(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error
}

// AdminStore is the narrow persistence port required by service/admin.
type AdminStore interface {
	InsertAnnouncement(ctx context.Context, exec db.GlobalExec, ann public.Announcement) (public.Announcement, error)
	ListAnnouncements(ctx context.Context, r db.GlobalReader, query AnnouncementsListQuery) ([]public.Announcement, error)
	UpdateAnnouncement(ctx context.Context, exec db.GlobalExec, ann public.Announcement) (public.Announcement, error)
	DisableAnnouncement(ctx context.Context, exec db.GlobalExec, id public.AnnouncementID) (public.Announcement, error)
	ListDeliveries(ctx context.Context, r db.GlobalReader, query DeliveriesListQuery) ([]public.DeliveryRecord, error)
	ListSuppressions(ctx context.Context, r db.GlobalReader, query SuppressionsListQuery) ([]public.SuppressionRecord, error)
	DeleteSuppression(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte) (bool, error)
}

// TeamMembershipChecker is an optional extension interface that an iampub.TeamReader implementation
// may satisfy to check direct user membership in a team.
type TeamMembershipChecker interface {
	IsTeamMember(ctx context.Context, teamID iampub.TeamID, userID iampub.UserID) (bool, error)
}
