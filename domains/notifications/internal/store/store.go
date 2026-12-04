// Package store implements PostgreSQL persistence for notif_* tables using sqlc and kernel/db/raw.
package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

var (
	_ ports.EmailStore         = (*Store)(nil)
	_ ports.InboxStore         = (*Store)(nil)
	_ ports.EventsStore        = (*Store)(nil)
	_ ports.AdminStore         = (*Store)(nil)
	_ ports.StateMetricsReader = (*Store)(nil)
)

// Store adapts sqlcgen.Queries to pure notifications domain models and safe apperr values.
type Store struct {
	q *sqlcgen.Queries
}

// New constructs a notifications Store.
func New() *Store {
	return &Store{q: sqlcgen.New()}
}

// SetActorID sets transaction-local app.actor_id so actor-scoped FORCE RLS applies on notif_inbox_items and notif_preferences.
func (s *Store) SetActorID(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error {
	if err := s.q.SetActorID(ctx, raw.UnwrapGlobalTx(tx), userID.String()); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to set notification actor scope")
	}
	return nil
}

// EraseUserNotifications hard-deletes the customer's personal notification data.
func (s *Store) EraseUserNotifications(ctx context.Context, tx db.GlobalTx, userID uuid.UUID) error {
	conn := raw.UnwrapGlobalTx(tx)
	if err := s.q.EraseUserInbox(ctx, conn, userID); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to erase personal inbox")
	}
	if err := s.q.EraseUserPreferences(ctx, conn, userID); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to erase notification preferences")
	}
	if err := s.q.EraseUserAnnouncementDismissals(ctx, conn, userID); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to erase announcement dismissals")
	}
	return nil
}

// ClaimDeliveryDedup atomically claims dedupKey in notif_delivery_dedup (or reclaims an expired SENDING lease).
func (s *Store) ClaimDeliveryDedup(ctx context.Context, exec db.GlobalExec, dedupKey string, deliveryID public.DeliveryID, now, staleBefore time.Time) (bool, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	_, err := s.q.ClaimDeliveryDedup(ctx, dbtx, sqlcgen.ClaimDeliveryDedupParams{
		DedupKey:   dedupKey,
		DeliveryID: deliveryID.UUID(),
		CreatedAt:  now,
		UpdatedAt:  staleBefore,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to claim delivery dedup key")
	}
	return true, nil
}

// MarkDeliveryDedupSent marks dedupKey as SENT once outbound provider delivery succeeded.
func (s *Store) MarkDeliveryDedupSent(ctx context.Context, exec db.GlobalExec, dedupKey string, deliveryID public.DeliveryID, now time.Time) error {
	dbtx := raw.UnwrapGlobalExec(exec)
	if err := s.q.MarkDeliveryDedupSent(ctx, dbtx, sqlcgen.MarkDeliveryDedupSentParams{
		DedupKey:   dedupKey,
		UpdatedAt:  now,
		DeliveryID: deliveryID.UUID(),
	}); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to finalize delivery dedup key")
	}
	return nil
}

// ReleaseDeliveryDedup deletes an in-flight SENDING dedup lease after a transient provider error so River can retry delivery.
func (s *Store) ReleaseDeliveryDedup(ctx context.Context, exec db.GlobalExec, dedupKey string, deliveryID public.DeliveryID) error {
	dbtx := raw.UnwrapGlobalExec(exec)
	if err := s.q.ReleaseDeliveryDedup(ctx, dbtx, sqlcgen.ReleaseDeliveryDedupParams{
		DedupKey:   dedupKey,
		DeliveryID: deliveryID.UUID(),
	}); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to release delivery dedup lease")
	}
	return nil
}

// PurgeExpiredCooldowns deletes up to batchLimit expired cooldown rows using a bounded ctid subquery.
func (s *Store) PurgeExpiredCooldowns(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error) {
	n, err := s.q.PurgeExpiredCooldowns(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.PurgeExpiredCooldownsParams{
		Before:     before,
		BatchLimit: batchLimit,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to purge expired notification cooldowns")
	}
	return n, nil
}

// PurgeAgedDeliveryDedup deletes up to batchLimit aged SENT dedup entries using a bounded ctid subquery.
func (s *Store) PurgeAgedDeliveryDedup(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error) {
	n, err := s.q.PurgeAgedDeliveryDedup(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.PurgeAgedDeliveryDedupParams{
		Before:     before,
		BatchLimit: batchLimit,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to purge aged notification dedup records")
	}
	return n, nil
}

// PurgeAgedDeliveries deletes up to batchLimit aged delivery audit entries using a bounded ctid subquery.
func (s *Store) PurgeAgedDeliveries(ctx context.Context, exec db.GlobalExec, before time.Time, batchLimit int32) (int64, error) {
	n, err := s.q.PurgeAgedDeliveries(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.PurgeAgedDeliveriesParams{
		Before:     before,
		BatchLimit: batchLimit,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to purge aged notification delivery records")
	}
	return n, nil
}

// InsertDelivery records a masked, PII-free delivery audit entry in notif_deliveries.
func (s *Store) InsertDelivery(ctx context.Context, exec db.GlobalExec, rec public.DeliveryRecord) error {
	metaBytes := []byte("{}")
	if len(rec.TemplateMeta) > 0 {
		encoded, err := json.Marshal(rec.TemplateMeta)
		if err != nil {
			return apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid delivery metadata")
		}
		metaBytes = encoded
	}
	dbtx := raw.UnwrapGlobalExec(exec)
	_, err := s.q.InsertDelivery(ctx, dbtx, sqlcgen.InsertDeliveryParams{
		CreatedAt:         rec.CreatedAt,
		ID:                rec.ID.UUID(),
		Stream:            string(rec.Stream),
		RecipientHmac:     rec.RecipientHMAC,
		RecipientMasked:   rec.RecipientMasked,
		TemplateID:        rec.TemplateID,
		TemplateMeta:      metaBytes,
		ProviderMessageID: rec.ProviderMessageID,
		Status:            string(rec.Status),
		ErrorCode:         rec.ErrorCode,
	})
	if err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to persist notification delivery")
	}
	return nil
}

// UpdateDeliveryStatusByProviderMessageID updates status and optional error_code on matching notif_deliveries rows.
func (s *Store) UpdateDeliveryStatusByProviderMessageID(
	ctx context.Context,
	exec db.GlobalExec,
	status public.DeliveryStatus,
	errorCode, providerMessageID string,
) (int64, error) {
	trimmedID := strings.TrimSpace(providerMessageID)
	if trimmedID == "" {
		return 0, nil
	}
	n, err := s.q.UpdateDeliveryStatusByProviderMessageID(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.UpdateDeliveryStatusByProviderMessageIDParams{
		Status:            string(status),
		ErrorCode:         strings.TrimSpace(errorCode),
		ProviderMessageID: trimmedID,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to update delivery feedback status")
	}
	return n, nil
}

// GetSuppression looks up a recipient HMAC in notif_suppressions, returning (record, true, nil) when found.
func (s *Store) GetSuppression(ctx context.Context, r db.GlobalReader, recipientHMAC []byte) (public.SuppressionRecord, bool, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	row, err := s.q.GetSuppression(ctx, dbtx, recipientHMAC)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.SuppressionRecord{}, false, nil
		}
		return public.SuppressionRecord{}, false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query suppression list")
	}
	return public.SuppressionRecord{
		RecipientHMAC: row.RecipientHmac,
		Reason:        public.SuppressionReason(row.Reason),
		CreatedAt:     row.CreatedAt,
		LastProbeAt:   row.LastProbeAt,
	}, true, nil
}

// UpsertSuppression inserts or updates a zero-PII suppression entry in notif_suppressions.
func (s *Store) UpsertSuppression(ctx context.Context, exec db.GlobalExec, rec public.SuppressionRecord) error {
	dbtx := raw.UnwrapGlobalExec(exec)
	_, err := s.q.UpsertSuppression(ctx, dbtx, sqlcgen.UpsertSuppressionParams{
		RecipientHmac: rec.RecipientHMAC,
		Reason:        string(rec.Reason),
		CreatedAt:     rec.CreatedAt,
		LastProbeAt:   rec.LastProbeAt,
	})
	if err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to upsert suppression entry")
	}
	return nil
}

// DeleteUnsubscribeSuppression removes an UNSUBSCRIBE soft suppression entry without touching HARD_BOUNCE or SPAM_COMPLAINT.
func (s *Store) DeleteUnsubscribeSuppression(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte) (bool, error) {
	n, err := s.q.DeleteUnsubscribeSuppression(ctx, raw.UnwrapGlobalExec(exec), recipientHMAC)
	if err != nil {
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to clear unsubscribe suppression")
	}
	return n > 0, nil
}

// TouchSuppressionProbe atomically claims a 24-hour probe window on a 14-day-old HARD_BOUNCE suppression.
func (s *Store) TouchSuppressionProbe(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte, now, probeCutoff time.Time) (bool, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	_, err := s.q.TouchSuppressionProbe(ctx, dbtx, sqlcgen.TouchSuppressionProbeParams{
		RecipientHmac: recipientHMAC,
		LastProbeAt:   &now,
		LastProbeAt_2: &probeCutoff,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to update suppression probe timestamp")
	}
	return true, nil
}

// AcquireCooldown atomically claims or refreshes cooldownKey when expired, returning false if still cooling down.
func (s *Store) AcquireCooldown(ctx context.Context, exec db.GlobalExec, cooldownKey string, expiresAt, now time.Time) (bool, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	_, err := s.q.AcquireCooldown(ctx, dbtx, sqlcgen.AcquireCooldownParams{
		CooldownKey: cooldownKey,
		ExpiresAt:   expiresAt,
		ExpiresAt_2: now,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to evaluate notification cooldown")
	}
	return true, nil
}

// DeleteCooldown rolls back an acquired cooldown key after a transient provider send failure.
func (s *Store) DeleteCooldown(ctx context.Context, exec db.GlobalExec, cooldownKey string) error {
	if err := s.q.DeleteCooldown(ctx, raw.UnwrapGlobalExec(exec), cooldownKey); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to roll back notification cooldown")
	}
	return nil
}

// InsertInboxItem persists a personal inbox item in notif_inbox_items, returning the existing row idempotently when dedupKey collides.
func (s *Store) InsertInboxItem(ctx context.Context, exec db.GlobalExec, item public.InboxItem, dedupKey string) (public.InboxItem, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	var dedupPtr *string
	if trimmed := strings.TrimSpace(dedupKey); trimmed != "" {
		dedupPtr = &trimmed
	}
	row, err := s.q.InsertInboxItem(ctx, dbtx, sqlcgen.InsertInboxItemParams{
		CreatedAt:       item.CreatedAt,
		ID:              item.ID.UUID(),
		RecipientUserID: item.RecipientUserID,
		ScopeTeamID:     item.ScopeTeamID,
		Category:        string(item.Category),
		Severity:        string(item.Severity),
		Locale:          item.Locale,
		Title:           item.Title,
		Body:            item.Body,
		ActionPath:      item.ActionPath,
		ReadAt:          item.ReadAt,
		DedupKey:        dedupPtr,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) && dedupPtr != nil {
			existing, getErr := s.q.GetInboxItemByDedupKey(ctx, dbtx, sqlcgen.GetInboxItemByDedupKeyParams{
				RecipientUserID: item.RecipientUserID,
				DedupKey:        dedupPtr,
			})
			if getErr != nil {
				return public.InboxItem{}, apperr.Wrap(getErr, apperr.KindInternal, public.CodeStoreFailed, "failed to resolve deduplicated inbox item")
			}
			return toDomainInboxItem(existing), nil
		}
		return public.InboxItem{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to create inbox item")
	}
	return toDomainInboxItem(row), nil
}

// CountUnreadInboxItems returns the unread badge count for recipientUserID.
func (s *Store) CountUnreadInboxItems(ctx context.Context, r db.GlobalReader, recipientUserID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	n, err := s.q.CountUnreadInboxItems(ctx, dbtx, sqlcgen.CountUnreadInboxItemsParams{
		RecipientUserID: recipientUserID,
		ScopeTeamID:     scopeTeamID,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to count unread inbox items")
	}
	return n, nil
}

// ListInboxItems lists filtered, keyset-paginated personal inbox items ordered (created_at DESC, id DESC).
func (s *Store) ListInboxItems(ctx context.Context, r db.GlobalReader, query ports.InboxListQuery) ([]public.InboxItem, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListInboxItems(ctx, dbtx, sqlcgen.ListInboxItemsParams{
		RecipientUserID: query.RecipientUserID,
		IsRead:          query.IsRead,
		ScopeTeamID:     query.ScopeTeamID,
		Categories:      nonNilStrings(query.Categories),
		Severities:      nonNilStrings(query.Severities),
		CursorTs:        query.CursorTS,
		CursorID:        query.CursorID,
		PageLimit:       query.PageLimit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list inbox items")
	}
	out := make([]public.InboxItem, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainInboxItem(row))
	}
	return out, nil
}

// MarkInboxItemRead marks a single personal inbox item as read for recipientUserID.
func (s *Store) MarkInboxItemRead(ctx context.Context, exec db.GlobalExec, recipientUserID uuid.UUID, itemID public.InboxItemID, readAt time.Time) (public.InboxItem, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	row, err := s.q.MarkInboxItemRead(ctx, dbtx, sqlcgen.MarkInboxItemReadParams{
		RecipientUserID: recipientUserID,
		ID:              itemID.UUID(),
		ReadAt:          &readAt,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.InboxItem{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeInboxItemNotFound, "inbox item not found")
		}
		return public.InboxItem{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to mark inbox item read")
	}
	return toDomainInboxItem(row), nil
}

// MarkAllInboxRead marks all unread inbox items for recipientUserID as read.
func (s *Store) MarkAllInboxRead(ctx context.Context, exec db.GlobalExec, recipientUserID uuid.UUID, scopeTeamID *uuid.UUID, readAt time.Time) (int64, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	n, err := s.q.MarkAllInboxRead(ctx, dbtx, sqlcgen.MarkAllInboxReadParams{
		ReadAt:          &readAt,
		RecipientUserID: recipientUserID,
		ScopeTeamID:     scopeTeamID,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to mark all inbox items read")
	}
	return n, nil
}

// DeleteInboxItem deletes a single personal inbox item for recipientUserID, returning false when 0 rows matched.
func (s *Store) DeleteInboxItem(ctx context.Context, exec db.GlobalExec, recipientUserID uuid.UUID, itemID public.InboxItemID) (bool, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	n, err := s.q.DeleteInboxItem(ctx, dbtx, sqlcgen.DeleteInboxItemParams{
		RecipientUserID: recipientUserID,
		ID:              itemID.UUID(),
	})
	if err != nil {
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to delete inbox item")
	}
	return n > 0, nil
}

// ListPreferences fetches persisted preference overrides for (userID, scopeTeamID).
func (s *Store) ListPreferences(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID) ([]public.Preference, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListPreferences(ctx, dbtx, sqlcgen.ListPreferencesParams{
		UserID:      userID,
		ScopeTeamID: scopeTeamID,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query notification preferences")
	}
	out := make([]public.Preference, 0, len(rows))
	for _, row := range rows {
		pref, convErr := toDomainPreference(row)
		if convErr != nil {
			return nil, convErr
		}
		out = append(out, pref)
	}
	return out, nil
}

// GetPreference fetches a single exact-scope preference override if persisted.
func (s *Store) GetPreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	row, err := s.q.GetPreference(ctx, dbtx, sqlcgen.GetPreferenceParams{
		UserID:      userID,
		ScopeTeamID: scopeTeamID,
		Category:    string(category),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.Preference{}, false, nil
		}
		return public.Preference{}, false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query notification preference")
	}
	pref, convErr := toDomainPreference(row)
	if convErr != nil {
		return public.Preference{}, false, convErr
	}
	return pref, true, nil
}

// GetEffectivePreference fetches the highest-precedence preference row (team override -> global fallback).
func (s *Store) GetEffectivePreference(ctx context.Context, r db.GlobalReader, userID, scopeTeamID uuid.UUID, category public.Category) (public.Preference, bool, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	row, err := s.q.GetEffectivePreference(ctx, dbtx, sqlcgen.GetEffectivePreferenceParams{
		UserID:      userID,
		Category:    string(category),
		ScopeTeamID: scopeTeamID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.Preference{}, false, nil
		}
		return public.Preference{}, false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to query effective notification preference")
	}
	pref, convErr := toDomainPreference(row)
	if convErr != nil {
		return public.Preference{}, false, convErr
	}
	return pref, true, nil
}

// UpsertPreference inserts or updates a single category preference with open-set channels JSONB.
func (s *Store) UpsertPreference(
	ctx context.Context,
	exec db.GlobalExec,
	userID, scopeTeamID uuid.UUID,
	category public.Category,
	channels map[string]bool,
	now time.Time,
) (public.Preference, error) {
	if channels == nil {
		channels = map[string]bool{}
	}
	channelsBytes, err := json.Marshal(channels)
	if err != nil {
		return public.Preference{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid notification channels payload")
	}
	dbtx := raw.UnwrapGlobalExec(exec)
	row, err := s.q.UpsertPreference(ctx, dbtx, sqlcgen.UpsertPreferenceParams{
		UserID:      userID,
		ScopeTeamID: scopeTeamID,
		Category:    string(category),
		Channels:    channelsBytes,
		UpdatedAt:   now,
	})
	if err != nil {
		return public.Preference{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to update notification preference")
	}
	return toDomainPreference(row)
}

// DeletePreference removes a single persisted category preference override for (userID, scopeTeamID, category).
func (s *Store) DeletePreference(ctx context.Context, exec db.GlobalExec, userID, scopeTeamID uuid.UUID, category public.Category) (bool, error) {
	n, err := s.q.DeletePreference(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.DeletePreferenceParams{
		UserID:      userID,
		ScopeTeamID: scopeTeamID,
		Category:    string(category),
	})
	if err != nil {
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to reset notification preference")
	}
	return n > 0, nil
}

// DeleteScopePreferences removes all persisted preference overrides for (userID, scopeTeamID).
func (s *Store) DeleteScopePreferences(ctx context.Context, exec db.GlobalExec, userID, scopeTeamID uuid.UUID) (int64, error) {
	n, err := s.q.DeleteScopePreferences(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.DeleteScopePreferencesParams{
		UserID:      userID,
		ScopeTeamID: scopeTeamID,
	})
	if err != nil {
		return 0, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to reset notification scope preferences")
	}
	return n, nil
}

// InsertAnnouncement persists a site-wide banner row in notif_announcements.
func (s *Store) InsertAnnouncement(ctx context.Context, exec db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	localesBytes, err := json.Marshal(ann.Locales)
	if err != nil {
		return public.Announcement{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid announcement locales")
	}
	dbtx := raw.UnwrapGlobalExec(exec)
	row, err := s.q.InsertAnnouncement(ctx, dbtx, sqlcgen.InsertAnnouncementParams{
		ID:               ann.ID.UUID(),
		Severity:         string(ann.Severity),
		Locales:          localesBytes,
		ActionPath:       ann.ActionPath,
		StartsAt:         ann.StartsAt,
		EndsAt:           ann.EndsAt,
		Enabled:          ann.Enabled,
		CreatedByStaffID: ann.CreatedByStaffID,
		CreatedAt:        ann.CreatedAt,
	})
	if err != nil {
		return public.Announcement{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to create site announcement")
	}
	return toDomainAnnouncement(row)
}

// ListActiveAnnouncements returns active site-wide banners ordered by newest start time.
func (s *Store) ListActiveAnnouncements(ctx context.Context, r db.GlobalReader, now time.Time, limit int32) ([]public.Announcement, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListActiveAnnouncements(ctx, dbtx, sqlcgen.ListActiveAnnouncementsParams{
		StartsAt: now,
		Limit:    limit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list active site announcements")
	}
	return toDomainAnnouncements(rows)
}

// AnnouncementExists reports whether a site-wide banner with id exists in notif_announcements.
func (s *Store) AnnouncementExists(ctx context.Context, r db.GlobalReader, id public.AnnouncementID) (bool, error) {
	exists, err := s.q.AnnouncementExists(ctx, raw.UnwrapGlobalReader(r), id.UUID())
	if err != nil {
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to check announcement existence")
	}
	return exists, nil
}

// UpsertAnnouncementDismissal idempotently records that userID dismissed announcement id.
func (s *Store) UpsertAnnouncementDismissal(
	ctx context.Context,
	exec db.GlobalExec,
	userID uuid.UUID,
	id public.AnnouncementID,
	dismissedAt time.Time,
) error {
	if err := s.q.UpsertAnnouncementDismissal(ctx, raw.UnwrapGlobalExec(exec), sqlcgen.UpsertAnnouncementDismissalParams{
		UserID:         userID,
		AnnouncementID: id.UUID(),
		DismissedAt:    dismissedAt,
	}); err != nil {
		return apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to dismiss announcement")
	}
	return nil
}

// ListDismissedAnnouncementIDs returns the subset of ids dismissed by userID.
func (s *Store) ListDismissedAnnouncementIDs(
	ctx context.Context,
	r db.GlobalReader,
	userID uuid.UUID,
	ids []public.AnnouncementID,
) ([]public.AnnouncementID, error) {
	if len(ids) == 0 {
		return []public.AnnouncementID{}, nil
	}
	rawIDs := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		rawIDs = append(rawIDs, id.UUID())
	}
	rows, err := s.q.ListDismissedAnnouncementIDs(ctx, raw.UnwrapGlobalReader(r), sqlcgen.ListDismissedAnnouncementIDsParams{
		UserID:          userID,
		AnnouncementIds: rawIDs,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list dismissed announcements")
	}
	out := make([]public.AnnouncementID, 0, len(rows))
	for _, u := range rows {
		out = append(out, public.AnnouncementIDFromUUID(u))
	}
	return out, nil
}

// ListAnnouncements returns filtered, keyset-paginated site-wide banners ordered (created_at DESC, id DESC).
func (s *Store) ListAnnouncements(ctx context.Context, r db.GlobalReader, query ports.AnnouncementsListQuery) ([]public.Announcement, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListAnnouncements(ctx, dbtx, sqlcgen.ListAnnouncementsParams{
		Severities:     nonNilStrings(query.Severities),
		Enabled:        query.Enabled,
		LifecycleState: query.LifecycleState,
		Now:            query.Now,
		CursorTs:       query.CursorTS,
		CursorID:       query.CursorID,
		PageLimit:      query.PageLimit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list site announcements")
	}
	return toDomainAnnouncements(rows)
}

// UpdateAnnouncement updates copy, schedule, severity, and enabled state for an existing site-wide banner.
func (s *Store) UpdateAnnouncement(ctx context.Context, exec db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	localesBytes, err := json.Marshal(ann.Locales)
	if err != nil {
		return public.Announcement{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid announcement locales")
	}
	dbtx := raw.UnwrapGlobalExec(exec)
	row, err := s.q.UpdateAnnouncement(ctx, dbtx, sqlcgen.UpdateAnnouncementParams{
		ID:         ann.ID.UUID(),
		Severity:   string(ann.Severity),
		Locales:    localesBytes,
		ActionPath: ann.ActionPath,
		StartsAt:   ann.StartsAt,
		EndsAt:     ann.EndsAt,
		Enabled:    ann.Enabled,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.Announcement{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeAnnouncementNotFound, "announcement not found")
		}
		return public.Announcement{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to update announcement")
	}
	return toDomainAnnouncement(row)
}

// DisableAnnouncement disables a site-wide banner by ID.
func (s *Store) DisableAnnouncement(ctx context.Context, exec db.GlobalExec, id public.AnnouncementID) (public.Announcement, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	row, err := s.q.DisableAnnouncement(ctx, dbtx, id.UUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return public.Announcement{}, apperr.Wrap(err, apperr.KindNotFound, public.CodeAnnouncementNotFound, "announcement not found")
		}
		return public.Announcement{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to disable announcement")
	}
	return toDomainAnnouncement(row)
}

// ListDeliveries lists filtered, keyset-paginated zero-PII notification delivery records.
func (s *Store) ListDeliveries(ctx context.Context, r db.GlobalReader, query ports.DeliveriesListQuery) ([]public.DeliveryRecord, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListDeliveries(ctx, dbtx, sqlcgen.ListDeliveriesParams{
		Streams:       nonNilStrings(query.Streams),
		Statuses:      nonNilStrings(query.Statuses),
		RecipientHmac: nonNilBytes(query.RecipientHMAC),
		TemplateID:    query.TemplateID,
		ErrorCode:     query.ErrorCode,
		CreatedFrom:   query.CreatedFrom,
		CreatedTo:     query.CreatedTo,
		CursorTs:      query.CursorTS,
		CursorID:      query.CursorID,
		PageLimit:     query.PageLimit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list notification deliveries")
	}
	out := make([]public.DeliveryRecord, 0, len(rows))
	for _, row := range rows {
		meta := make(map[string]string)
		if len(row.TemplateMeta) > 0 {
			_ = json.Unmarshal(row.TemplateMeta, &meta)
		}
		out = append(out, public.DeliveryRecord{
			CreatedAt:         row.CreatedAt,
			ID:                public.DeliveryIDFromUUID(row.ID),
			Stream:            public.Stream(row.Stream),
			RecipientHMAC:     row.RecipientHmac,
			RecipientMasked:   row.RecipientMasked,
			TemplateID:        row.TemplateID,
			TemplateMeta:      meta,
			ProviderMessageID: row.ProviderMessageID,
			Status:            public.DeliveryStatus(row.Status),
			ErrorCode:         row.ErrorCode,
		})
	}
	return out, nil
}

// ListSuppressions lists filtered, keyset-paginated zero-PII recipient suppression records ordered (created_at DESC, recipient_hmac ASC).
func (s *Store) ListSuppressions(ctx context.Context, r db.GlobalReader, query ports.SuppressionsListQuery) ([]public.SuppressionRecord, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	rows, err := s.q.ListSuppressions(ctx, dbtx, sqlcgen.ListSuppressionsParams{
		RecipientHmac:       nonNilBytes(query.RecipientHMAC),
		SuppressionReasons:  nonNilStrings(query.SuppressionReasons),
		CreatedFrom:         query.CreatedFrom,
		CreatedTo:           query.CreatedTo,
		CursorTs:            query.CursorTS,
		CursorRecipientHmac: nonNilBytes(query.CursorRecipientHMAC),
		PageLimit:           query.PageLimit,
	})
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to list notification suppressions")
	}
	out := make([]public.SuppressionRecord, 0, len(rows))
	for _, row := range rows {
		out = append(out, public.SuppressionRecord{
			RecipientHMAC: row.RecipientHmac,
			Reason:        public.SuppressionReason(row.Reason),
			CreatedAt:     row.CreatedAt,
			LastProbeAt:   row.LastProbeAt,
		})
	}
	return out, nil
}

// DeleteSuppression removes a recipient suppression entry by HMAC digest.
func (s *Store) DeleteSuppression(ctx context.Context, exec db.GlobalExec, recipientHMAC []byte) (bool, error) {
	dbtx := raw.UnwrapGlobalExec(exec)
	n, err := s.q.DeleteSuppression(ctx, dbtx, recipientHMAC)
	if err != nil {
		return false, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to delete suppression entry")
	}
	return n > 0, nil
}

// SampleStateMetrics queries aggregate suppression and active announcement counts for OpenTelemetry state gauges.
func (s *Store) SampleStateMetrics(ctx context.Context, r db.GlobalReader) (ports.StateMetricsSnapshot, error) {
	dbtx := raw.UnwrapGlobalReader(r)
	suppressions, err := sampleSuppressionCounts(ctx, dbtx)
	if err != nil {
		return ports.StateMetricsSnapshot{}, err
	}
	announcements, err := sampleActiveAnnouncementCounts(ctx, dbtx)
	if err != nil {
		return ports.StateMetricsSnapshot{}, err
	}
	return ports.StateMetricsSnapshot{
		SuppressionsByReason:    suppressions,
		AnnouncementsBySeverity: announcements,
	}, nil
}

func sampleSuppressionCounts(ctx context.Context, dbtx raw.DBTX) (map[public.SuppressionReason]int64, error) {
	const q = `
SELECT reason, COUNT(*)::bigint AS total
FROM notif_suppressions
GROUP BY reason`
	defaults := map[public.SuppressionReason]int64{
		public.SuppressionHardBounce:    0,
		public.SuppressionSpamComplaint: 0,
		public.SuppressionUnsubscribe:   0,
	}
	return sampleCountByKey(ctx, dbtx, q, defaults, "suppression metrics")
}

func sampleActiveAnnouncementCounts(ctx context.Context, dbtx raw.DBTX) (map[public.Severity]int64, error) {
	const q = `
SELECT severity, COUNT(*)::bigint AS total
FROM notif_announcements
WHERE enabled = true AND starts_at <= now() AND ends_at > now()
GROUP BY severity`
	defaults := map[public.Severity]int64{
		public.SeverityInfo:     0,
		public.SeverityWarning:  0,
		public.SeverityCritical: 0,
	}
	return sampleCountByKey(ctx, dbtx, q, defaults, "announcement metrics")
}

func sampleCountByKey[K ~string](
	ctx context.Context,
	dbtx raw.DBTX,
	query string,
	counts map[K]int64,
	label string,
) (map[K]int64, error) {
	rows, err := dbtx.Query(ctx, query)
	if err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to sample "+label)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			key   string
			count int64
		)
		if scanErr := rows.Scan(&key, &count); scanErr != nil {
			return nil, apperr.Wrap(scanErr, apperr.KindInternal, public.CodeStoreFailed, "failed to scan "+label+" row")
		}
		counts[K(key)] = count
	}
	if err := rows.Err(); err != nil {
		return nil, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "failed to iterate "+label+" rows")
	}
	return counts, nil
}

func toDomainInboxItem(row sqlcgen.NotifInboxItem) public.InboxItem {
	return public.InboxItem{
		ID:              public.InboxItemIDFromUUID(row.ID),
		RecipientUserID: row.RecipientUserID,
		ScopeTeamID:     row.ScopeTeamID,
		Category:        public.Category(row.Category),
		Severity:        public.Severity(row.Severity),
		Locale:          row.Locale,
		Title:           row.Title,
		Body:            row.Body,
		ActionPath:      row.ActionPath,
		CreatedAt:       row.CreatedAt,
		ReadAt:          row.ReadAt,
	}
}

func toDomainPreference(row sqlcgen.NotifPreference) (public.Preference, error) {
	var scopeTeam *uuid.UUID
	if row.ScopeTeamID != uuid.Nil() {
		cp := row.ScopeTeamID
		scopeTeam = &cp
	}
	channels := make(map[string]bool)
	if len(row.Channels) > 0 {
		if err := json.Unmarshal(row.Channels, &channels); err != nil {
			return public.Preference{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "corrupt notification preference channels payload")
		}
	}
	return public.Preference{
		UserID:      row.UserID,
		ScopeTeamID: scopeTeam,
		Category:    public.Category(row.Category),
		Channels:    channels,
		UpdatedAt:   row.UpdatedAt,
	}, nil
}

func toDomainAnnouncements(rows []sqlcgen.NotifAnnouncement) ([]public.Announcement, error) {
	out := make([]public.Announcement, 0, len(rows))
	for _, row := range rows {
		ann, convErr := toDomainAnnouncement(row)
		if convErr != nil {
			return nil, convErr
		}
		out = append(out, ann)
	}
	return out, nil
}

func toDomainAnnouncement(row sqlcgen.NotifAnnouncement) (public.Announcement, error) {
	locales := make(map[string]public.LocalizedText)
	if len(row.Locales) > 0 {
		if err := json.Unmarshal(row.Locales, &locales); err != nil {
			return public.Announcement{}, apperr.Wrap(err, apperr.KindInternal, public.CodeStoreFailed, "corrupt announcement locales payload")
		}
	}
	return public.Announcement{
		ID:               public.AnnouncementIDFromUUID(row.ID),
		Severity:         public.Severity(row.Severity),
		Locales:          locales,
		ActionPath:       row.ActionPath,
		StartsAt:         row.StartsAt,
		EndsAt:           row.EndsAt,
		Enabled:          row.Enabled,
		CreatedByStaffID: row.CreatedByStaffID,
		CreatedAt:        row.CreatedAt,
	}, nil
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return in
}

func nonNilBytes(in []byte) []byte {
	if len(in) == 0 {
		return []byte{}
	}
	return in
}
