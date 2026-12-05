package store

import (
	"context"
	"encoding/json/v2"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/domains/notifications/internal/store/sqlcgen"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/db/raw"
)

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
