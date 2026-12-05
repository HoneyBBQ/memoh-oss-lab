package store

import (
	"context"
	"encoding/json/v2"
	"errors"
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
			if unmarshalErr := json.Unmarshal(row.TemplateMeta, &meta); unmarshalErr != nil {
				return nil, apperr.Wrap(unmarshalErr, apperr.KindInternal, public.CodeStoreFailed, "corrupt notification delivery template_meta payload")
			}
			if meta == nil {
				meta = make(map[string]string)
			}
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
