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
