package notiftest

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

// --- ports.InboxStore ---

func (s *MemStore) InsertInboxItem(_ context.Context, _ db.GlobalExec, item public.InboxItem, dedupKey string) (public.InboxItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if trimmed := strings.TrimSpace(dedupKey); trimmed != "" {
		k := item.RecipientUserID.String() + "|" + trimmed
		if existing, ok := s.inboxByDedup[k]; ok {
			return existing, nil
		}
		s.inboxByDedup[k] = item
	}
	s.inboxItems = append(s.inboxItems, item)
	return item, nil
}

func (s *MemStore) CountUnreadInboxItems(_ context.Context, _ db.GlobalReader, recipientUserID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	for _, it := range s.inboxItems {
		if it.RecipientUserID == recipientUserID && it.ReadAt == nil && matchesOptionalTeam(it.ScopeTeamID, scopeTeamID) {
			count++
		}
	}
	return count, nil
}

func (s *MemStore) ListInboxItems(_ context.Context, _ db.GlobalReader, q ports.InboxListQuery) ([]public.InboxItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return filterAndLimit(
		slices.Clone(s.inboxItems),
		func(a, b public.InboxItem) int {
			return compareTimeUUIDDesc(a.CreatedAt, a.ID.UUID(), b.CreatedAt, b.ID.UUID())
		},
		func(it public.InboxItem) bool { return matchesInboxQuery(it, q) },
		q.PageLimit,
	), nil
}

func (s *MemStore) MarkInboxItemRead(_ context.Context, _ db.GlobalExec, recipientUserID uuid.UUID, itemID public.InboxItemID, readAt time.Time) (public.InboxItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.inboxItems {
		if s.inboxItems[i].RecipientUserID == recipientUserID && s.inboxItems[i].ID == itemID {
			if s.inboxItems[i].ReadAt == nil {
				ts := readAt.UTC()
				s.inboxItems[i].ReadAt = &ts
			}
			return s.inboxItems[i], nil
		}
	}
	return public.InboxItem{}, apperr.New(apperr.KindNotFound, public.CodeInboxItemNotFound, "inbox item not found")
}

func (s *MemStore) MarkAllInboxRead(_ context.Context, _ db.GlobalExec, recipientUserID uuid.UUID, scopeTeamID *uuid.UUID, readAt time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := readAt.UTC()
	var marked int64
	for i := range s.inboxItems {
		it := &s.inboxItems[i]
		if it.RecipientUserID == recipientUserID && it.ReadAt == nil && matchesOptionalTeam(it.ScopeTeamID, scopeTeamID) {
			cp := ts
			it.ReadAt = &cp
			marked++
		}
	}
	return marked, nil
}

func (s *MemStore) DeleteInboxItem(_ context.Context, _ db.GlobalExec, recipientUserID uuid.UUID, itemID public.InboxItemID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, it := range s.inboxItems {
		if it.RecipientUserID == recipientUserID && it.ID == itemID {
			s.inboxItems = slices.Delete(s.inboxItems, i, i+1)
			return true, nil
		}
	}
	return false, nil
}

func (s *MemStore) ListActiveAnnouncements(_ context.Context, _ db.GlobalReader, now time.Time, limit int32) ([]public.Announcement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeAnnCalls++
	var out []public.Announcement
	for _, ann := range s.announcements {
		if !isAnnouncementActive(ann, now) {
			continue
		}
		out = append(out, cloneAnnouncement(ann))
		if limit > 0 && len(out) >= int(limit) {
			break
		}
	}
	return out, nil
}

func (s *MemStore) AnnouncementExists(_ context.Context, _ db.GlobalReader, id public.AnnouncementID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.announcements, func(ann public.Announcement) bool { return ann.ID == id }), nil
}

func (s *MemStore) UpsertAnnouncementDismissal(_ context.Context, _ db.GlobalExec, userID uuid.UUID, id public.AnnouncementID, dismissedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dismissals[userID] == nil {
		s.dismissals[userID] = make(map[public.AnnouncementID]time.Time)
	}
	if _, exists := s.dismissals[userID][id]; !exists {
		s.dismissals[userID][id] = dismissedAt.UTC()
	}
	return nil
}

func (s *MemStore) ListDismissedAnnouncementIDs(_ context.Context, _ db.GlobalReader, userID uuid.UUID, ids []public.AnnouncementID) ([]public.AnnouncementID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userMap := s.dismissals[userID]
	out := make([]public.AnnouncementID, 0, len(ids))
	for _, id := range ids {
		if _, dismissed := userMap[id]; dismissed {
			out = append(out, id)
		}
	}
	return out, nil
}

// --- ports.AdminStore ---

func (s *MemStore) InsertAnnouncement(_ context.Context, _ db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return public.Announcement{}, s.writeErr
	}
	cp := cloneAnnouncement(ann)
	s.announcements = append(s.announcements, cp)
	return cloneAnnouncement(cp), nil
}

func (s *MemStore) ListAnnouncements(_ context.Context, _ db.GlobalReader, q ports.AnnouncementsListQuery) ([]public.Announcement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAnnQ = q
	return filterAndLimit(
		cloneSlice(s.announcements, cloneAnnouncement),
		func(a, b public.Announcement) int {
			return compareTimeUUIDDesc(a.CreatedAt, a.ID.UUID(), b.CreatedAt, b.ID.UUID())
		},
		func(ann public.Announcement) bool { return matchesAnnouncementQuery(ann, q) },
		q.PageLimit,
	), nil
}

func (s *MemStore) UpdateAnnouncement(_ context.Context, _ db.GlobalExec, ann public.Announcement) (public.Announcement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return public.Announcement{}, s.writeErr
	}
	for i := range s.announcements {
		if s.announcements[i].ID == ann.ID {
			updated := cloneAnnouncement(ann)
			updated.CreatedAt = s.announcements[i].CreatedAt
			updated.CreatedByStaffID = s.announcements[i].CreatedByStaffID
			s.announcements[i] = updated
			return cloneAnnouncement(updated), nil
		}
	}
	return public.Announcement{}, apperr.New(apperr.KindNotFound, public.CodeAnnouncementNotFound, "announcement not found")
}

func (s *MemStore) DisableAnnouncement(_ context.Context, _ db.GlobalExec, id public.AnnouncementID) (public.Announcement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return public.Announcement{}, s.writeErr
	}
	for i := range s.announcements {
		if s.announcements[i].ID == id {
			s.announcements[i].Enabled = false
			return cloneAnnouncement(s.announcements[i]), nil
		}
	}
	return public.Announcement{}, apperr.New(apperr.KindNotFound, public.CodeAnnouncementNotFound, "announcement not found")
}

func (s *MemStore) ListDeliveries(_ context.Context, _ db.GlobalReader, q ports.DeliveriesListQuery) ([]public.DeliveryRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastDelivQ = q
	return filterAndLimit(
		cloneSlice(s.deliveries, cloneDelivery),
		func(a, b public.DeliveryRecord) int {
			return compareTimeUUIDDesc(a.CreatedAt, a.ID.UUID(), b.CreatedAt, b.ID.UUID())
		},
		func(rec public.DeliveryRecord) bool { return matchesDeliveryQuery(rec, q) },
		q.PageLimit,
	), nil
}

func (s *MemStore) ListSuppressions(_ context.Context, _ db.GlobalReader, q ports.SuppressionsListQuery) ([]public.SuppressionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSupQ = q
	rows := make([]public.SuppressionRecord, 0, len(s.suppressions))
	for _, rec := range s.suppressions {
		rows = append(rows, cloneSuppression(rec))
	}
	return filterAndLimit(
		rows,
		compareSuppressionDesc,
		func(rec public.SuppressionRecord) bool { return matchesSuppressionQuery(rec, q) },
		q.PageLimit,
	), nil
}

func (s *MemStore) DeleteSuppression(_ context.Context, _ db.GlobalExec, recipientHMAC []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return false, s.writeErr
	}
	k := hex.EncodeToString(recipientHMAC)
	if _, exists := s.suppressions[k]; !exists {
		return false, nil
	}
	delete(s.suppressions, k)
	return true, nil
}

// --- Query, sort, and clone helpers ---

func filterAndLimit[T any](items []T, cmpFn func(T, T) int, match func(T) bool, limit int32) []T {
	slices.SortFunc(items, cmpFn)
	out := make([]T, 0, min(len(items), max(int(limit), 0)))
	for _, item := range items {
		if !match(item) {
			continue
		}
		out = append(out, item)
		if limit > 0 && len(out) >= int(limit) {
			break
		}
	}
	return out
}

func isAnnouncementActive(ann public.Announcement, now time.Time) bool {
	if !ann.Enabled || (!ann.StartsAt.IsZero() && ann.StartsAt.After(now)) {
		return false
	}
	return ann.EndsAt.IsZero() || ann.EndsAt.After(now)
}

func matchesOptionalTeam(actual, want *uuid.UUID) bool {
	return want == nil || (actual != nil && *actual == *want)
}

func afterTimeUUIDCursor(ts time.Time, id uuid.UUID, cursorTS *time.Time, cursorID *uuid.UUID) bool {
	if cursorTS == nil || cursorID == nil {
		return true
	}
	return ts.Before(*cursorTS) || (ts.Equal(*cursorTS) && bytes.Compare(id[:], cursorID[:]) < 0)
}

func matchesTimeWindow(ts time.Time, from, to *time.Time) bool {
	return (from == nil || !ts.Before(*from)) && (to == nil || ts.Before(*to))
}

func matchesInboxQuery(it public.InboxItem, q ports.InboxListQuery) bool {
	if it.RecipientUserID != q.RecipientUserID || !matchesOptionalTeam(it.ScopeTeamID, q.ScopeTeamID) {
		return false
	}
	if q.IsRead != nil && (it.ReadAt != nil) != *q.IsRead {
		return false
	}
	if len(q.Categories) > 0 && !slices.Contains(q.Categories, string(it.Category)) {
		return false
	}
	if len(q.Severities) > 0 && !slices.Contains(q.Severities, string(it.Severity)) {
		return false
	}
	return afterTimeUUIDCursor(it.CreatedAt, it.ID.UUID(), q.CursorTS, q.CursorID)
}

func matchesAnnouncementQuery(ann public.Announcement, q ports.AnnouncementsListQuery) bool {
	if len(q.Severities) > 0 && !slices.Contains(q.Severities, string(ann.Severity)) {
		return false
	}
	if q.Enabled != nil && ann.Enabled != *q.Enabled {
		return false
	}
	return domain.MatchesLifecycleState(ann, q.LifecycleState, q.Now) &&
		afterTimeUUIDCursor(ann.CreatedAt, ann.ID.UUID(), q.CursorTS, q.CursorID)
}

func matchesDeliveryQuery(rec public.DeliveryRecord, q ports.DeliveriesListQuery) bool {
	if len(q.Streams) > 0 && !slices.Contains(q.Streams, string(rec.Stream)) {
		return false
	}
	if len(q.Statuses) > 0 && !slices.Contains(q.Statuses, string(rec.Status)) {
		return false
	}
	if len(q.RecipientHMAC) > 0 && !bytes.Equal(rec.RecipientHMAC, q.RecipientHMAC) {
		return false
	}
	if (q.TemplateID != "" && rec.TemplateID != q.TemplateID) || (q.ErrorCode != "" && rec.ErrorCode != q.ErrorCode) {
		return false
	}
	return matchesTimeWindow(rec.CreatedAt, q.CreatedFrom, q.CreatedTo) &&
		afterTimeUUIDCursor(rec.CreatedAt, rec.ID.UUID(), q.CursorTS, q.CursorID)
}

func matchesSuppressionQuery(rec public.SuppressionRecord, q ports.SuppressionsListQuery) bool {
	if len(q.RecipientHMAC) > 0 && !bytes.Equal(rec.RecipientHMAC, q.RecipientHMAC) {
		return false
	}
	if len(q.SuppressionReasons) > 0 && !slices.Contains(q.SuppressionReasons, string(rec.Reason)) {
		return false
	}
	if !matchesTimeWindow(rec.CreatedAt, q.CreatedFrom, q.CreatedTo) {
		return false
	}
	if q.CursorTS == nil {
		return true
	}
	return rec.CreatedAt.Before(*q.CursorTS) ||
		(rec.CreatedAt.Equal(*q.CursorTS) && bytes.Compare(rec.RecipientHMAC, q.CursorRecipientHMAC) > 0)
}

func compareTimeUUIDDesc(aTS time.Time, aID uuid.UUID, bTS time.Time, bID uuid.UUID) int {
	if aTS.After(bTS) {
		return -1
	}
	if aTS.Before(bTS) {
		return 1
	}
	return bytes.Compare(bID[:], aID[:])
}

func compareSuppressionDesc(a, b public.SuppressionRecord) int {
	if a.CreatedAt.After(b.CreatedAt) {
		return -1
	}
	if a.CreatedAt.Before(b.CreatedAt) {
		return 1
	}
	return bytes.Compare(a.RecipientHMAC, b.RecipientHMAC)
}

func cloneSlice[T any](src []T, fn func(T) T) []T {
	out := make([]T, len(src))
	for i, item := range src {
		out[i] = fn(item)
	}
	return out
}

func cloneMap[K comparable, V any](src map[K]V, fn func(V) V) map[K]V {
	out := make(map[K]V, len(src))
	for k, v := range src {
		out[k] = fn(v)
	}
	return out
}

func clonePreference(p public.Preference) public.Preference {
	cp := p
	cp.Channels = maps.Clone(p.Channels)
	if p.ScopeTeamID != nil {
		id := *p.ScopeTeamID
		cp.ScopeTeamID = &id
	}
	return cp
}

func cloneAnnouncement(ann public.Announcement) public.Announcement {
	cp := ann
	cp.Locales = maps.Clone(ann.Locales)
	return cp
}

func cloneDelivery(rec public.DeliveryRecord) public.DeliveryRecord {
	cp := rec
	cp.RecipientHMAC = slices.Clone(rec.RecipientHMAC)
	cp.TemplateMeta = maps.Clone(rec.TemplateMeta)
	return cp
}

func cloneSuppression(rec public.SuppressionRecord) public.SuppressionRecord {
	cp := rec
	cp.RecipientHMAC = slices.Clone(rec.RecipientHMAC)
	if rec.LastProbeAt != nil {
		ts := *rec.LastProbeAt
		cp.LastProbeAt = &ts
	}
	return cp
}
