package inbox

import (
	"context"
	"maps"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
)

// ListActiveAnnouncements returns active site-wide banners resolved to the caller's locale from context,
// excluding any banners dismissed by the authenticated customer caller.
// When AnnouncementCacheTTL > 0, active banners are served from a bounded short-lived in-memory cache;
// when AnnouncementCacheTTL == 0, caching is disabled and every call queries storage directly.
func (s *Service) ListActiveAnnouncements(ctx context.Context) ([]public.Announcement, error) {
	now := s.now()
	preferredLocale := s.localeMatcher.ResolveForAnonymousRequest(ctx, "", "")

	items, err := s.loadActiveAnnouncements(ctx, now)
	if err != nil {
		return nil, err
	}
	filtered, err := s.excludeDismissedAnnouncements(ctx, items)
	if err != nil {
		return nil, err
	}
	return s.resolveAnnouncementList(filtered, preferredLocale), nil
}

// DismissAnnouncement idempotently records that userID dismissed announcementID under actor-scoped FORCE RLS.
func (s *Service) DismissAnnouncement(ctx context.Context, userID uuid.UUID, announcementID public.AnnouncementID) error {
	if userID == uuid.Nil() || announcementID.IsZero() {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id and announcement_id are required")
	}
	now := s.now()
	return s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		exists, err := s.store.AnnouncementExists(txCtx, tx, announcementID)
		if err != nil {
			return err
		}
		if !exists {
			return apperr.New(apperr.KindNotFound, public.CodeAnnouncementNotFound, "announcement not found")
		}
		return s.store.UpsertAnnouncementDismissal(txCtx, tx, userID, announcementID, now)
	})
}

// InvalidateBannerCache clears the in-memory active announcement banner cache after staff mutations.
func (s *Service) InvalidateBannerCache() {
	s.bannerMu.Lock()
	s.cachedBanners = nil
	s.bannerExp = time.Time{}
	s.bannerMu.Unlock()
}

func (s *Service) loadActiveAnnouncements(ctx context.Context, now time.Time) ([]public.Announcement, error) {
	if s.opts.AnnouncementCacheTTL > 0 {
		s.bannerMu.RLock()
		if now.Before(s.bannerExp) {
			cached := cloneAnnouncements(s.cachedBanners)
			s.bannerMu.RUnlock()
			return cached, nil
		}
		s.bannerMu.RUnlock()
	}

	reader := s.globalRead
	if reader == nil {
		reader = s.adminRead
	}
	if s.store == nil || reader == nil {
		return []public.Announcement{}, nil
	}

	items, err := s.store.ListActiveAnnouncements(ctx, reader, now, s.opts.MaxActiveAnnouncements)
	if err != nil {
		return nil, err
	}

	if s.opts.AnnouncementCacheTTL > 0 {
		s.bannerMu.Lock()
		s.cachedBanners = cloneAnnouncements(items)
		s.bannerExp = now.Add(s.opts.AnnouncementCacheTTL)
		s.bannerMu.Unlock()
	}
	return items, nil
}

func (s *Service) excludeDismissedAnnouncements(ctx context.Context, items []public.Announcement) ([]public.Announcement, error) {
	if len(items) == 0 || s.store == nil || (s.actorRead == nil && s.globalTx == nil) {
		return items, nil
	}
	ac, ok := authctx.FromContext(ctx)
	if !ok || ac.Plane != authctx.PlaneCustomer || ac.ActorID == uuid.Nil() {
		return items, nil
	}

	ids := make([]public.AnnouncementID, 0, len(items))
	for _, ann := range items {
		ids = append(ids, ann.ID)
	}

	var dismissedIDs []public.AnnouncementID
	if err := s.withActorRead(ctx, ac.ActorID, func(txCtx context.Context, r db.GlobalReader) error {
		var listErr error
		dismissedIDs, listErr = s.store.ListDismissedAnnouncementIDs(txCtx, r, ac.ActorID, ids)
		return listErr
	}); err != nil {
		return nil, err
	}
	if len(dismissedIDs) == 0 {
		return items, nil
	}

	dismissed := make(map[public.AnnouncementID]struct{}, len(dismissedIDs))
	for _, id := range dismissedIDs {
		dismissed[id] = struct{}{}
	}
	out := make([]public.Announcement, 0, len(items))
	for _, ann := range items {
		if _, hidden := dismissed[ann.ID]; !hidden {
			out = append(out, ann)
		}
	}
	return out, nil
}

func (s *Service) resolveAnnouncementList(items []public.Announcement, preferredLocale string) []public.Announcement {
	out := make([]public.Announcement, 0, len(items))
	defaultLoc := s.localeMatcher.DefaultLocale()
	for _, ann := range items {
		out = append(out, domain.RehydrateAnnouncement(ann).ResolveLocale(preferredLocale, defaultLoc))
	}
	return out
}

func cloneAnnouncements(items []public.Announcement) []public.Announcement {
	out := make([]public.Announcement, 0, len(items))
	for _, item := range items {
		cp := item
		cp.Locales = maps.Clone(item.Locales)
		out = append(out, cp)
	}
	return out
}
