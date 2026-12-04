package admin

import (
	"context"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

// CreateAnnouncement creates a bounded site-wide maintenance or release banner (zero inbox fanout)
// on the admin write handle under fail-closed WithAdminAuditScope.
func (s *Service) CreateAnnouncement(ctx context.Context, in public.CreateAnnouncementInput) (public.Announcement, error) {
	annAgg, err := domain.NewAnnouncement(in, s.localeMatcher.ValidateSupported, s.localeMatcher.DefaultLocale(), s.now())
	if err != nil {
		return public.Announcement{}, err
	}
	writer := s.writerHandle()
	if s.store == nil || writer == nil {
		return public.Announcement{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}

	var created public.Announcement
	err = s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.announcement.create",
		TargetType: auditTargetNotifAnnouncements,
		TargetID:   annAgg.Record.ID.String(),
		Reason:     in.AuditReason,
		Metadata: map[string]any{
			"severity": string(annAgg.Record.Severity),
		},
	}, func(scopedCtx context.Context) error {
		return writer.WithinGlobalTx(scopedCtx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
			var insertErr error
			created, insertErr = s.store.InsertAnnouncement(txCtx, tx, annAgg.Record)
			return insertErr
		})
	})
	if err != nil {
		return public.Announcement{}, err
	}

	s.invalidateBanners()
	return s.resolveAnnouncementCopy(created, s.resolveLocale(ctx)), nil
}

// ListAnnouncements returns a keyset-paginated, server-filtered page of site-wide announcements
// under fail-closed WithAdminAuditScope.
func (s *Service) ListAnnouncements(ctx context.Context, params public.ListAnnouncementsParams) (public.AnnouncementPage, error) {
	reader := s.readerHandle()
	if s.store == nil || reader == nil {
		return public.AnnouncementPage{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "admin read-only database pool is not configured")
	}
	severities, err := domain.NormalizeSeverityFilter(params.Severities)
	if err != nil {
		return public.AnnouncementPage{}, err
	}
	lifecycle, err := domain.NormalizeLifecycleState(params.LifecycleState)
	if err != nil {
		return public.AnnouncementPage{}, err
	}
	cursorTS, cursorID, err := pagination.DecodeTimeUUID(params.PageToken)
	if err != nil {
		return public.AnnouncementPage{}, err
	}
	limit, err := pagination.ValidateLimit(params.Limit, s.opts.DefaultPageSize, s.opts.MaxPageSize)
	if err != nil {
		return public.AnnouncementPage{}, err
	}

	query := ports.AnnouncementsListQuery{
		Severities:     severities,
		Enabled:        params.Enabled,
		LifecycleState: lifecycle,
		Now:            s.now(),
		CursorTS:       cursorTS,
		CursorID:       cursorID,
		PageLimit:      limit + 1,
	}

	var rows []public.Announcement
	err = s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.announcements.list",
		TargetType: auditTargetNotifAnnouncements,
		TargetID:   auditTargetWildcard,
		Reason:     params.Reason,
		Metadata: map[string]any{
			auditMetaLimit:    limit,
			"lifecycle_state": lifecycle,
		},
	}, func(scopedCtx context.Context) error {
		var listErr error
		rows, listErr = s.store.ListAnnouncements(scopedCtx, reader, query)
		return listErr
	})
	if err != nil {
		return public.AnnouncementPage{}, err
	}

	trimmed, hasMore := pagination.TrimPage(rows, limit)
	var nextToken string
	if hasMore && len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		nextToken = pagination.EncodeTimeUUID(last.CreatedAt, last.ID.UUID())
	}
	return public.AnnouncementPage{
		Items:         s.resolveAnnouncementList(trimmed, s.resolveLocale(ctx)),
		NextPageToken: nextToken,
	}, nil
}

// UpdateAnnouncement updates copy, schedule, severity, and enabled flag for an announcement under fail-closed WithAdminAuditScope.
func (s *Service) UpdateAnnouncement(ctx context.Context, in public.UpdateAnnouncementInput) (public.Announcement, error) {
	validated, err := domain.ValidateAnnouncementUpdate(in, s.localeMatcher.ValidateSupported, s.localeMatcher.DefaultLocale())
	if err != nil {
		return public.Announcement{}, err
	}
	writer := s.writerHandle()
	if s.store == nil || writer == nil {
		return public.Announcement{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}

	var updated public.Announcement
	err = s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.announcement.update",
		TargetType: auditTargetNotifAnnouncements,
		TargetID:   validated.ID.String(),
		Reason:     in.Reason,
		Metadata: map[string]any{
			"severity": string(validated.Severity),
			"enabled":  validated.Enabled,
		},
	}, func(scopedCtx context.Context) error {
		return writer.WithinGlobalTx(scopedCtx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
			var upErr error
			updated, upErr = s.store.UpdateAnnouncement(txCtx, tx, validated)
			return upErr
		})
	})
	if err != nil {
		return public.Announcement{}, err
	}

	s.invalidateBanners()
	return s.resolveAnnouncementCopy(updated, s.resolveLocale(ctx)), nil
}

// DisableAnnouncement disables a site-wide banner by ID under fail-closed WithAdminAuditScope.
func (s *Service) DisableAnnouncement(ctx context.Context, id public.AnnouncementID, reason string) (public.Announcement, error) {
	if id.IsZero() {
		return public.Announcement{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "announcement_id is required")
	}
	writer := s.writerHandle()
	if s.store == nil || writer == nil {
		return public.Announcement{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}

	var updated public.Announcement
	err := s.runAudited(ctx, authctx.AdminAuditInput{
		Action:     "notifications.announcement.disable",
		TargetType: auditTargetNotifAnnouncements,
		TargetID:   id.String(),
		Reason:     reason,
	}, func(scopedCtx context.Context) error {
		return writer.WithinGlobalTx(scopedCtx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
			var disErr error
			updated, disErr = s.store.DisableAnnouncement(txCtx, tx, id)
			return disErr
		})
	})
	if err != nil {
		return public.Announcement{}, err
	}

	s.invalidateBanners()
	return s.resolveAnnouncementCopy(updated, s.resolveLocale(ctx)), nil
}

func (s *Service) resolveLocale(ctx context.Context) string {
	return s.localeMatcher.ResolveForAnonymousRequest(ctx, "", "")
}

func (s *Service) resolveAnnouncementList(items []public.Announcement, preferredLocale string) []public.Announcement {
	out := make([]public.Announcement, 0, len(items))
	for _, ann := range items {
		out = append(out, s.resolveAnnouncementCopy(ann, preferredLocale))
	}
	return out
}

func (s *Service) resolveAnnouncementCopy(ann public.Announcement, preferredLocale string) public.Announcement {
	return domain.RehydrateAnnouncement(ann).ResolveLocale(preferredLocale, s.localeMatcher.DefaultLocale())
}
