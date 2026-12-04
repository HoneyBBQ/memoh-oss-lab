package inbox

import (
	"context"
	"strings"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	diagKeySkipReason      = "skip_reason"
	skipReasonInAppPrefOff = "in_app_preference_disabled"
)

// CreateInboxItem validates, enforces effective in_app preference (unless mandatory),
// and inserts a personal inbox item using actor-scoped FORCE RLS and optional idempotent DedupKey.
func (s *Service) CreateInboxItem(ctx context.Context, in public.CreateInboxItemInput) (public.InboxItem, error) {
	item, mandatory, err := s.prepareInboxItem(in)
	if err != nil {
		return public.InboxItem{}, err
	}
	dedupKey := strings.TrimSpace(in.DedupKey)

	var out public.InboxItem
	err = s.withActorTx(ctx, item.RecipientUserID, func(txCtx context.Context, tx db.GlobalTx) error {
		var insertErr error
		out, insertErr = s.insertIfInAppAllowed(txCtx, tx, item, mandatory, dedupKey)
		return insertErr
	})
	return out, err
}

// CreateTemplatedInboxItem renders a registered inbox template payload in the target locale and inserts it
// using actor-scoped FORCE RLS while enforcing effective in_app preference unless mandatory.
func (s *Service) CreateTemplatedInboxItem(ctx context.Context, in public.CreateTemplatedInboxItemInput) (public.InboxItem, error) {
	if in.RecipientUserID == uuid.Nil() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "recipient_user_id is required")
	}
	var out public.InboxItem
	err := s.withActorTx(ctx, in.RecipientUserID, func(txCtx context.Context, tx db.GlobalTx) error {
		var createErr error
		out, createErr = s.CreateTemplatedInboxItemInTx(txCtx, tx, in)
		return createErr
	})
	return out, err
}

// CreateTemplatedInboxItemInTx renders and inserts a templated inbox item inside the caller's global transaction,
// establishing and restoring actor RLS scope around the write for in.RecipientUserID.
func (s *Service) CreateTemplatedInboxItemInTx(
	ctx context.Context,
	tx db.GlobalTx,
	in public.CreateTemplatedInboxItemInput,
) (public.InboxItem, error) {
	if s.templates == nil {
		return public.InboxItem{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "template engine is not configured")
	}
	if s.store == nil {
		return public.InboxItem{}, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	loc, rendered, err := s.templates.RenderInbox(in.Locale, in.Payload)
	if err != nil {
		return public.InboxItem{}, apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid inbox template payload")
	}
	item, mandatory, err := s.prepareInboxItem(public.CreateInboxItemInput{
		RecipientUserID: in.RecipientUserID,
		ScopeTeamID:     in.ScopeTeamID,
		Category:        in.Category,
		Severity:        in.Severity,
		Locale:          loc,
		Title:           rendered.Title,
		Body:            rendered.TextBody,
		ActionPath:      in.ActionPath,
		Mandatory:       in.Mandatory,
		DedupKey:        in.DedupKey,
	})
	if err != nil {
		return public.InboxItem{}, err
	}
	var out public.InboxItem
	if err := db.WithActorScope(ctx, tx, in.RecipientUserID, func(aCtx context.Context) error {
		var insertErr error
		out, insertErr = s.insertIfInAppAllowed(aCtx, tx, item, mandatory, strings.TrimSpace(in.DedupKey))
		return insertErr
	}); err != nil {
		return public.InboxItem{}, err
	}
	return out, nil
}

// GetUnreadCount returns the unread personal inbox badge count for userID.
func (s *Service) GetUnreadCount(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error) {
	if userID == uuid.Nil() {
		return 0, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id is required")
	}
	normTeam := domain.NormalizeOptionalUUID(scopeTeamID)
	var count int64
	err := s.withActorRead(ctx, userID, func(txCtx context.Context, r db.GlobalReader) error {
		var countErr error
		count, countErr = s.store.CountUnreadInboxItems(txCtx, r, userID, normTeam)
		return countErr
	})
	return count, err
}

// ListInboxItems returns a keyset-paginated, server-filtered page of personal inbox items for params.RecipientUserID.
func (s *Service) ListInboxItems(ctx context.Context, params public.ListInboxItemsParams) (public.InboxItemPage, error) {
	if params.RecipientUserID == uuid.Nil() {
		return public.InboxItemPage{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "recipient_user_id is required")
	}
	categories, err := domain.NormalizeCategoryFilter(params.Categories)
	if err != nil {
		return public.InboxItemPage{}, err
	}
	severities, err := domain.NormalizeSeverityFilter(params.Severities)
	if err != nil {
		return public.InboxItemPage{}, err
	}
	cursorTS, cursorID, err := pagination.DecodeTimeUUID(params.PageToken)
	if err != nil {
		return public.InboxItemPage{}, err
	}
	limit, err := pagination.ValidateLimit(params.Limit, s.opts.DefaultPageSize, s.opts.MaxPageSize)
	if err != nil {
		return public.InboxItemPage{}, err
	}
	isRead := resolveTriStateIsRead(params.IsRead, params.UnreadOnly)

	query := ports.InboxListQuery{
		RecipientUserID: params.RecipientUserID,
		IsRead:          isRead,
		ScopeTeamID:     domain.NormalizeOptionalUUID(params.ScopeTeamID),
		Categories:      categories,
		Severities:      severities,
		CursorTS:        cursorTS,
		CursorID:        cursorID,
		PageLimit:       limit + 1,
	}

	var rows []public.InboxItem
	if err := s.withActorRead(ctx, params.RecipientUserID, func(txCtx context.Context, r db.GlobalReader) error {
		var listErr error
		rows, listErr = s.store.ListInboxItems(txCtx, r, query)
		return listErr
	}); err != nil {
		return public.InboxItemPage{}, err
	}

	trimmed, hasMore := pagination.TrimPage(rows, limit)
	var nextToken string
	if hasMore && len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		nextToken = pagination.EncodeTimeUUID(last.CreatedAt, last.ID.UUID())
	}
	return public.InboxItemPage{
		Items:         trimmed,
		NextPageToken: nextToken,
	}, nil
}

// MarkInboxItemRead transitions one personal inbox item to read for userID.
func (s *Service) MarkInboxItemRead(ctx context.Context, userID uuid.UUID, itemID public.InboxItemID) (public.InboxItem, error) {
	if userID == uuid.Nil() || itemID.IsZero() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id and item_id are required")
	}
	var item public.InboxItem
	err := s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		var markErr error
		item, markErr = s.store.MarkInboxItemRead(txCtx, tx, userID, itemID, s.now())
		return markErr
	})
	return item, err
}

// MarkAllInboxRead transitions all unread personal inbox items for userID to read.
func (s *Service) MarkAllInboxRead(ctx context.Context, userID uuid.UUID, scopeTeamID *uuid.UUID) (int64, error) {
	if userID == uuid.Nil() {
		return 0, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id is required")
	}
	normTeam := domain.NormalizeOptionalUUID(scopeTeamID)
	var n int64
	err := s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		var markErr error
		n, markErr = s.store.MarkAllInboxRead(txCtx, tx, userID, normTeam, s.now())
		return markErr
	})
	return n, err
}

// DeleteInboxItem deletes one personal inbox item owned by userID using actor-scoped FORCE RLS.
func (s *Service) DeleteInboxItem(ctx context.Context, userID uuid.UUID, itemID public.InboxItemID) error {
	if userID == uuid.Nil() || itemID.IsZero() {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id and item_id are required")
	}
	return s.withActorTx(ctx, userID, func(txCtx context.Context, tx db.GlobalTx) error {
		deleted, err := s.store.DeleteInboxItem(txCtx, tx, userID, itemID)
		if err != nil {
			return err
		}
		if !deleted {
			return apperr.New(apperr.KindNotFound, public.CodeInboxItemNotFound, "inbox item not found")
		}
		return nil
	})
}

func (s *Service) prepareInboxItem(in public.CreateInboxItemInput) (public.InboxItem, bool, error) {
	item, err := domain.NewInboxItem(in, s.localeMatcher.Normalize(in.Locale), s.now())
	if err != nil {
		return public.InboxItem{}, false, err
	}
	spec, ok := s.categories.Lookup(item.Category)
	if !ok {
		return public.InboxItem{}, false, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unregistered inbox category")
	}
	return item, in.Mandatory || spec.Mandatory, nil
}

func (s *Service) insertIfInAppAllowed(
	ctx context.Context,
	tx db.GlobalTx,
	item public.InboxItem,
	mandatory bool,
	dedupKey string,
) (public.InboxItem, error) {
	if !mandatory {
		enabled, err := s.isInAppEnabled(ctx, tx, item.RecipientUserID, item.ScopeTeamID, item.Category)
		if err != nil {
			return public.InboxItem{}, err
		}
		if !enabled {
			telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: skipReasonInAppPrefOff})
			return public.InboxItem{}, nil
		}
	}
	return s.store.InsertInboxItem(ctx, tx, item, dedupKey)
}

func (s *Service) isInAppEnabled(
	ctx context.Context,
	reader db.GlobalReader,
	userID uuid.UUID,
	scopeTeamID *uuid.UUID,
	category public.Category,
) (bool, error) {
	defaultEnabled := true
	if spec, ok := s.categories.Lookup(category); ok {
		defaultEnabled = spec.DefaultInAppEnabled
	}
	scopeID := domain.ScopeTeamUUID(scopeTeamID)
	pref, found, err := s.store.GetEffectivePreference(ctx, reader, userID, scopeID, category)
	if err != nil || !found {
		return defaultEnabled, err
	}
	if val, ok := pref.Channels[public.ChannelInApp]; ok {
		return val, nil
	}
	if scopeID == uuid.Nil() || pref.ScopeTeamID == nil {
		return defaultEnabled, nil
	}
	globalPref, globalFound, globalErr := s.store.GetPreference(ctx, reader, userID, uuid.Nil(), category)
	if globalErr != nil || !globalFound {
		return defaultEnabled, globalErr
	}
	if val, ok := globalPref.Channels[public.ChannelInApp]; ok {
		return val, nil
	}
	return defaultEnabled, nil
}

func resolveTriStateIsRead(isRead *bool, legacyUnreadOnly bool) *bool {
	if isRead != nil {
		v := *isRead
		return &v
	}
	if legacyUnreadOnly {
		f := false
		return &f
	}
	return nil
}
