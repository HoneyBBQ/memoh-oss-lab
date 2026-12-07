package admin

import (
	"context"
	"encoding/hex"
	"strings"
	"unicode"
	"uuid"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

const (
	// MaxOperationalNoticeRecipients bounds the combined target list accepted per SendOperationalNotice call.
	MaxOperationalNoticeRecipients = 100

	maxOpNoticeTitleLen          = 200
	maxOpNoticeActionLabelLen    = 80
	maxOpNoticeMarkdownBodyBytes = 64 * 1024
	maxOpNoticeIdempotencyKeyLen = 128
	opNoticeDedupPrefix          = "admin:op_notice:"
	opNoticeHMACPrefixBytes      = 16
)

type batchDefaultDispatcher interface {
	EnqueueDefaultBatch(ctx context.Context, msgs []public.DefaultEmailMessage) error
}

type txBatchDefaultDispatcher interface {
	EnqueuePreparedDefaultBatchTx(ctx context.Context, tx db.WriteTx, items []jobs.BatchItem) error
}

type validatedOperationalNotice struct {
	payload        public.OperationalNoticePayload
	emails         []string
	userIDs        []iampub.UserID
	explicitLocale string
	mandatory      bool
	idempotencyKey string
	reason         string
}

type resolvedNoticeTarget struct {
	email  string
	userID *uuid.UUID
	locale string
}

// SendOperationalNotice validates, resolves recipients, smoke-validates operational.notice.v1 rendering,
// and dispatches bounded staff-authored operational notices under fail-closed WithAdminAuditScope.
func (s *Service) SendOperationalNotice(
	ctx context.Context,
	in public.SendOperationalNoticeInput,
) (public.SendOperationalNoticeResult, error) {
	if _, err := authctx.RequireStaff(ctx); err != nil {
		return public.SendOperationalNoticeResult{}, err
	}
	spec, err := s.validateOperationalNoticeInput(in)
	if err != nil {
		return public.SendOperationalNoticeResult{}, err
	}
	if s.dispatcher == nil {
		return public.SendOperationalNoticeResult{}, apperr.New(apperr.KindPrecondition, public.CodePreconditionFailed, "notification dispatcher is not configured")
	}
	if len(spec.userIDs) > 0 && s.users == nil {
		return public.SendOperationalNoticeResult{}, apperr.New(apperr.KindPrecondition, public.CodePreconditionFailed, "user directory is not configured for user_ids resolution")
	}

	// Resolve user IDs outside any DB transaction to avoid nested cross-domain transactions.
	targets, skippedCount, err := s.resolveOperationalNoticeTargets(ctx, spec)
	if err != nil {
		return public.SendOperationalNoticeResult{}, err
	}

	msgs := s.buildOperationalNoticeMessages(ctx, spec, targets)
	prepared, err := s.prepareOperationalNoticeBatch(ctx, msgs)
	if err != nil {
		return public.SendOperationalNoticeResult{}, err
	}

	enqueuedCount := int32(len(msgs)) //nolint:gosec // Bounded by MaxOperationalNoticeRecipients (100).
	auditIn := authctx.AdminAuditInput{
		Action:     "notifications.operational_notice.send",
		TargetType: auditTargetNotifDeliveries,
		TargetID:   spec.idempotencyKey,
		Reason:     spec.reason,
		Metadata: map[string]any{
			"template_id":    public.TemplateOperationalNoticeV1,
			"target_count":   len(spec.emails) + len(spec.userIDs),
			"enqueued_count": enqueuedCount,
			"skipped_count":  skippedCount,
			"mandatory":      spec.mandatory,
		},
	}
	if err := s.dispatchAuditedOperationalNotice(ctx, auditIn, msgs, prepared); err != nil {
		return public.SendOperationalNoticeResult{}, err
	}
	return public.SendOperationalNoticeResult{
		EnqueuedCount: enqueuedCount,
		SkippedCount:  skippedCount,
	}, nil
}

func (s *Service) prepareOperationalNoticeBatch(ctx context.Context, msgs []public.DefaultEmailMessage) ([]jobs.BatchItem, error) {
	prepared := make([]jobs.BatchItem, 0, len(msgs))
	for _, msg := range msgs {
		item, prepErr := s.dispatcher.PrepareDefault(ctx, msg)
		if prepErr != nil {
			return nil, prepErr
		}
		prepared = append(prepared, item)
	}
	return prepared, nil
}

func (s *Service) dispatchAuditedOperationalNotice(
	ctx context.Context,
	auditIn authctx.AdminAuditInput,
	msgs []public.DefaultEmailMessage,
	prepared []jobs.BatchItem,
) error {
	if txBatch, ok := s.dispatcher.(txBatchDefaultDispatcher); ok && s.adminWrite != nil {
		return s.runAuditedGlobalTx(ctx, auditIn, func(txCtx context.Context, tx db.GlobalTx) error {
			if len(prepared) == 0 {
				return nil
			}
			return txBatch.EnqueuePreparedDefaultBatchTx(txCtx, tx, prepared)
		})
	}
	return s.runAudited(ctx, auditIn, func(scopedCtx context.Context) error {
		return s.dispatchOperationalNoticeMessages(scopedCtx, msgs)
	})
}

func (s *Service) validateOperationalNoticeInput(in public.SendOperationalNoticeInput) (validatedOperationalNotice, error) {
	if in.StaffActorID == uuid.Nil() {
		return validatedOperationalNotice{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "staff actor ID is required")
	}
	payload, err := validateOperationalNoticePayload(in.Title, in.MarkdownBody, in.ActionPath, in.ActionLabel)
	if err != nil {
		return validatedOperationalNotice{}, err
	}
	idempotencyKey, reason, err := validateOperationalNoticeControlFields(in.IdempotencyKey, in.Reason)
	if err != nil {
		return validatedOperationalNotice{}, err
	}
	explicitLocale, err := s.validateOptionalLocale(in.Locale)
	if err != nil {
		return validatedOperationalNotice{}, err
	}
	emails, userIDs, err := validateOperationalNoticeTargetInputs(in.RecipientEmails, in.UserIDs)
	if err != nil {
		return validatedOperationalNotice{}, err
	}
	return validatedOperationalNotice{
		payload:        payload,
		emails:         emails,
		userIDs:        userIDs,
		explicitLocale: explicitLocale,
		mandatory:      in.Mandatory,
		idempotencyKey: idempotencyKey,
		reason:         reason,
	}, nil
}

func (s *Service) validateOptionalLocale(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	return s.localeMatcher.ValidateSupported(trimmed)
}

func (s *Service) resolveOperationalNoticeTargets(
	ctx context.Context,
	spec validatedOperationalNotice,
) ([]resolvedNoticeTarget, int32, error) {
	var usersByID map[iampub.UserID]iampub.User
	if len(spec.userIDs) > 0 {
		var err error
		usersByID, err = s.users.ListUsersByIDsGlobal(ctx, spec.userIDs)
		if err != nil {
			return nil, 0, err
		}
	}

	seen := make(map[string]struct{}, len(spec.userIDs)+len(spec.emails))
	targets := make([]resolvedNoticeTarget, 0, len(spec.userIDs)+len(spec.emails))
	var skipped int32

	targets, skipped = appendResolvedUserTargets(targets, seen, spec.userIDs, usersByID, skipped)
	for _, normEmail := range spec.emails {
		if _, dup := seen[normEmail]; dup {
			skipped++
			continue
		}
		seen[normEmail] = struct{}{}
		targets = append(targets, resolvedNoticeTarget{email: normEmail})
	}
	return targets, skipped, nil
}

func (s *Service) buildOperationalNoticeMessages(
	ctx context.Context,
	spec validatedOperationalNotice,
	targets []resolvedNoticeTarget,
) []public.DefaultEmailMessage {
	category := public.CategoryOperational
	if spec.mandatory {
		category = public.CategoryServiceMandatory
	}
	fallbackLocale := s.resolveLocale(ctx)
	msgs := make([]public.DefaultEmailMessage, 0, len(targets))
	for _, target := range targets {
		loc := s.resolveNoticeRecipientLocale(spec.explicitLocale, target.locale, fallbackLocale)
		digest := domain.RecipientHMAC(s.opts.SuppressionPepper, target.email)
		if len(digest) > opNoticeHMACPrefixBytes {
			digest = digest[:opNoticeHMACPrefixBytes]
		}
		msgs = append(msgs, public.DefaultEmailMessage{
			DedupKey:        opNoticeDedupPrefix + spec.idempotencyKey + ":" + hex.EncodeToString(digest),
			RecipientUserID: target.userID,
			ToEmail:         target.email,
			Locale:          loc,
			Category:        category,
			Mandatory:       spec.mandatory,
			Payload:         spec.payload,
		})
	}
	return msgs
}

func (s *Service) resolveNoticeRecipientLocale(explicitLocale, userLocale, fallbackLocale string) string {
	if explicitLocale != "" {
		return explicitLocale
	}
	if matched, ok := s.localeMatcher.MatchTag(userLocale); ok {
		return matched
	}
	return fallbackLocale
}

func (s *Service) dispatchOperationalNoticeMessages(ctx context.Context, msgs []public.DefaultEmailMessage) error {
	if len(msgs) == 0 {
		return nil
	}
	if batch, ok := s.dispatcher.(batchDefaultDispatcher); ok {
		return batch.EnqueueDefaultBatch(ctx, msgs)
	}
	for _, msg := range msgs {
		if err := s.dispatcher.EnqueueDefault(ctx, msg); err != nil {
			return err
		}
	}
	return nil
}

func validateOperationalNoticePayload(rawTitle, rawBody, rawActionPath, rawActionLabel string) (public.OperationalNoticePayload, error) {
	title := strings.TrimSpace(rawTitle)
	if title == "" || len(title) > maxOpNoticeTitleLen || strings.ContainsAny(title, "\r\n") {
		return public.OperationalNoticePayload{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "title is required, CRLF-free, and at most 200 bytes")
	}
	body := strings.TrimSpace(rawBody)
	if body == "" || len(body) > maxOpNoticeMarkdownBodyBytes {
		return public.OperationalNoticePayload{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "markdown_body is required and must be at most 64 KiB")
	}
	actionPath, err := domain.SanitizeRelativeActionPath(rawActionPath)
	if err != nil {
		return public.OperationalNoticePayload{}, err
	}
	actionLabel := strings.TrimSpace(rawActionLabel)
	if len(actionLabel) > maxOpNoticeActionLabelLen || strings.ContainsAny(actionLabel, "\r\n") {
		return public.OperationalNoticePayload{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "action_label must be CRLF-free and at most 80 bytes")
	}
	return public.OperationalNoticePayload{
		Title:        title,
		MarkdownBody: body,
		ActionPath:   actionPath,
		ActionLabel:  actionLabel,
	}, nil
}

func validateOperationalNoticeControlFields(rawKey, rawReason string) (string, string, error) {
	key := strings.TrimSpace(rawKey)
	if key == "" || len(key) > maxOpNoticeIdempotencyKeyLen || hasSpaceOrControl(key) {
		return "", "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "idempotency_key is required, <= 128 bytes, and must not contain whitespace or control characters")
	}
	reason, err := authctx.RequireAuditReason(rawReason)
	if err != nil {
		return "", "", err
	}
	return key, reason, nil
}

func validateOperationalNoticeTargetInputs(rawEmails []string, rawUserIDs []uuid.UUID) ([]string, []iampub.UserID, error) {
	total := len(rawEmails) + len(rawUserIDs)
	if total == 0 {
		return nil, nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "at least one recipient_email or user_id is required")
	}
	if total > MaxOperationalNoticeRecipients {
		return nil, nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "too many operational notice recipients (max 100)")
	}
	emails := make([]string, 0, len(rawEmails))
	for _, raw := range rawEmails {
		norm := domain.NormalizeEmail(raw)
		if norm == "" {
			return nil, nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid recipient_email")
		}
		emails = append(emails, norm)
	}
	userIDs := make([]iampub.UserID, 0, len(rawUserIDs))
	for _, u := range rawUserIDs {
		if u == uuid.Nil() {
			return nil, nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid user_id")
		}
		userIDs = append(userIDs, iampub.UserIDFromUUID(u))
	}
	return emails, userIDs, nil
}

func appendResolvedUserTargets(
	targets []resolvedNoticeTarget,
	seen map[string]struct{},
	userIDs []iampub.UserID,
	usersByID map[iampub.UserID]iampub.User,
	skipped int32,
) ([]resolvedNoticeTarget, int32) {
	for _, uid := range userIDs {
		user, found := usersByID[uid]
		if !found || user.Status == iampub.UserDeletedTombstone {
			skipped++
			continue
		}
		normEmail := resolveUserNormalizedEmail(user)
		if normEmail == "" {
			skipped++
			continue
		}
		if _, dup := seen[normEmail]; dup {
			skipped++
			continue
		}
		seen[normEmail] = struct{}{}
		rawUUID := uid.UUID()
		targets = append(targets, resolvedNoticeTarget{
			email:  normEmail,
			userID: &rawUUID,
			locale: user.Locale,
		})
	}
	return targets, skipped
}

func resolveUserNormalizedEmail(user iampub.User) string {
	if norm := domain.NormalizeEmail(user.EmailNormalized); norm != "" {
		return norm
	}
	return domain.NormalizeEmail(user.Email)
}

func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}
