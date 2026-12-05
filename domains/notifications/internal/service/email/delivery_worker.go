package email

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	kcrypto "github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	metaLocale   = "locale"
	metaCategory = "category"

	diagKeySkipReason        = "skip_reason"
	skipReasonExpired        = "expired"
	skipReasonDedupDropped   = "dedup_dropped"
	skipReasonCooldownDrop   = "cooldown_dropped"
	skipReasonPrefDisabled   = "preference_disabled"
	errCodeDeliveryCancelled = "delivery_cancelled"
	errCodeProviderSendFail  = "provider_send_failed"
	maskedUnsealedRecipient  = "[unavailable]"
	maxErrorCodeLen          = 64
)

type sendExecutionSpec struct {
	dedupKey           string
	cooldownKey        string
	cooldownTTLSeconds int64
	deliveryID         public.DeliveryID
	now                time.Time
	enqueuedAt         time.Time
	outbound           notifspi.OutboundEmail
	record             public.DeliveryRecord
}

// ProcessCriticalEmailJob executes a critical email job using args.EnqueuedAt for E2E latency.
func (s *Service) ProcessCriticalEmailJob(ctx context.Context, args ports.CriticalEmailJobArgs) error {
	return s.ProcessCriticalEmailJobAt(ctx, args, args.EnqueuedAt)
}

// ProcessCriticalEmailJobAt executes a critical email job enforcing TTL expiry and hard-bounce probing.
func (s *Service) ProcessCriticalEmailJobAt(ctx context.Context, args ports.CriticalEmailJobArgs, enqueuedAt time.Time) error {
	if s.store == nil || s.globalExec == nil || s.globalRead == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	now := s.now()
	if !now.Before(args.ExpiresAt) {
		s.metrics.RecordEmail(ctx, public.StreamCriticalAuth, ports.MetricCategoryCritical, ports.DeliveryOutcomeExpired)
		telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: skipReasonExpired})
		return nil
	}

	sealed, err := s.openSealedEmail(args.Envelope, args.TemplateID, args.DedupKey)
	if err != nil {
		return err
	}
	normEmail := domain.NormalizeEmail(sealed.ToEmail)
	if normEmail == "" {
		return nil
	}
	rcptHMAC, rcptMasked := s.RecipientHMAC(normEmail), domain.MaskEmail(normEmail)
	locale := s.localeMatcher.Normalize(args.Locale)
	if suppressed, suppErr := s.handleCriticalBounceSuppression(ctx, rcptHMAC, rcptMasked, args.TemplateID, locale, now); suppErr != nil {
		return suppErr
	} else if suppressed {
		return nil
	}
	rendered, err := s.decodeAndRenderEmail(locale, args.TemplateID, sealed.PayloadJSON, "")
	if err != nil {
		return err
	}
	if s.provider == nil {
		return apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "email provider is not configured")
	}
	if enqueuedAt.IsZero() {
		enqueuedAt = args.EnqueuedAt
	}
	return s.sendWithRetrySafeDedup(ctx, sendExecutionSpec{
		dedupKey:   args.DedupKey,
		deliveryID: public.NewDeliveryID(),
		now:        now,
		enqueuedAt: enqueuedAt,
		outbound: notifspi.OutboundEmail{
			From:           s.streamSender(public.StreamCriticalAuth),
			To:             normEmail,
			Subject:        rendered.Subject,
			TextBody:       rendered.TextBody,
			HTMLBody:       rendered.HTMLBody,
			IdempotencyKey: args.DedupKey,
			UnsubscribeURL: "",
		},
		record: public.DeliveryRecord{
			Stream:          public.StreamCriticalAuth,
			RecipientHMAC:   rcptHMAC,
			RecipientMasked: rcptMasked,
			TemplateID:      args.TemplateID,
			TemplateMeta:    map[string]string{metaLocale: locale},
		},
	})
}

// ProcessDefaultEmailJob executes a default email job using args.EnqueuedAt for E2E latency.
func (s *Service) ProcessDefaultEmailJob(ctx context.Context, args ports.DefaultEmailJobArgs) error {
	return s.ProcessDefaultEmailJobAt(ctx, args, args.EnqueuedAt)
}

// ProcessDefaultEmailJobAt executes a notifications_default delivery enforcing suppressions,
// open channel preferences, RFC 8058 unsubscribe headers, and atomic dedup + cooldown with failure rollback.
func (s *Service) ProcessDefaultEmailJobAt(ctx context.Context, args ports.DefaultEmailJobArgs, enqueuedAt time.Time) error {
	if s.store == nil || s.globalExec == nil || s.globalRead == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification persistence is not configured")
	}
	sealed, err := s.openSealedEmail(args.Envelope, args.TemplateID, args.DedupKey)
	if err != nil {
		return err
	}
	normEmail := domain.NormalizeEmail(sealed.ToEmail)
	if normEmail == "" {
		return nil
	}
	now := s.now()
	rcptHMAC := s.RecipientHMAC(normEmail)
	rcptMasked := domain.MaskEmail(normEmail)
	locale := s.localeMatcher.Normalize(args.Locale)
	mandatory := args.Mandatory || s.categories.IsMandatory(args.Category)
	stream := defaultStreamForEmail(mandatory)

	outbound, shouldSend, err := s.prepareDefaultOutbound(ctx, args, normEmail, sealed.PayloadJSON, rcptHMAC, rcptMasked, stream, locale, mandatory, now)
	if err != nil || !shouldSend {
		return err
	}
	if enqueuedAt.IsZero() {
		enqueuedAt = args.EnqueuedAt
	}

	return s.sendWithRetrySafeDedup(ctx, sendExecutionSpec{
		dedupKey:           args.DedupKey,
		cooldownKey:        strings.TrimSpace(args.CooldownKey),
		cooldownTTLSeconds: args.CooldownTTLSeconds,
		deliveryID:         public.NewDeliveryID(),
		now:                now,
		enqueuedAt:         enqueuedAt,
		outbound:           outbound,
		record: public.DeliveryRecord{
			Stream:          stream,
			RecipientHMAC:   rcptHMAC,
			RecipientMasked: rcptMasked,
			TemplateID:      args.TemplateID,
			TemplateMeta:    map[string]string{metaLocale: locale, metaCategory: string(args.Category)},
		},
	})
}

// RecordCriticalDeliveryFailed records a terminal FAILED row in notif_deliveries when a critical job is discarded.
func (s *Service) RecordCriticalDeliveryFailed(ctx context.Context, args ports.CriticalEmailJobArgs, lastErr error) error {
	return s.recordTerminalDeliveryFailure(
		ctx,
		public.StreamCriticalAuth,
		args.Envelope,
		args.DedupKey,
		args.TemplateID,
		s.localeMatcher.Normalize(args.Locale),
		"",
		lastErr,
	)
}

// RecordDefaultDeliveryFailed records a terminal FAILED row in notif_deliveries when a default job is discarded.
func (s *Service) RecordDefaultDeliveryFailed(ctx context.Context, args ports.DefaultEmailJobArgs, lastErr error) error {
	mandatory := args.Mandatory || s.categories.IsMandatory(args.Category)
	return s.recordTerminalDeliveryFailure(
		ctx,
		defaultStreamForEmail(mandatory),
		args.Envelope,
		args.DedupKey,
		args.TemplateID,
		s.localeMatcher.Normalize(args.Locale),
		string(args.Category),
		lastErr,
	)
}

func (s *Service) openSealedEmail(
	env jobs.Sealed[ports.SealedEmailPayload],
	templateID, dedupKey string,
) (ports.SealedEmailPayload, error) {
	if env.IsZero() {
		return ports.SealedEmailPayload{}, jobs.Cancel(apperr.New(apperr.KindInvalidInput, public.CodeDeliveryFailed, "sealed email payload envelope is empty"))
	}
	sealed, err := env.Open(s.keyring, sealAAD(templateID, dedupKey))
	if err != nil {
		if errors.Is(err, kcrypto.ErrInvalidEnvelope) || errors.Is(err, kcrypto.ErrDecryptFailed) {
			return ports.SealedEmailPayload{}, jobs.Cancel(apperr.Wrap(err, apperr.KindInvalidInput, public.CodeDeliveryFailed, "failed to open sealed email payload"))
		}
		return ports.SealedEmailPayload{}, apperr.Wrap(err, apperr.KindInternal, public.CodeDeliveryFailed, "failed to open sealed email payload")
	}
	return sealed, nil
}

func (s *Service) decodeAndRenderEmail(locale, templateID string, payloadJSON []byte, unsubURL string) (notifspi.RenderedTemplate, error) {
	if s.templates == nil {
		return notifspi.RenderedTemplate{}, jobs.Cancel(apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "template engine is not configured"))
	}
	payload, err := s.templates.DecodeEmailPayload(templateID, payloadJSON)
	if err != nil {
		return notifspi.RenderedTemplate{}, jobs.Cancel(apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid email template payload"))
	}
	rendered, err := s.templates.RenderEmail(locale, templateID, payload, s.frontendBaseURL(), unsubURL)
	if err != nil {
		return notifspi.RenderedTemplate{}, jobs.Cancel(apperr.Wrap(err, apperr.KindInvalidInput, public.CodeDeliveryFailed, "failed to render email template"))
	}
	return rendered, nil
}

func (s *Service) prepareDefaultOutbound(
	ctx context.Context,
	args ports.DefaultEmailJobArgs,
	normEmail string,
	payloadJSON []byte,
	rcptHMAC []byte,
	rcptMasked string,
	stream public.Stream,
	locale string,
	mandatory bool,
	now time.Time,
) (notifspi.OutboundEmail, bool, error) {
	if suppressed, err := s.handleDefaultSuppression(ctx, rcptHMAC, rcptMasked, stream, args.TemplateID, locale, args.Category, mandatory, now); err != nil {
		return notifspi.OutboundEmail{}, false, err
	} else if suppressed {
		return notifspi.OutboundEmail{}, false, nil
	}
	if enabled, err := s.isDefaultEmailEnabled(ctx, args.RecipientUserID, args.ScopeTeamID, args.Category, mandatory); err != nil {
		return notifspi.OutboundEmail{}, false, err
	} else if !enabled {
		s.metrics.RecordEmail(ctx, stream, string(args.Category), ports.DeliveryOutcomePreferenceDisabled)
		telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: skipReasonPrefDisabled})
		return notifspi.OutboundEmail{}, false, nil
	}

	unsubURL, err := s.buildDefaultUnsubscribeURL(mandatory, args.RecipientUserID, args.ScopeTeamID, args.Category, normEmail)
	if err != nil {
		return notifspi.OutboundEmail{}, false, err
	}
	rendered, err := s.decodeAndRenderEmail(locale, args.TemplateID, payloadJSON, unsubURL)
	if err != nil {
		return notifspi.OutboundEmail{}, false, err
	}
	if s.provider == nil {
		return notifspi.OutboundEmail{}, false, apperr.New(apperr.KindInternal, public.CodeDeliveryFailed, "email provider is not configured")
	}
	return notifspi.OutboundEmail{
		From:           s.streamSender(stream),
		To:             normEmail,
		Subject:        rendered.Subject,
		TextBody:       rendered.TextBody,
		HTMLBody:       rendered.HTMLBody,
		IdempotencyKey: args.DedupKey,
		UnsubscribeURL: unsubURL,
	}, true, nil
}

func (s *Service) sendWithRetrySafeDedup(ctx context.Context, spec sendExecutionSpec) error {
	category := deliveryMetricCategory(spec.record)
	claimed, err := s.store.ClaimDeliveryDedup(ctx, s.globalExec, spec.dedupKey, spec.deliveryID, spec.now, spec.now.Add(-s.opts.DedupLeaseTTL))
	if err != nil {
		return err
	}
	if !claimed {
		s.metrics.RecordEmail(ctx, spec.record.Stream, category, ports.DeliveryOutcomeDedupDropped)
		telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: skipReasonDedupDropped})
		return nil
	}

	cooldownAcquired, proceed, err := s.acquireCooldownOrReleaseDedup(ctx, spec, category)
	if err != nil || !proceed {
		return err
	}

	sendStart := time.Now()
	msgID, sendErr := s.provider.Send(ctx, spec.outbound)
	s.metrics.RecordProviderSendDuration(ctx, s.providerLabel(), sendErr, time.Since(sendStart))
	if sendErr != nil {
		s.metrics.RecordEmail(ctx, spec.record.Stream, category, ports.DeliveryOutcomeFailed)
		return errors.Join(sendErr, s.rollbackDeliveryClaims(ctx, spec.dedupKey, spec.deliveryID, spec.cooldownKey, cooldownAcquired))
	}

	return s.finalizeSentDelivery(ctx, spec, category, msgID)
}

func (s *Service) acquireCooldownOrReleaseDedup(ctx context.Context, spec sendExecutionSpec, category string) (bool, bool, error) {
	if spec.cooldownKey == "" || spec.cooldownTTLSeconds <= 0 {
		return false, true, nil
	}
	expiresAt := spec.now.Add(time.Duration(spec.cooldownTTLSeconds) * time.Second)
	acquired, err := s.store.AcquireCooldown(ctx, s.globalExec, spec.cooldownKey, expiresAt, spec.now)
	if err != nil {
		relErr := s.rollbackDeliveryClaims(ctx, spec.dedupKey, spec.deliveryID, "", false)
		return false, false, errors.Join(err, relErr)
	}
	if !acquired {
		relErr := s.rollbackDeliveryClaims(ctx, spec.dedupKey, spec.deliveryID, "", false)
		s.metrics.RecordEmail(ctx, spec.record.Stream, category, ports.DeliveryOutcomeCooldownDropped)
		telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: skipReasonCooldownDrop})
		return false, false, relErr
	}
	return true, true, nil
}

func (s *Service) rollbackDeliveryClaims(
	ctx context.Context,
	dedupKey string,
	deliveryID public.DeliveryID,
	cooldownKey string,
	releaseCooldown bool,
) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()

	var errs []error
	if err := s.store.ReleaseDeliveryDedup(rbCtx, s.globalExec, dedupKey, deliveryID); err != nil {
		errs = append(errs, err)
	}
	if releaseCooldown && cooldownKey != "" {
		if err := s.store.DeleteCooldown(rbCtx, s.globalExec, cooldownKey); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) finalizeSentDelivery(ctx context.Context, spec sendExecutionSpec, category, msgID string) error {
	sentAt := s.now()
	if err := s.store.MarkDeliveryDedupSent(ctx, s.globalExec, spec.dedupKey, spec.deliveryID, sentAt); err != nil {
		return err
	}
	rec := spec.record
	rec.CreatedAt = sentAt
	rec.ID = spec.deliveryID
	rec.ProviderMessageID = msgID
	rec.Status = public.DeliverySent
	if err := s.store.InsertDelivery(ctx, s.globalExec, rec); err != nil {
		return err
	}
	s.metrics.RecordEmail(ctx, rec.Stream, category, ports.DeliveryOutcomeSent)
	if !spec.enqueuedAt.IsZero() {
		s.metrics.RecordEmailE2EDuration(ctx, rec.Stream, sentAt.Sub(spec.enqueuedAt))
	}
	return nil
}

func (s *Service) recordTerminalDeliveryFailure(
	ctx context.Context,
	stream public.Stream,
	envelope jobs.Sealed[ports.SealedEmailPayload],
	dedupKey, templateID, locale, category string,
	lastErr error,
) error {
	if s.store == nil || s.globalExec == nil {
		return nil
	}
	var (
		rcptHMAC   []byte
		rcptMasked string
	)
	if sealed, openErr := envelope.Open(s.keyring, sealAAD(templateID, dedupKey)); openErr == nil {
		if normEmail := domain.NormalizeEmail(sealed.ToEmail); normEmail != "" {
			rcptHMAC = s.RecipientHMAC(normEmail)
			rcptMasked = domain.MaskEmail(normEmail)
		}
	} else {
		s.logger.WarnContext(ctx, "notification_email_delivery_discard_unseal_failed",
			slog.String("stream", string(stream)),
			slog.String("template_id", templateID),
		)
	}
	if len(rcptHMAC) == 0 {
		rcptHMAC = s.RecipientHMAC("unsealed:" + strings.TrimSpace(dedupKey))
		rcptMasked = maskedUnsealedRecipient
	}
	errCode := safeDeliveryErrorCode(lastErr)
	meta := map[string]string{metaLocale: locale}
	if category != "" {
		meta[metaCategory] = category
	}
	s.logger.WarnContext(ctx, "notification_email_delivery_discarded",
		slog.String("stream", string(stream)),
		slog.String("template_id", templateID),
		slog.String("error_code", errCode),
	)
	return s.store.InsertDelivery(ctx, s.globalExec, public.DeliveryRecord{
		CreatedAt:       s.now(),
		ID:              public.NewDeliveryID(),
		Stream:          stream,
		RecipientHMAC:   rcptHMAC,
		RecipientMasked: rcptMasked,
		TemplateID:      templateID,
		TemplateMeta:    meta,
		Status:          public.DeliveryFailed,
		ErrorCode:       errCode,
	})
}

func defaultStreamForEmail(mandatory bool) public.Stream {
	if mandatory {
		return public.StreamTransactional
	}
	return public.StreamOperationalDigest
}

func deliveryMetricCategory(rec public.DeliveryRecord) string {
	category := rec.TemplateMeta[metaCategory]
	if category == "" && rec.Stream == public.StreamCriticalAuth {
		return ports.MetricCategoryCritical
	}
	return category
}

func safeDeliveryErrorCode(err error) string {
	if err == nil {
		return errCodeProviderSendFail
	}
	if appErr, ok := errors.AsType[*apperr.Error](err); ok && strings.TrimSpace(appErr.Code) != "" {
		code := strings.TrimSpace(appErr.Code)
		if len(code) > maxErrorCodeLen {
			return code[:maxErrorCodeLen]
		}
		return code
	}
	if jobs.IsCancel(err) {
		return errCodeDeliveryCancelled
	}
	return errCodeProviderSendFail
}
