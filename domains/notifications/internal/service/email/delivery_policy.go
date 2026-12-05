package email

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

const (
	suppressedErrorPrefix        = "suppressed_"
	suppressedHardBounce         = suppressedErrorPrefix + "hard_bounce"
	unsubscribeWebhookPathPrefix = "/webhooks/v1/unsubscribe/"
)

func (s *Service) handleCriticalBounceSuppression(
	ctx context.Context,
	rcptHMAC []byte,
	rcptMasked, templateID, locale string,
	now time.Time,
) (bool, error) {
	sup, exists, err := s.store.GetSuppression(ctx, s.globalRead, rcptHMAC)
	if err != nil {
		return false, err
	}
	if !exists || sup.Reason != public.SuppressionHardBounce {
		return false, nil
	}
	if now.Sub(sup.CreatedAt) >= s.opts.HardBounceProbeEligibility {
		probeCutoff := now.Add(-s.opts.HardBounceProbeInterval)
		allowedProbe, probeErr := s.store.TouchSuppressionProbe(ctx, s.globalExec, rcptHMAC, now, probeCutoff)
		if probeErr != nil {
			return false, probeErr
		}
		s.metrics.RecordSuppressionProbe(ctx, allowedProbe)
		if allowedProbe {
			return false, nil
		}
	}
	s.metrics.RecordEmail(ctx, public.StreamCriticalAuth, ports.MetricCategoryCritical, ports.DeliveryOutcomeSuppressed)
	telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: suppressedHardBounce})
	return true, s.store.InsertDelivery(ctx, s.globalExec, public.DeliveryRecord{
		CreatedAt:       now,
		ID:              public.NewDeliveryID(),
		Stream:          public.StreamCriticalAuth,
		RecipientHMAC:   rcptHMAC,
		RecipientMasked: rcptMasked,
		TemplateID:      templateID,
		TemplateMeta:    map[string]string{metaLocale: locale},
		Status:          public.DeliverySuppressed,
		ErrorCode:       suppressedHardBounce,
	})
}

func (s *Service) handleDefaultSuppression(
	ctx context.Context,
	rcptHMAC []byte,
	rcptMasked string,
	stream public.Stream,
	templateID, locale string,
	category public.Category,
	mandatory bool,
	now time.Time,
) (bool, error) {
	sup, exists, err := s.store.GetSuppression(ctx, s.globalRead, rcptHMAC)
	if err != nil {
		return false, err
	}
	if !exists || (sup.Reason != public.SuppressionHardBounce && mandatory) {
		return false, nil
	}
	reasonCode := suppressedErrorPrefix + strings.ToLower(string(sup.Reason))
	s.metrics.RecordEmail(ctx, stream, string(category), ports.DeliveryOutcomeSuppressed)
	telemetry.SetDiagnosticTags(ctx, map[string]string{diagKeySkipReason: reasonCode})
	return true, s.store.InsertDelivery(ctx, s.globalExec, public.DeliveryRecord{
		CreatedAt:       now,
		ID:              public.NewDeliveryID(),
		Stream:          stream,
		RecipientHMAC:   rcptHMAC,
		RecipientMasked: rcptMasked,
		TemplateID:      templateID,
		TemplateMeta:    map[string]string{metaLocale: locale, metaCategory: string(category)},
		Status:          public.DeliverySuppressed,
		ErrorCode:       reasonCode,
	})
}

func (s *Service) isDefaultEmailEnabled(
	ctx context.Context,
	recipientUserID, scopeTeamID *uuid.UUID,
	category public.Category,
	mandatory bool,
) (bool, error) {
	if mandatory || recipientUserID == nil || *recipientUserID == uuid.Nil() {
		return true, nil
	}

	var (
		enabled bool
		err     error
	)
	switch {
	case s.actorRead != nil:
		err = s.actorRead.WithinActorRead(ctx, *recipientUserID, func(rCtx context.Context, r db.GlobalReader) error {
			var resolveErr error
			enabled, resolveErr = s.resolveEffectiveEmailChannel(rCtx, r, *recipientUserID, scopeTeamID, category)
			return resolveErr
		})
	case s.globalTx != nil:
		err = s.globalTx.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
			return db.WithActorScope(txCtx, tx, *recipientUserID, func(aCtx context.Context) error {
				var resolveErr error
				enabled, resolveErr = s.resolveEffectiveEmailChannel(aCtx, tx, *recipientUserID, scopeTeamID, category)
				return resolveErr
			})
		})
	default:
		return false, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "actor-scoped preference reader is not configured")
	}
	return enabled, err
}

func (s *Service) resolveEffectiveEmailChannel(
	ctx context.Context,
	reader db.GlobalReader,
	userID uuid.UUID,
	scopeTeamID *uuid.UUID,
	category public.Category,
) (bool, error) {
	return domain.ResolveEffectiveChannel(
		s.categories,
		category,
		public.ChannelEmail,
		scopeTeamID,
		func(scopeID uuid.UUID) (public.Preference, bool, error) {
			return s.store.GetEffectivePreference(ctx, reader, userID, scopeID, category)
		},
		func() (public.Preference, bool, error) {
			return s.store.GetPreference(ctx, reader, userID, uuid.Nil(), category)
		},
	)
}

func (s *Service) buildDefaultUnsubscribeURL(
	mandatory bool,
	recipientUserID, scopeTeamID *uuid.UUID,
	category public.Category,
	normEmail string,
) (string, error) {
	if mandatory {
		return "", nil
	}
	tok, err := s.MintUnsubscribeToken(recipientUserID, scopeTeamID, category, normEmail)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(strings.TrimSpace(s.opts.PublicBaseURL), "/") + unsubscribeWebhookPathPrefix + tok, nil
}
