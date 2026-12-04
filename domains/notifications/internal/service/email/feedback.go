package email

import (
	"context"
	"strings"

	"github.com/felinics/memoh/v2/domains/notifications/internal/domain"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/db"
)

var _ notifspi.DeliveryFeedbackRecorder = (*Service)(nil)

// RecordDeliveryFeedback records normalized asynchronous email delivery feedback inside
// AdminWriter.WithinGlobalTx (role_admin_rw), updating notif_deliveries status by provider_message_id
// and upserting permanent suppressions for hard bounces and spam complaints.
func (s *Service) RecordDeliveryFeedback(ctx context.Context, fb notifspi.DeliveryFeedback) error {
	if s.store == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification store is not configured")
	}
	writer := s.feedbackWriter()
	if writer == nil {
		return apperr.New(apperr.KindInternal, public.CodeStoreFailed, "notification admin writer is not configured")
	}
	if !isSupportedFeedbackStatus(fb.Status) {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unsupported delivery feedback status")
	}
	providerMsgID := strings.TrimSpace(fb.ProviderMessageID)
	normEmail := domain.NormalizeEmail(fb.RecipientEmail)
	if providerMsgID == "" && normEmail == "" {
		return apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "delivery feedback requires provider_message_id or recipient_email")
	}
	errCode := strings.TrimSpace(fb.ErrorCode)
	if len(errCode) > maxErrorCodeLen {
		errCode = errCode[:maxErrorCodeLen]
	}
	occurredAt := fb.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = s.now()
	}

	return writer.WithinGlobalTx(ctx, nil, func(txCtx context.Context, tx db.GlobalTx) error {
		if providerMsgID != "" {
			if _, err := s.store.UpdateDeliveryStatusByProviderMessageID(txCtx, tx, fb.Status, errCode, providerMsgID); err != nil {
				return err
			}
		}
		reason, suppress := feedbackSuppressionReason(fb)
		if !suppress || normEmail == "" {
			return nil
		}
		return s.store.UpsertSuppression(txCtx, tx, public.SuppressionRecord{
			RecipientHMAC: s.RecipientHMAC(normEmail),
			Reason:        reason,
			CreatedAt:     occurredAt,
		})
	})
}

func (s *Service) feedbackWriter() db.GlobalTransactor {
	if s.adminWriter != nil {
		return s.adminWriter
	}
	return s.globalTx
}

func isSupportedFeedbackStatus(status public.DeliveryStatus) bool {
	switch status {
	case public.DeliveryDelivered, public.DeliveryBounced, public.DeliveryComplained, public.DeliveryFailed:
		return true
	default:
		return false
	}
}

func feedbackSuppressionReason(fb notifspi.DeliveryFeedback) (public.SuppressionReason, bool) {
	switch fb.Status {
	case public.DeliveryBounced:
		if fb.HardBounce {
			return public.SuppressionHardBounce, true
		}
		return "", false
	case public.DeliveryComplained:
		return public.SuppressionSpamComplaint, true
	default:
		return "", false
	}
}
