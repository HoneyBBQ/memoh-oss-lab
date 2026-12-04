package spi

import (
	"context"
	"time"

	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
)

// DeliveryFeedback carries normalized asynchronous email delivery feedback reported by an external provider webhook.
type DeliveryFeedback struct {
	// Provider identifies the reporting email provider driver.
	Provider string
	// ProviderMessageID is the provider-assigned message identifier matching notif_deliveries.provider_message_id.
	ProviderMessageID string
	// RecipientEmail is the recipient email address reported by the provider for suppression processing.
	RecipientEmail string
	// Status is the normalized delivery lifecycle status to apply to the matching delivery record.
	Status notifpub.DeliveryStatus
	// HardBounce reports whether a bounce event is permanent and requires recipient suppression.
	HardBounce bool
	// ErrorCode carries an optional provider-reported failure or bounce code.
	ErrorCode string
	// OccurredAt is the UTC timestamp when the provider observed the delivery event.
	OccurredAt time.Time
}

// DeliveryFeedbackRecorder ingests normalized asynchronous delivery feedback from external email provider webhooks.
type DeliveryFeedbackRecorder interface {
	// RecordDeliveryFeedback updates delivery lifecycle tracking and suppression state for fb.
	RecordDeliveryFeedback(ctx context.Context, fb DeliveryFeedback) error
}
