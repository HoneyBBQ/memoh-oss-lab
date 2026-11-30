// Package consumer implements idempotent CloudEvents inbox handlers for the template domain.
package consumer

import (
	"context"

	"github.com/felinics/memoh/v2/domains/_template/internal/service"
	"github.com/felinics/memoh/v2/kernel/events"
)

// ConsumerName uniquely identifies this domain consumer in event_inbox.
const ConsumerName = "template.lifecycle_consumer"

// Consumer processes upstream platform lifecycle events idempotently.
type Consumer struct {
	svc *service.Service
}

// New constructs a domain event Consumer.
func New(svc *service.Service) *Consumer {
	return &Consumer{svc: svc}
}

// Handle processes a delivered CloudEvents envelope via the domain service's idempotent inbox.
func (c *Consumer) Handle(ctx context.Context, evt events.Envelope) error {
	return c.svc.HandleInboxEvent(ctx, ConsumerName, evt)
}
