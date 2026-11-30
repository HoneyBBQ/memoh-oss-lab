package service

import (
	"context"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/db"
)

// QueueName is the dedicated River queue for template background jobs.
const QueueName = "domain_template"

// SyncItemJobArgs is the River job payload enqueued atomically inside CreateItem.
type SyncItemJobArgs struct {
	TeamID uuid.UUID `json:"team_id"`
	ItemID uuid.UUID `json:"item_id"`
}

// Kind returns the canonical River job kind identifier.
func (SyncItemJobArgs) Kind() string { return "template.sync_item" }

// Store defines the narrow persistence port consumed by Service using opaque db tokens.
type Store interface {
	InsertItem(ctx context.Context, tx db.Tx, item public.Item) (public.Item, error)
	ListItems(ctx context.Context, r db.Reader, teamID uuid.UUID, limit int32) ([]public.Item, error)
	ListAdminItems(ctx context.Context, r db.GlobalReader, limit int32) ([]public.Item, error)
	RecordInboxEvent(ctx context.Context, tx db.Tx, consumerName string, eventID uuid.UUID) (bool, error)
}
