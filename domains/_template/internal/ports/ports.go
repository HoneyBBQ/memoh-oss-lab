// Package ports defines repository interfaces, internal DTOs, metrics ports, and pure JSON job payloads for the template domain.
package ports

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/_template/public"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

// QueueName and job kind identifiers shared across service, jobs, and transport layers.
const (
	QueueName           = "domain_template"
	SyncItemJobKind     = "template.sync_item"
	SyncItemMaxAttempts = 5
)

var _ jobs.JobArgs = SyncItemJobArgs{}

// SyncItemJobArgs is the pure JSON job payload enqueued atomically inside CreateItem.
// Trace propagation is handled automatically by kernel/jobs metadata; do not add TraceParent fields.
type SyncItemJobArgs struct {
	TeamID uuid.UUID `json:"team_id"`
	ItemID uuid.UUID `json:"item_id"`
}

// ListAdminItemsParams holds normalized filter and keyset cursor parameters for staff-plane item listing.
type ListAdminItemsParams struct {
	TeamID    *uuid.UUID
	QueryLike string
	CursorTS  *time.Time
	CursorID  *uuid.UUID
	Limit     int32
}

// AdminListItemsInput carries raw staff-plane item list filter and pagination parameters.
type AdminListItemsInput struct {
	TeamID    string
	Query     string
	Limit     int32
	PageToken string
	Reason    string
}

// AdminListItemsPage carries one keyset-paginated slice of staff-visible items.
type AdminListItemsPage struct {
	Items         []public.Item
	NextPageToken string
}

// ItemRepo defines the narrow persistence port consumed by item use cases using opaque db tokens.
type ItemRepo interface {
	InsertItem(ctx context.Context, tx db.Tx, item public.Item) (public.Item, error)
	CountItems(ctx context.Context, r db.Reader, teamID uuid.UUID) (int64, error)
	ListItems(ctx context.Context, r db.Reader, teamID uuid.UUID, limit int32) ([]public.Item, error)
	ListAdminItems(ctx context.Context, r db.GlobalReader, params ListAdminItemsParams) ([]public.Item, error)
}

// StateMetricsReader provides read-only aggregate counts for periodic OpenTelemetry state gauges.
type StateMetricsReader interface {
	CountAllItems(ctx context.Context, r db.GlobalReader) (int64, error)
}

// MetricsRecorder records template domain metrics without coupling service packages to OTel SDK types.
type MetricsRecorder interface {
	RecordItemCreated(ctx context.Context)
}

// Kind returns the canonical background job kind identifier.
func (SyncItemJobArgs) Kind() string { return SyncItemJobKind }

// InsertPolicy declares the canonical queue and retry budget for SyncItemJobArgs.
func (SyncItemJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{
		Queue:       QueueName,
		MaxAttempts: SyncItemMaxAttempts,
	}
}
