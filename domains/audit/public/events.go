package public

import (
	"time"
	"uuid"
)

// CloudEvents v1.0 source and versioned event type constants for audit exports.
const (
	EventSource            = "memoh.platform.audit"
	EventExportRequestedV1 = "audit.export.requested.v1"
)

// ExportRequestedV1 is the CloudEvents payload emitted when a team requests an async audit export.
type ExportRequestedV1 struct {
	ExportID    uuid.UUID `json:"export_id"`
	TeamID      uuid.UUID `json:"team_id"`
	RequestedBy uuid.UUID `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
}
