package public

import (
	"time"
	"uuid"
)

// CloudEvents v1.0 source and versioned event type constants for the template domain.
const (
	EventSource        = "memoh.domain.template"
	EventItemCreatedV1 = "template.item.created.v1"
)

// ItemCreatedV1 is the thin CloudEvents payload emitted when an Item is created.
type ItemCreatedV1 struct {
	ItemID    uuid.UUID `json:"item_id"`
	TeamID    uuid.UUID `json:"team_id"`
	Name      string    `json:"name"`
	CreatedBy uuid.UUID `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}
