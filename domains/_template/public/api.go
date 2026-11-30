// Package public exposes the pure Go contracts, typed IDs, permissions, events, and error codes for the template domain.
package public

import (
	"context"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/typeid"
)

type itemPrefix struct{}

func (itemPrefix) Prefix() string { return "tpl" }

// ItemID is a compile-time typed ID serialized externally as "tpl_<base32>".
type ItemID = typeid.ID[itemPrefix]

// NewItemID generates a new UUIDv7-backed ItemID.
func NewItemID() ItemID {
	return typeid.NewV7[itemPrefix]()
}

// ParseItemID parses a "tpl_<base32>" string into an ItemID.
func ParseItemID(s string) (ItemID, error) {
	return typeid.Parse[itemPrefix](s)
}

// ItemIDFromUUID wraps a raw stdlib uuid.UUID as an ItemID.
func ItemIDFromUUID(u uuid.UUID) ItemID {
	return typeid.FromUUID[itemPrefix](u)
}

// Item represents a team-scoped resource in the template domain.
type Item struct {
	ID        ItemID
	TeamID    uuid.UUID
	Name      string
	CreatedBy uuid.UUID
	CreatedAt time.Time
}

// CreateItemInput carries validated parameters for creating a team-scoped Item.
type CreateItemInput struct {
	TeamID  uuid.UUID
	ActorID uuid.UUID
	Name    string
}

// API is the narrow synchronous capability contract exposed to peer domains.
type API interface {
	CreateItem(ctx context.Context, in CreateItemInput) (Item, error)
	ListItems(ctx context.Context, teamID uuid.UUID, limit int32) ([]Item, error)
}
