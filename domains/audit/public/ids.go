// Package public exposes pure Go audit types, typed identifiers, permissions, and narrow capability interfaces.
package public

import (
	"uuid"

	"github.com/felinics/memoh/v2/kernel/typeid"
)

type eventPrefix struct{}

func (eventPrefix) Prefix() string { return "aud" }

// EventID is a compile-time typed identifier for an audit event ("aud_<base32>").
type EventID = typeid.ID[eventPrefix]

// NewEventID generates a time-ordered UUIDv7-backed EventID.
func NewEventID() EventID {
	return typeid.NewV7[eventPrefix]()
}

// ParseEventID decodes a "aud_<base32>" string into an EventID.
func ParseEventID(s string) (EventID, error) {
	return typeid.Parse[eventPrefix](s)
}

// EventIDFromUUID wraps a stdlib uuid.UUID into an EventID.
func EventIDFromUUID(u uuid.UUID) EventID {
	return typeid.FromUUID[eventPrefix](u)
}
