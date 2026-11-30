// Package public exposes pure Go identity/team types, typed IDs, permissions, CloudEvents, and error codes.
package public

import (
	"uuid"

	"github.com/felinics/memoh/v2/kernel/typeid"
)

type (
	userPrefix struct{}
	teamPrefix struct{}
)

func (userPrefix) Prefix() string { return "usr" }
func (teamPrefix) Prefix() string { return "tm" }

// UserID is a compile-time typed identifier for a customer identity ("usr_<base32>").
type UserID = typeid.ID[userPrefix]

// TeamID is a compile-time typed identifier for a tenant team ("tm_<base32>").
type TeamID = typeid.ID[teamPrefix]

// NewUserID generates a time-ordered UUIDv7-backed UserID.
func NewUserID() UserID {
	return typeid.NewV7[userPrefix]()
}

// ParseUserID decodes a "usr_<base32>" string into a UserID.
func ParseUserID(s string) (UserID, error) {
	return typeid.Parse[userPrefix](s)
}

// UserIDFromUUID wraps a raw stdlib uuid.UUID into a UserID.
func UserIDFromUUID(u uuid.UUID) UserID {
	return typeid.FromUUID[userPrefix](u)
}

// NewTeamID generates a time-ordered UUIDv7-backed TeamID.
func NewTeamID() TeamID {
	return typeid.NewV7[teamPrefix]()
}

// ParseTeamID decodes a "tm_<base32>" string into a TeamID.
func ParseTeamID(s string) (TeamID, error) {
	return typeid.Parse[teamPrefix](s)
}

// TeamIDFromUUID wraps a raw stdlib uuid.UUID into a TeamID.
func TeamIDFromUUID(u uuid.UUID) TeamID {
	return typeid.FromUUID[teamPrefix](u)
}
