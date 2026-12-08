// Package public exposes pure Go identity/team types, typed IDs, permissions, CloudEvents, and error codes.
package public

import (
	"strings"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/typeid"
)

type (
	userPrefix  struct{}
	teamPrefix  struct{}
	staffPrefix struct{}

	// UserID is a compile-time typed identifier for a customer identity ("usr_<base32>").
	UserID = typeid.ID[userPrefix]

	// TeamID is a compile-time typed identifier for a tenant team ("tm_<base32>").
	TeamID = typeid.ID[teamPrefix]

	// StaffID is a compile-time typed identifier for a staff operator ("stf_<base32>").
	StaffID = typeid.ID[staffPrefix]
)

func (userPrefix) Prefix() string  { return "usr" }
func (teamPrefix) Prefix() string  { return "tm" }
func (staffPrefix) Prefix() string { return "stf" }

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

// ParseUserUUID parses either a canonical "usr_<base32>" UserID or a bare non-nil RFC 4122 UUID,
// rejecting empty values, nil UUIDs, and mismatched TypeID prefixes (such as "tm_" or "stf_").
func ParseUserUUID(s string) (uuid.UUID, error) {
	return parseTypedOrUUID[userPrefix](s, "user_id")
}

// FormatUserID formats u as a canonical "usr_<base32>" wire identifier, returning "" for uuid.Nil().
func FormatUserID(u uuid.UUID) string {
	return UserIDFromUUID(u).String()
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

// ParseTeamUUID parses either a canonical "tm_<base32>" TeamID or a bare non-nil RFC 4122 UUID,
// rejecting empty values, nil UUIDs, and mismatched TypeID prefixes (such as "usr_" or "stf_").
func ParseTeamUUID(s string) (uuid.UUID, error) {
	return parseTypedOrUUID[teamPrefix](s, "team_id")
}

// FormatTeamID formats u as a canonical "tm_<base32>" wire identifier, returning "" for uuid.Nil().
func FormatTeamID(u uuid.UUID) string {
	return TeamIDFromUUID(u).String()
}

// NewStaffID generates a time-ordered UUIDv7-backed StaffID.
func NewStaffID() StaffID {
	return typeid.NewV7[staffPrefix]()
}

// ParseStaffID decodes a "stf_<base32>" string into a StaffID.
func ParseStaffID(s string) (StaffID, error) {
	return typeid.Parse[staffPrefix](s)
}

// StaffIDFromUUID wraps a raw stdlib uuid.UUID into a StaffID.
func StaffIDFromUUID(u uuid.UUID) StaffID {
	return typeid.FromUUID[staffPrefix](u)
}

// ParseStaffUUID parses either a canonical "stf_<base32>" StaffID or a bare non-nil RFC 4122 UUID,
// rejecting empty values, nil UUIDs, and mismatched TypeID prefixes (such as "tm_" or "usr_").
func ParseStaffUUID(s string) (uuid.UUID, error) {
	return parseTypedOrUUID[staffPrefix](s, "staff_id")
}

// FormatStaffID formats u as a canonical "stf_<base32>" wire identifier, returning "" for uuid.Nil().
func FormatStaffID(u uuid.UUID) string {
	return StaffIDFromUUID(u).String()
}

func parseTypedOrUUID[P typeid.Prefix](raw, field string) (uuid.UUID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return uuid.Nil(), apperr.FieldError(CodeInvalidInput, "valid "+field+" is required", field, apperr.ViolationRequired, field+" is required")
	}
	if strings.ContainsRune(trimmed, '_') {
		id, err := typeid.Parse[P](trimmed)
		if err != nil {
			return uuid.Nil(), apperr.WrapFieldError(err, CodeInvalidInput, "valid "+field+" is required", field, apperr.ViolationInvalidFormat, "must be a valid "+field)
		}
		if id.IsZero() {
			return uuid.Nil(), apperr.FieldError(CodeInvalidInput, "valid "+field+" is required", field, apperr.ViolationInvalidFormat, field+" must not be zero")
		}
		return id.UUID(), nil
	}
	u, err := uuid.Parse(trimmed)
	if err != nil {
		return uuid.Nil(), apperr.WrapFieldError(err, CodeInvalidInput, "valid "+field+" is required", field, apperr.ViolationInvalidFormat, "must be a valid "+field)
	}
	if u == uuid.Nil() {
		return uuid.Nil(), apperr.FieldError(CodeInvalidInput, "valid "+field+" is required", field, apperr.ViolationInvalidFormat, field+" must not be zero")
	}
	return u, nil
}
