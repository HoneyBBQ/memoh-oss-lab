// Package public exposes pure Go contracts, typed template payloads, typed IDs, permissions,
// and error codes for the notifications domain.
package public

import (
	"uuid"

	"github.com/felinics/memoh/v2/kernel/typeid"
)

type (
	deliveryPrefix     struct{}
	inboxItemPrefix    struct{}
	announcementPrefix struct{}

	// DeliveryID identifies an outbound notification delivery record ("ntfd_<base32>").
	DeliveryID = typeid.ID[deliveryPrefix]

	// InboxItemID identifies a personal in-app inbox item ("ntfi_<base32>").
	InboxItemID = typeid.ID[inboxItemPrefix]

	// AnnouncementID identifies a site-wide banner announcement ("ntfa_<base32>").
	AnnouncementID = typeid.ID[announcementPrefix]
)

func (deliveryPrefix) Prefix() string     { return "ntfd" }
func (inboxItemPrefix) Prefix() string    { return "ntfi" }
func (announcementPrefix) Prefix() string { return "ntfa" }

// NewDeliveryID generates a new UUIDv7-backed DeliveryID.
func NewDeliveryID() DeliveryID { return typeid.NewV7[deliveryPrefix]() }

// ParseDeliveryID parses a "ntfd_<base32>" string into a DeliveryID.
func ParseDeliveryID(s string) (DeliveryID, error) { return typeid.Parse[deliveryPrefix](s) }

// DeliveryIDFromUUID wraps a stdlib uuid.UUID into a DeliveryID.
func DeliveryIDFromUUID(u uuid.UUID) DeliveryID { return typeid.FromUUID[deliveryPrefix](u) }

// NewInboxItemID generates a new UUIDv7-backed InboxItemID.
func NewInboxItemID() InboxItemID { return typeid.NewV7[inboxItemPrefix]() }

// ParseInboxItemID parses a "ntfi_<base32>" string into an InboxItemID.
func ParseInboxItemID(s string) (InboxItemID, error) { return typeid.Parse[inboxItemPrefix](s) }

// InboxItemIDFromUUID wraps a stdlib uuid.UUID into an InboxItemID.
func InboxItemIDFromUUID(u uuid.UUID) InboxItemID { return typeid.FromUUID[inboxItemPrefix](u) }

// NewAnnouncementID generates a new UUIDv7-backed AnnouncementID.
func NewAnnouncementID() AnnouncementID { return typeid.NewV7[announcementPrefix]() }

// ParseAnnouncementID parses a "ntfa_<base32>" string into an AnnouncementID.
func ParseAnnouncementID(s string) (AnnouncementID, error) {
	return typeid.Parse[announcementPrefix](s)
}

// AnnouncementIDFromUUID wraps a stdlib uuid.UUID into an AnnouncementID.
func AnnouncementIDFromUUID(u uuid.UUID) AnnouncementID {
	return typeid.FromUUID[announcementPrefix](u)
}
