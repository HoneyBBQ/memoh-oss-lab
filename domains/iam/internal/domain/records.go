package domain

import (
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
)

// OTPChallengeRecord holds pure state for an email OTP ceremony.
// CodeHMAC must never appear in a wire response or log.
type OTPChallengeRecord struct {
	ID                uuid.UUID
	EmailNormalized   string
	Purpose           string
	CodeHMAC          []byte
	Attempts          int32
	MaxAttempts       int32
	ExpiresAt         time.Time
	ConsumedAt        *time.Time
	RequesterIPMasked string
	Locale            string
	CreatedAt         time.Time
}

// MFAChallengeRecord holds pure state for a secondary MFA challenge ticket.
type MFAChallengeRecord struct {
	ID               uuid.UUID
	UserID           public.UserID
	PrimaryMethod    string
	Attempts         int32
	MaxAttempts      int32
	IPMasked         string
	UserAgentSummary string
	CreatedAt        time.Time
	ExpiresAt        time.Time
	ConsumedAt       *time.Time
}

// EmailChangeRecord holds pure state for a two-mailbox email change ceremony.
type EmailChangeRecord struct {
	public.EmailChange
	UserID       public.UserID
	OldEmail     string
	NewEmail     string
	OldCodeHMAC  []byte
	NewCodeHMAC  []byte
	CancelDigest []byte
	Status       string
	Attempts     int32
	MaxAttempts  int32
	CreatedAt    time.Time
}

// DeviceAuthorizationRecord holds pure state for an RFC 8628 CLI device grant.
type DeviceAuthorizationRecord struct {
	ID               uuid.UUID
	DeviceCodeSHA256 []byte
	UserCode         string
	ClientName       string
	Status           string
	Scopes           []string
	ScopedTeamID     *public.TeamID
	ApprovedBy       *uuid.UUID
	Interval         int32
	LastPolledAt     *time.Time
	ExpiresAt        time.Time
}
