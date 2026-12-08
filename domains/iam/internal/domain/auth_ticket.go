package domain

import (
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

const defaultMFAMaxAttempts = 5

// OTPChallenge is the auth ceremony aggregate governing OTP expiry, attempt budget, and single consumption.
type OTPChallenge struct {
	Record OTPChallengeRecord
}

// MFAChallenge is the auth ceremony aggregate governing secondary MFA verification tickets.
type MFAChallenge struct {
	Record MFAChallengeRecord
}

// NewOTPChallenge constructs a new OTP challenge ceremony ticket.
func NewOTPChallenge(
	id uuid.UUID,
	emailNormalized, purpose string,
	codeHMAC []byte,
	maxAttempts int32,
	ttl time.Duration,
	ipMasked, locale string,
	now time.Time,
) (*OTPChallenge, error) {
	v := apperr.NewValidator(public.CodeInvalidInput, "otp challenge parameters are invalid")
	if id == uuid.Nil() {
		v.Add("challenge_id", apperr.ViolationRequired, "challenge_id is required")
	}
	if emailNormalized == "" {
		v.Add("email", apperr.ViolationRequired, "email is required")
	}
	if purpose == "" {
		v.Add("purpose", apperr.ViolationRequired, "purpose is required")
	}
	if len(codeHMAC) == 0 {
		v.Add("code", apperr.ViolationRequired, "verification code hmac is required")
	}
	if maxAttempts <= 0 {
		v.Add("max_attempts", apperr.ViolationMinValue, "max_attempts must be positive")
	}
	if ttl <= 0 {
		v.Add("ttl", apperr.ViolationMinValue, "ttl must be positive")
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	ts := now.UTC()
	return &OTPChallenge{
		Record: OTPChallengeRecord{
			ID:                id,
			EmailNormalized:   emailNormalized,
			Purpose:           purpose,
			CodeHMAC:          codeHMAC,
			MaxAttempts:       maxAttempts,
			ExpiresAt:         ts.Add(ttl),
			RequesterIPMasked: ipMasked,
			Locale:            locale,
			CreatedAt:         ts,
		},
	}, nil
}

// RehydrateOTPChallenge reconstructs an OTPChallenge from persistence.
func RehydrateOTPChallenge(record OTPChallengeRecord) *OTPChallenge {
	return &OTPChallenge{Record: record}
}

// IsUsable reports whether the challenge matches expected purpose (and optional email) and has remaining budget at now.
func (c *OTPChallenge) IsUsable(expectedPurpose, optionalEmail string, now time.Time) bool {
	if c.Record.Purpose != expectedPurpose ||
		c.Record.ConsumedAt != nil ||
		!c.Record.ExpiresAt.After(now.UTC()) ||
		c.Record.Attempts >= c.Record.MaxAttempts {
		return false
	}
	if optionalEmail != "" && c.Record.EmailNormalized != optionalEmail {
		return false
	}
	return true
}

// RecordVerification evaluates whether matched succeeded; on failure it increments attempts, on success it consumes.
func (c *OTPChallenge) RecordVerification(expectedPurpose, optionalEmail string, matched bool, now time.Time) error {
	if !c.IsUsable(expectedPurpose, optionalEmail, now) {
		return OTPInvalid()
	}
	ts := now.UTC()
	if !matched {
		c.Record.Attempts++
		return OTPInvalid()
	}
	c.Record.ConsumedAt = &ts
	return nil
}

// NewMFAChallenge constructs a pending MFA challenge ticket.
func NewMFAChallenge(
	id uuid.UUID,
	userID public.UserID,
	primaryMethod string,
	ttl time.Duration,
	ipMasked, userAgentSummary string,
	now time.Time,
) (*MFAChallenge, error) {
	v := apperr.NewValidator(public.CodeInvalidInput, "mfa challenge parameters are invalid")
	if id == uuid.Nil() {
		v.Add("mfa_ticket", apperr.ViolationRequired, "mfa_ticket is required")
	}
	if userID.IsZero() {
		v.Add("user_id", apperr.ViolationRequired, "user_id is required")
	}
	if primaryMethod == "" {
		v.Add("primary_method", apperr.ViolationRequired, "primary_method is required")
	}
	if ttl <= 0 {
		v.Add("ttl", apperr.ViolationMinValue, "ttl must be positive")
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	ts := now.UTC()
	return &MFAChallenge{
		Record: MFAChallengeRecord{
			ID:               id,
			UserID:           userID,
			PrimaryMethod:    primaryMethod,
			MaxAttempts:      defaultMFAMaxAttempts,
			IPMasked:         ipMasked,
			UserAgentSummary: userAgentSummary,
			CreatedAt:        ts,
			ExpiresAt:        ts.Add(ttl),
		},
	}, nil
}

// RehydrateMFAChallenge reconstructs an MFAChallenge from persistence.
func RehydrateMFAChallenge(record MFAChallengeRecord) *MFAChallenge {
	return &MFAChallenge{Record: record}
}

// ValidateUsable ensures the MFA ticket is unexpired, unconsumed, within attempt limit, and the user still has a strong factor.
func (m *MFAChallenge) ValidateUsable(hasStrongFactor bool, now time.Time) error {
	ts := now.UTC()
	if !hasStrongFactor ||
		m.Record.ConsumedAt != nil ||
		(m.Record.MaxAttempts > 0 && m.Record.Attempts >= m.Record.MaxAttempts) ||
		!m.Record.ExpiresAt.After(ts) {
		return MFAInvalid()
	}
	return nil
}

// ValidateTOTPUsable ensures a TOTP factor was verified before this MFA challenge was created.
func (m *MFAChallenge) ValidateTOTPUsable(factorVerifiedAt *time.Time) error {
	if factorVerifiedAt == nil || factorVerifiedAt.After(m.Record.CreatedAt) {
		return MFAInvalid()
	}
	return nil
}

// RecordVerification increments attempts on mismatch or consumes the ticket on match.
func (m *MFAChallenge) RecordVerification(matched bool, now time.Time) error {
	if !matched {
		m.Record.Attempts++
		return MFAInvalid()
	}
	ts := now.UTC()
	m.Record.ConsumedAt = &ts
	return nil
}

// CheckStepUp requires a recent step-up verification within window at now.
func CheckStepUp(stepUpVerifiedAt *time.Time, window time.Duration, now time.Time) error {
	if RecentAt(stepUpVerifiedAt, now, window) {
		return nil
	}
	return apperr.New(apperr.KindPermissionDenied, public.CodeStepUpRequired, "recent verification is required")
}

// CheckStepUpForAssurance requires a recent step-up verification within window at now and,
// when hasStrongFactor is true, mandates AAL2 assurance so AAL1 password/email step-up
// timestamps from other sessions cannot bypass strong MFA after enrollment.
func CheckStepUpForAssurance(sessionAAL string, stepUpVerifiedAt *time.Time, hasStrongFactor bool, window time.Duration, now time.Time) error {
	if err := CheckStepUp(stepUpVerifiedAt, window, now); err != nil {
		return err
	}
	if hasStrongFactor && sessionAAL != "AAL2" {
		return apperr.New(apperr.KindPermissionDenied, public.CodeStepUpRequired, "strong multi-factor verification is required")
	}
	return nil
}

// CheckEnrollment permits first-factor enrollment within firstFactorWindow when no strong factor exists,
// otherwise requiring recent step-up verification.
func CheckEnrollment(sessionCreatedAt time.Time, stepUpVerifiedAt *time.Time, hasStrongFactor bool, firstFactorWindow, stepUpWindow time.Duration, now time.Time) error {
	if !hasStrongFactor && RecentAt(&sessionCreatedAt, now, firstFactorWindow) {
		return nil
	}
	return CheckStepUp(stepUpVerifiedAt, stepUpWindow, now)
}

// CheckEnrollmentForAssurance permits first-factor enrollment within firstFactorWindow when no strong
// factor exists, otherwise requiring a recent AAL2 step-up verification.
func CheckEnrollmentForAssurance(sessionCreatedAt time.Time, sessionAAL string, stepUpVerifiedAt *time.Time, hasStrongFactor bool, firstFactorWindow, stepUpWindow time.Duration, now time.Time) error {
	if !hasStrongFactor && RecentAt(&sessionCreatedAt, now, firstFactorWindow) {
		return nil
	}
	return CheckStepUpForAssurance(sessionAAL, stepUpVerifiedAt, hasStrongFactor, stepUpWindow, now)
}

// RecentAt reports whether at is non-nil and falls within [now-window, now].
func RecentAt(at *time.Time, now time.Time, window time.Duration) bool {
	return at != nil && window > 0 && !at.After(now) && !at.Before(now.Add(-window))
}
