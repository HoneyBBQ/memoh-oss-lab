package domain

import (
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

// WaitlistEntry is the aggregate root governing customer admission requests, rejection cooldowns,
// staff decisions, and signup conversion.
type WaitlistEntry struct {
	Record public.WaitlistEntry
}

// RehydrateWaitlistEntry reconstructs a WaitlistEntry aggregate from persistence.
func RehydrateWaitlistEntry(record public.WaitlistEntry) *WaitlistEntry {
	return &WaitlistEntry{Record: record}
}

// SubmitWaitlist creates a new WAITING entry or updates an eligible existing entry while guarding rejection cooldowns
// and never overwriting APPROVED or CONVERTED entries. Returns (entry, changed, err).
func SubmitWaitlist(
	existing *WaitlistEntry,
	id uuid.UUID,
	rawEmail, displayName, useCaseNote, canonicalLocale string,
	now time.Time,
) (*WaitlistEntry, bool, error) {
	email, err := NormalizeIdentityEmail(rawEmail)
	if err != nil {
		return nil, false, err
	}
	ts := now.UTC()
	if existing == nil || existing.Record.ID == uuid.Nil() {
		if id == uuid.Nil() {
			return nil, false, FieldError("entry_id", apperr.ViolationRequired, "waitlist entry id is required")
		}
		return &WaitlistEntry{
			Record: public.WaitlistEntry{
				ID:              id,
				EmailNormalized: email,
				DisplayName:     strings.TrimSpace(displayName),
				UseCaseNote:     strings.TrimSpace(useCaseNote),
				Locale:          canonicalLocale,
				Status:          public.WaitlistWaiting,
				CreatedAt:       ts,
				UpdatedAt:       ts,
			},
		}, true, nil
	}
	switch existing.Record.Status {
	case public.WaitlistApproved, public.WaitlistConverted:
		return existing, false, nil
	case public.WaitlistRejected:
		if existing.Record.PermanentBlock || (existing.Record.CooldownUntil != nil && existing.Record.CooldownUntil.After(ts)) {
			return existing, false, nil
		}
	case public.WaitlistWaiting:
	default:
		return existing, false, nil
	}

	updated := existing.Record
	updated.DisplayName = strings.TrimSpace(displayName)
	updated.UseCaseNote = strings.TrimSpace(useCaseNote)
	if canonicalLocale != "" {
		updated.Locale = canonicalLocale
	}
	updated.Status = public.WaitlistWaiting
	updated.CooldownUntil = nil
	updated.PermanentBlock = false
	updated.DecidedByStaffID = nil
	updated.DecisionReason = ""
	updated.UpdatedAt = ts
	return &WaitlistEntry{Record: updated}, true, nil
}
