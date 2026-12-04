package domain

import (
	"net/mail"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const recipientHMACDomain = "email:"

// SuppressionPolicy encapsulates zero-PII suppression creation and validation rules.
type SuppressionPolicy struct{}

// NormalizeEmail canonicalizes an email address to trimmed lowercase RFC 5322 addr-spec.
func NormalizeEmail(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return ""
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr.Address))
}

// MaskEmail masks an email address for zero-PII audit storage (e.g. "alice@example.com" -> "a***@example.com").
func MaskEmail(rawEmail string) string {
	norm := NormalizeEmail(rawEmail)
	local, domainPart, ok := strings.Cut(norm, "@")
	if !ok || local == "" || domainPart == "" {
		return "***"
	}
	runes := []rune(local)
	return string(runes[0]) + "***@" + domainPart
}

// RecipientHMAC computes the irreversible zero-PII suppression digest HMAC-SHA256(pepper, "email:" + normalizedEmail).
func RecipientHMAC(pepper []byte, rawEmail string) []byte {
	norm := NormalizeEmail(rawEmail)
	return crypto.HMACSHA256(pepper, recipientHMACDomain+norm)
}

// NormalizeOptionalUUID returns nil when id is nil or uuid.Nil().
func NormalizeOptionalUUID(id *uuid.UUID) *uuid.UUID {
	if id == nil || *id == uuid.Nil() {
		return nil
	}
	cp := *id
	return &cp
}

// ScopeTeamUUID converts an optional scope team UUID to its storage sentinel (uuid.Nil() for global scope).
func ScopeTeamUUID(id *uuid.UUID) uuid.UUID {
	if id == nil {
		return uuid.Nil()
	}
	return *id
}

// SanitizeRelativeActionPath ensures optional action_path values are safe relative in-app paths starting with '/'.
func SanitizeRelativeActionPath(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", nil
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.ContainsAny(trimmed, "\\\r\n\t") {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "action_path must be a relative in-app path starting with '/'")
	}
	return trimmed, nil
}

// NewInboxItem validates category, severity, text, and relative action path invariants and constructs a personal InboxItem.
func NewInboxItem(in public.CreateInboxItemInput, canonicalLocale string, now time.Time) (public.InboxItem, error) {
	if in.RecipientUserID == uuid.Nil() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "recipient_user_id is required")
	}
	cat := public.Category(strings.ToUpper(strings.TrimSpace(string(in.Category))))
	if !cat.ValidInboxCategory() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid inbox category")
	}
	sev := public.Severity(strings.ToUpper(strings.TrimSpace(string(in.Severity))))
	if sev == "" {
		sev = public.SeverityInfo
	}
	if !sev.Valid() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid inbox severity")
	}
	title := strings.TrimSpace(in.Title)
	body := strings.TrimSpace(in.Body)
	if title == "" || body == "" {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "inbox title and body are required")
	}
	actionPath, err := SanitizeRelativeActionPath(in.ActionPath)
	if err != nil {
		return public.InboxItem{}, err
	}
	return public.InboxItem{
		ID:              public.NewInboxItemID(),
		RecipientUserID: in.RecipientUserID,
		ScopeTeamID:     NormalizeOptionalUUID(in.ScopeTeamID),
		Category:        cat,
		Severity:        sev,
		Locale:          canonicalLocale,
		Title:           title,
		Body:            body,
		ActionPath:      actionPath,
		CreatedAt:       now.UTC(),
	}, nil
}

// ValidDeliveryStatus reports whether st is a recognized notif_deliveries status.
func ValidDeliveryStatus(st public.DeliveryStatus) bool {
	switch st {
	case public.DeliveryQueued,
		public.DeliverySent,
		public.DeliveryDelivered,
		public.DeliverySuppressed,
		public.DeliveryBounced,
		public.DeliveryComplained,
		public.DeliveryFailed:
		return true
	default:
		return false
	}
}

// ValidSuppressionReason reports whether r is a recognized notif_suppressions reason.
func ValidSuppressionReason(r public.SuppressionReason) bool {
	switch r {
	case public.SuppressionHardBounce, public.SuppressionSpamComplaint, public.SuppressionUnsubscribe:
		return true
	default:
		return false
	}
}

// NormalizeSeverityFilter trims, uppercases, deduplicates, and validates severity filter values.
func NormalizeSeverityFilter(raw []public.Severity) ([]string, error) {
	return normalizeFilterList(raw, func(s public.Severity) (string, error) {
		norm := public.Severity(strings.ToUpper(strings.TrimSpace(string(s))))
		if !norm.Valid() {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid severity filter")
		}
		return string(norm), nil
	})
}

// NormalizeCategoryFilter trims, uppercases, deduplicates, and validates category filter values.
func NormalizeCategoryFilter(raw []public.Category) ([]string, error) {
	return normalizeFilterList(raw, func(c public.Category) (string, error) {
		norm := public.Category(strings.ToUpper(strings.TrimSpace(string(c))))
		if !norm.Valid() {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid category filter")
		}
		return string(norm), nil
	})
}

// NormalizeStreamFilter trims, lowercases, deduplicates, and validates open-set stream filter values.
func NormalizeStreamFilter(raw []public.Stream, legacySingle string) ([]string, error) {
	items := slices.Clone(raw)
	if trimmed := strings.TrimSpace(legacySingle); trimmed != "" {
		items = append(items, public.Stream(trimmed))
	}
	return normalizeFilterList(items, func(s public.Stream) (string, error) {
		norm := public.Stream(strings.ToLower(strings.TrimSpace(string(s))))
		if !norm.Valid() {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid stream filter")
		}
		return string(norm), nil
	})
}

// NormalizeDeliveryStatusFilter trims, uppercases, deduplicates, and validates delivery status filter values.
func NormalizeDeliveryStatusFilter(raw []public.DeliveryStatus, legacySingle string) ([]string, error) {
	items := slices.Clone(raw)
	if trimmed := strings.TrimSpace(legacySingle); trimmed != "" {
		items = append(items, public.DeliveryStatus(trimmed))
	}
	return normalizeFilterList(items, func(st public.DeliveryStatus) (string, error) {
		norm := public.DeliveryStatus(strings.ToUpper(strings.TrimSpace(string(st))))
		if !ValidDeliveryStatus(norm) {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid delivery status filter")
		}
		return string(norm), nil
	})
}

// NormalizeSuppressionReasonFilter trims, uppercases, deduplicates, and validates suppression reason filter values.
func NormalizeSuppressionReasonFilter(raw []public.SuppressionReason) ([]string, error) {
	return normalizeFilterList(raw, func(r public.SuppressionReason) (string, error) {
		norm := public.SuppressionReason(strings.ToUpper(strings.TrimSpace(string(r))))
		if !ValidSuppressionReason(norm) {
			return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid suppression_reason filter")
		}
		return string(norm), nil
	})
}

// NewSuppressionRecord validates email & reason and constructs a hashed zero-PII suppression record.
func (SuppressionPolicy) NewSuppressionRecord(
	rawEmail string,
	reason public.SuppressionReason,
	hmacFn func(normalizedEmail string) []byte,
	now time.Time,
) (public.SuppressionRecord, error) {
	norm := NormalizeEmail(rawEmail)
	if norm == "" {
		return public.SuppressionRecord{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "valid email address is required")
	}
	if !ValidSuppressionReason(reason) {
		return public.SuppressionRecord{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unsupported suppression reason")
	}
	return public.SuppressionRecord{
		RecipientHMAC: hmacFn(norm),
		Reason:        reason,
		CreatedAt:     now.UTC(),
	}, nil
}

func normalizeFilterList[T any](items []T, fn func(T) (string, error)) ([]string, error) {
	if len(items) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		norm, err := fn(item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}
