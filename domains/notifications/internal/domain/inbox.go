package domain

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

const maxActionPathBytes = 2048

// NormalizeOptionalUUID returns nil when id is nil or uuid.Nil(), and otherwise returns a defensive copy.
func NormalizeOptionalUUID(id *uuid.UUID) *uuid.UUID {
	if id == nil || *id == uuid.Nil() {
		return nil
	}
	cp := *id
	return &cp
}

// SanitizeRelativeActionPath ensures optional action_path values are valid UTF-8, bounded,
// control-character-free relative in-app paths starting with '/'.
func SanitizeRelativeActionPath(rawPath string) (string, error) {
	if !utf8.ValidString(rawPath) || strings.IndexFunc(rawPath, unicode.IsControl) >= 0 {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "action_path must be a relative in-app path starting with '/'")
	}
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxActionPathBytes ||
		!strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, "//") ||
		strings.ContainsRune(trimmed, '\\') {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "action_path must be a relative in-app path starting with '/'")
	}
	return trimmed, nil
}

// NewInboxItem validates category, explicit severity, text, and relative action path invariants
// and constructs a personal InboxItem.
func NewInboxItem(in public.CreateInboxItemInput, canonicalLocale string, now time.Time) (public.InboxItem, error) {
	if in.RecipientUserID == uuid.Nil() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "recipient_user_id is required")
	}
	cat := public.Category(strings.ToUpper(strings.TrimSpace(string(in.Category))))
	if !cat.Valid() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid inbox category")
	}
	sev := public.Severity(strings.ToUpper(strings.TrimSpace(string(in.Severity))))
	if !sev.Valid() {
		return public.InboxItem{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "valid inbox severity is required")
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

// NormalizeReadStateFilter validates and normalizes a personal inbox read-state filter,
// defaulting an empty value to ReadStateAll.
func NormalizeReadStateFilter(raw public.ReadStateFilter) (public.ReadStateFilter, error) {
	norm := public.ReadStateFilter(strings.ToUpper(strings.TrimSpace(string(raw))))
	if norm == "" {
		return public.ReadStateAll, nil
	}
	if !norm.Valid() {
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid read_state filter")
	}
	return norm, nil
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
