package domain

import (
	"maps"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

// Supported staff announcement lifecycle filter states.
const (
	LifecycleActive    = "ACTIVE"
	LifecycleScheduled = "SCHEDULED"
	LifecycleExpired   = "EXPIRED"
	LifecycleDisabled  = "DISABLED"
)

// Announcement is the aggregate root governing site-wide banners, time-window validity,
// default-locale completeness, and deterministic locale resolution.
type Announcement struct {
	Record public.Announcement
}

type validatedAnnouncementContent struct {
	Severity   public.Severity
	Locales    map[string]public.LocalizedText
	ActionPath string
	StartsAt   time.Time
	EndsAt     time.Time
}

// NewAnnouncement validates all banner invariants (actor, severity, canonical locales,
// default-locale completeness, audit reason, time window, and relative action path).
func NewAnnouncement(
	in public.CreateAnnouncementInput,
	validateLocale func(string) (string, error),
	defaultLocale string,
	now time.Time,
) (*Announcement, error) {
	if in.StaffActorID == uuid.Nil() {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "staff actor ID is required")
	}
	spec, err := validateAnnouncementContent(
		in.Severity,
		in.Locales,
		in.ActionPath,
		in.StartsAt,
		in.EndsAt,
		validateLocale,
		defaultLocale,
	)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.AuditReason) == "" {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "reason is required for staff announcements")
	}
	return &Announcement{
		Record: public.Announcement{
			ID:               public.NewAnnouncementID(),
			Severity:         spec.Severity,
			Locales:          spec.Locales,
			ActionPath:       spec.ActionPath,
			StartsAt:         spec.StartsAt,
			EndsAt:           spec.EndsAt,
			Enabled:          true,
			CreatedByStaffID: in.StaffActorID,
			CreatedAt:        now.UTC(),
		},
	}, nil
}

// ValidateAnnouncementUpdate validates update invariants (ID, severity, canonical locales,
// default-locale completeness, time window, and relative action path) for an existing banner.
func ValidateAnnouncementUpdate(
	in public.UpdateAnnouncementInput,
	validateLocale func(string) (string, error),
	defaultLocale string,
) (public.Announcement, error) {
	if in.ID.IsZero() {
		return public.Announcement{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "announcement_id is required")
	}
	spec, err := validateAnnouncementContent(
		in.Severity,
		in.Locales,
		in.ActionPath,
		in.StartsAt,
		in.EndsAt,
		validateLocale,
		defaultLocale,
	)
	if err != nil {
		return public.Announcement{}, err
	}
	return public.Announcement{
		ID:         in.ID,
		Severity:   spec.Severity,
		Locales:    spec.Locales,
		ActionPath: spec.ActionPath,
		StartsAt:   spec.StartsAt,
		EndsAt:     spec.EndsAt,
		Enabled:    in.Enabled,
	}, nil
}

// RehydrateAnnouncement reconstructs an Announcement aggregate from persistence.
func RehydrateAnnouncement(record public.Announcement) *Announcement {
	return &Announcement{Record: record}
}

// NormalizeLifecycleState validates an optional announcement lifecycle filter (ACTIVE, SCHEDULED, EXPIRED, DISABLED).
func NormalizeLifecycleState(raw string) (string, error) {
	state := strings.ToUpper(strings.TrimSpace(raw))
	switch state {
	case "", LifecycleActive, LifecycleScheduled, LifecycleExpired, LifecycleDisabled:
		return state, nil
	default:
		return "", apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unsupported announcement lifecycle_state")
	}
}

// MatchesLifecycleState reports whether ann belongs to the normalized lifecycle state at now.
func MatchesLifecycleState(ann public.Announcement, lifecycleState string, now time.Time) bool {
	switch lifecycleState {
	case "":
		return true
	case LifecycleDisabled:
		return !ann.Enabled
	case LifecycleScheduled:
		return ann.Enabled && ann.StartsAt.After(now)
	case LifecycleActive:
		return ann.Enabled && !ann.StartsAt.After(now) && ann.EndsAt.After(now)
	case LifecycleExpired:
		return ann.Enabled && !ann.EndsAt.After(now)
	default:
		return false
	}
}

// ResolveLocale resolves localized Title, Body, and ResolvedLocale using preferredLocale -> defaultLocale -> deterministic sorted fallback.
func (a *Announcement) ResolveLocale(preferredLocale, defaultLocale string) public.Announcement {
	cloned := a.Record
	cloned.Locales = maps.Clone(a.Record.Locales)
	if len(cloned.Locales) == 0 {
		return cloned
	}
	if copyText, ok := cloned.Locales[preferredLocale]; ok {
		cloned.Title = copyText.Title
		cloned.Body = copyText.Body
		cloned.ResolvedLocale = preferredLocale
		return cloned
	}
	if copyText, ok := cloned.Locales[defaultLocale]; ok {
		cloned.Title = copyText.Title
		cloned.Body = copyText.Body
		cloned.ResolvedLocale = defaultLocale
		return cloned
	}
	for _, key := range slices.Sorted(maps.Keys(cloned.Locales)) {
		copyText := cloned.Locales[key]
		cloned.Title = copyText.Title
		cloned.Body = copyText.Body
		cloned.ResolvedLocale = key
		return cloned
	}
	return cloned
}

func validateAnnouncementContent(
	severity public.Severity,
	locales map[string]public.LocalizedText,
	rawActionPath string,
	startsAt, endsAt time.Time,
	validateLocale func(string) (string, error),
	defaultLocale string,
) (validatedAnnouncementContent, error) {
	if !severity.Valid() {
		return validatedAnnouncementContent{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid announcement severity")
	}
	if len(locales) == 0 {
		return validatedAnnouncementContent{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "announcement locales map is required")
	}
	canonicalLocales, err := normalizeAnnouncementLocales(locales, validateLocale, defaultLocale)
	if err != nil {
		return validatedAnnouncementContent{}, err
	}
	if startsAt.IsZero() || endsAt.IsZero() || !endsAt.After(startsAt) {
		return validatedAnnouncementContent{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "ends_at must be after starts_at")
	}
	actionPath, err := SanitizeRelativeActionPath(rawActionPath)
	if err != nil {
		return validatedAnnouncementContent{}, err
	}
	return validatedAnnouncementContent{
		Severity:   severity,
		Locales:    canonicalLocales,
		ActionPath: actionPath,
		StartsAt:   startsAt.UTC(),
		EndsAt:     endsAt.UTC(),
	}, nil
}

func normalizeAnnouncementLocales(
	locales map[string]public.LocalizedText,
	validateLocale func(string) (string, error),
	defaultLocale string,
) (map[string]public.LocalizedText, error) {
	canonicalLocales := make(map[string]public.LocalizedText, len(locales))
	for rawKey, copyText := range locales {
		canonicalKey, err := validateLocale(rawKey)
		if err != nil {
			return nil, err
		}
		if _, dup := canonicalLocales[canonicalKey]; dup {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "duplicate canonical locale in announcement")
		}
		title := strings.TrimSpace(copyText.Title)
		body := strings.TrimSpace(copyText.Body)
		if title == "" || body == "" {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "announcement title and body are required for each locale")
		}
		canonicalLocales[canonicalKey] = public.LocalizedText{
			Title: title,
			Body:  body,
		}
	}
	if _, hasDefault := canonicalLocales[defaultLocale]; !hasDefault {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "announcement must include the platform default_locale")
	}
	return canonicalLocales, nil
}
