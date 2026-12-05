// Package domain contains pure notifications aggregate roots, value objects, and invariants
// with zero SQL, HTTP, or Protobuf dependencies.
package domain

import (
	"maps"
	"strings"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
)

const (
	// MaxPreferencePatches bounds the number of category patches accepted in one UpdatePreferences request.
	MaxPreferencePatches = 32
	maxChannelsPerPatch  = 2
)

// UserPreferences is the aggregate root governing a user's per-scope delivery preferences
// with a strict canonical channel allowlist ("email", "in_app") and team -> global -> category default inheritance.
type UserPreferences struct {
	UserID        uuid.UUID
	ScopeTeamID   *uuid.UUID
	Categories    *notifspi.CategoryRegistry
	GlobalEntries map[public.Category]public.Preference
	ScopeEntries  map[public.Category]public.Preference
}

// PreferencePatchResult separates category upserts from category override resets produced by ApplyPatches.
type PreferencePatchResult struct {
	Upserts []public.Preference
	Resets  []public.Category
}

// NewUserPreferences constructs or rehydrates a UserPreferences aggregate for userID and optional scopeTeamID.
// When scopeTeamID is non-nil, globalPersisted supplies fallback values inherited beneath scopePersisted.
func NewUserPreferences(
	userID uuid.UUID,
	scopeTeamID *uuid.UUID,
	categories *notifspi.CategoryRegistry,
	globalPersisted, scopePersisted []public.Preference,
) (*UserPreferences, error) {
	if userID == uuid.Nil() {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "user_id is required")
	}
	if categories == nil {
		categories = MustDefaultCategoryRegistry()
	}
	normTeam := NormalizeOptionalUUID(scopeTeamID)

	globalMap := indexPreferences(globalPersisted)
	scopeMap := indexPreferences(scopePersisted)
	if normTeam == nil && len(scopeMap) == 0 {
		scopeMap = maps.Clone(globalMap)
	}

	return &UserPreferences{
		UserID:        userID,
		ScopeTeamID:   normTeam,
		Categories:    categories,
		GlobalEntries: globalMap,
		ScopeEntries:  scopeMap,
	}, nil
}

// BuiltinCategorySpecs returns the neutral OSS notification categories registered by default.
func BuiltinCategorySpecs() []notifspi.CategorySpec {
	return []notifspi.CategorySpec{
		{
			Category:            public.CategorySecurity,
			Mandatory:           true,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
		{
			Category:            public.CategoryServiceMandatory,
			Mandatory:           true,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
		{
			Category:            public.CategoryAccount,
			Mandatory:           false,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
		{
			Category:            public.CategoryTeam,
			Mandatory:           false,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
		{
			Category:            public.CategorySystem,
			Mandatory:           false,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
		{
			Category:            public.CategoryOperational,
			Mandatory:           false,
			DefaultEmailEnabled: true,
			DefaultInAppEnabled: true,
		},
	}
}

// NewCategoryRegistry constructs a CategoryRegistry preloaded with neutral OSS categories and optional SPI extensions.
func NewCategoryRegistry(extra ...notifspi.CategorySpec) (*notifspi.CategoryRegistry, error) {
	reg, err := notifspi.NewCategoryRegistry(BuiltinCategorySpecs()...)
	if err != nil {
		return nil, err
	}
	for _, spec := range extra {
		if !public.ValidCategory(public.Category(strings.ToUpper(strings.TrimSpace(string(spec.Category))))) {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid extra notification category format")
		}
		if err := reg.Register(spec); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// MustDefaultCategoryRegistry constructs the built-in OSS CategoryRegistry or panics if misconfigured.
func MustDefaultCategoryRegistry() *notifspi.CategoryRegistry {
	reg, err := NewCategoryRegistry()
	if err != nil {
		panic(err)
	}
	return reg
}

// SupportedPreferenceChannels returns the canonical allowlist of configurable notification channels.
func SupportedPreferenceChannels() []string {
	return public.SupportedChannels()
}

// DefaultChannelsForSpec builds the default canonical channel map for a registered CategorySpec.
func DefaultChannelsForSpec(spec notifspi.CategorySpec) map[string]bool {
	return map[string]bool{
		public.ChannelEmail: spec.DefaultEmailEnabled,
		public.ChannelInApp: spec.DefaultInAppEnabled,
	}
}

// DefaultChannelsForCategory returns the canonical default channel map for category from categories,
// defaulting to all canonical channels enabled when category is unregistered.
func DefaultChannelsForCategory(categories *notifspi.CategoryRegistry, category public.Category) map[string]bool {
	if categories != nil {
		if spec, ok := categories.Lookup(category); ok {
			return DefaultChannelsForSpec(spec)
		}
	}
	return map[string]bool{
		public.ChannelEmail: true,
		public.ChannelInApp: true,
	}
}

// DefaultChannelEnabled returns the default enabled state for (category, channel) from categories,
// defaulting to true when category or channel is unregistered.
func DefaultChannelEnabled(categories *notifspi.CategoryRegistry, category public.Category, channel string) bool {
	if categories == nil {
		return true
	}
	spec, ok := categories.Lookup(category)
	if !ok {
		return true
	}
	switch channel {
	case public.ChannelEmail:
		return spec.DefaultEmailEnabled
	case public.ChannelInApp:
		return spec.DefaultInAppEnabled
	default:
		return true
	}
}

// ResolveEffectiveChannel resolves the effective toggle for channel under team -> global -> category-default
// inheritance. It queries loadEffective first and only invokes loadGlobal when a team-scoped preference row
// omits an explicit toggle for channel.
func ResolveEffectiveChannel(
	categories *notifspi.CategoryRegistry,
	category public.Category,
	channel string,
	scopeTeamID *uuid.UUID,
	loadEffective func(scopeID uuid.UUID) (public.Preference, bool, error),
	loadGlobal func() (public.Preference, bool, error),
) (bool, error) {
	defaultEnabled := DefaultChannelEnabled(categories, category, channel)
	scopeID := ScopeTeamUUID(scopeTeamID)

	pref, found, err := loadEffective(scopeID)
	if err != nil || !found {
		return defaultEnabled, err
	}
	if val, ok := pref.Channels[channel]; ok {
		return val, nil
	}
	if scopeID == uuid.Nil() || pref.ScopeTeamID == nil || loadGlobal == nil {
		return defaultEnabled, nil
	}
	globalPref, globalFound, globalErr := loadGlobal()
	if globalErr != nil || !globalFound {
		return defaultEnabled, globalErr
	}
	if val, ok := globalPref.Channels[channel]; ok {
		return val, nil
	}
	return defaultEnabled, nil
}

// ValidChannelKey reports whether key belongs to the strict canonical channel allowlist ("email", "in_app").
func ValidChannelKey(key string) bool {
	switch key {
	case public.ChannelEmail, public.ChannelInApp:
		return true
	default:
		return false
	}
}

// Effective returns effective preferences across all non-mandatory categories in deterministic sorted order,
// resolving team -> global -> category default inheritance for canonical channels.
func (p *UserPreferences) Effective() []public.Preference {
	specs := p.Categories.List()
	out := make([]public.Preference, 0, len(specs))
	for _, spec := range specs {
		if spec.Mandatory {
			continue
		}
		channels, updatedAt := p.effectiveChannelsForSpec(spec)
		out = append(out, public.Preference{
			UserID:      p.UserID,
			ScopeTeamID: p.ScopeTeamID,
			Category:    spec.Category,
			Channels:    channels,
			UpdatedAt:   updatedAt,
		})
	}
	return out
}

// CategoryMetadata returns catalog metadata for every registered category (including mandatory ones)
// with accurate scope inheritance status and canonical supported channels.
func (p *UserPreferences) CategoryMetadata() []public.PreferenceCategoryMeta {
	specs := p.Categories.List()
	out := make([]public.PreferenceCategoryMeta, 0, len(specs))
	for _, spec := range specs {
		inherited := true
		if !spec.Mandatory {
			if p.ScopeTeamID != nil {
				_, hasScope := p.ScopeEntries[spec.Category]
				inherited = !hasScope
			} else {
				_, hasGlobal := p.GlobalEntries[spec.Category]
				inherited = !hasGlobal
			}
		}
		out = append(out, public.PreferenceCategoryMeta{
			Category:          spec.Category,
			Mandatory:         spec.Mandatory,
			SupportedChannels: SupportedPreferenceChannels(),
			Inherited:         inherited,
			DefaultChannels:   DefaultChannelsForSpec(spec),
		})
	}
	return out
}

// View builds the combined PreferencesView pairing effective configurable items with full category metadata.
func (p *UserPreferences) View() public.PreferencesView {
	return public.PreferencesView{
		Items:      p.Effective(),
		Categories: p.CategoryMetadata(),
	}
}

// ApplyPatches validates and applies canonical channel preference patches or resets while strictly rejecting
// mandatory categories, unknown categories, unknown/fabricated channel keys, and oversized patch inputs.
func (p *UserPreferences) ApplyPatches(patches []public.PreferencePatch, now time.Time) (PreferencePatchResult, error) {
	if len(patches) > MaxPreferencePatches {
		return PreferencePatchResult{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "too many preference patches")
	}
	normalized := make([]public.PreferencePatch, 0, len(patches))
	for _, patch := range patches {
		cleanPatch, err := p.validatePatch(patch)
		if err != nil {
			return PreferencePatchResult{}, err
		}
		normalized = append(normalized, cleanPatch)
	}

	ts := now.UTC()
	var res PreferencePatchResult
	for _, patch := range normalized {
		if patch.ResetToDefault {
			delete(p.ScopeEntries, patch.Category)
			if p.ScopeTeamID == nil {
				delete(p.GlobalEntries, patch.Category)
			}
			res.Resets = append(res.Resets, patch.Category)
			continue
		}
		spec, _ := p.Categories.Lookup(patch.Category)
		merged, _ := p.effectiveChannelsForSpec(spec)
		maps.Copy(merged, patch.Channels)
		pref := public.Preference{
			UserID:      p.UserID,
			ScopeTeamID: p.ScopeTeamID,
			Category:    patch.Category,
			Channels:    merged,
			UpdatedAt:   ts,
		}
		p.ScopeEntries[patch.Category] = pref
		if p.ScopeTeamID == nil {
			p.GlobalEntries[patch.Category] = pref
		}
		res.Upserts = append(res.Upserts, pref)
	}
	return res, nil
}

func (p *UserPreferences) validatePatch(patch public.PreferencePatch) (public.PreferencePatch, error) {
	cat := public.Category(strings.ToUpper(strings.TrimSpace(string(patch.Category))))
	spec, ok := p.Categories.Lookup(cat)
	if !ok {
		return public.PreferencePatch{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unsupported notification preference category")
	}
	if spec.Mandatory {
		return public.PreferencePatch{}, apperr.New(apperr.KindInvalidInput, public.CodeMandatoryCategory, "mandatory notification categories cannot be modified")
	}
	if patch.ResetToDefault {
		if len(patch.Channels) > 0 {
			return public.PreferencePatch{}, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "channels must be empty when reset_to_default is true")
		}
		return public.PreferencePatch{
			Category:       spec.Category,
			ResetToDefault: true,
		}, nil
	}
	cleanChannels, err := validatePatchChannels(patch.Channels)
	if err != nil {
		return public.PreferencePatch{}, err
	}
	return public.PreferencePatch{
		Category: spec.Category,
		Channels: cleanChannels,
	}, nil
}

func (p *UserPreferences) effectiveChannelsForSpec(spec notifspi.CategorySpec) (map[string]bool, time.Time) {
	channels := DefaultChannelsForSpec(spec)
	var updatedAt time.Time
	if globalPref, ok := p.GlobalEntries[spec.Category]; ok {
		copyAllowedChannels(channels, globalPref.Channels)
		updatedAt = globalPref.UpdatedAt
	}
	if scopePref, ok := p.ScopeEntries[spec.Category]; ok {
		copyAllowedChannels(channels, scopePref.Channels)
		updatedAt = scopePref.UpdatedAt
	}
	return channels, updatedAt
}

func validatePatchChannels(raw map[string]bool) (map[string]bool, error) {
	if len(raw) == 0 {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "channels map must not be empty")
	}
	if len(raw) > maxChannelsPerPatch {
		return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "too many notification channels in patch")
	}
	clean := make(map[string]bool, len(raw))
	for rawKey, enabled := range raw {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if !ValidChannelKey(key) {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "unsupported notification channel key")
		}
		if _, dup := clean[key]; dup {
			return nil, apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "duplicate notification channel key")
		}
		clean[key] = enabled
	}
	return clean, nil
}

func copyAllowedChannels(dst, src map[string]bool) {
	for rawKey, enabled := range src {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if ValidChannelKey(key) {
			dst[key] = enabled
		}
	}
}

func indexPreferences(items []public.Preference) map[public.Category]public.Preference {
	out := make(map[public.Category]public.Preference, len(items))
	for _, item := range items {
		cp := item
		cp.Channels = maps.Clone(item.Channels)
		out[item.Category] = cp
	}
	return out
}
