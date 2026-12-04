package spi

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"

	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
)

// Supported delivery channels for registered notification templates.
const (
	// TemplateChannelEmail marks a template rendered into outbound multipart emails.
	TemplateChannelEmail TemplateChannel = "EMAIL"
	// TemplateChannelInbox marks a template rendered into localized personal inbox entries.
	TemplateChannelInbox TemplateChannel = "INBOX"
)

var (
	// ErrInvalidTemplate indicates a template specification is missing required metadata or callbacks.
	ErrInvalidTemplate = errors.New("notifications spi: invalid template spec")
	// ErrDuplicateTemplate indicates a template ID has already been registered.
	ErrDuplicateTemplate = errors.New("notifications spi: template already registered")
	// ErrInvalidCategory indicates a notification category specification has an empty name.
	ErrInvalidCategory = errors.New("notifications spi: invalid category spec")
	// ErrDuplicateCategory indicates a notification category has already been registered.
	ErrDuplicateCategory = errors.New("notifications spi: category already registered")
)

// TemplateChannel identifies whether a template targets outbound email or in-app inbox rendering.
type TemplateChannel string

// RenderedTemplate holds localized rendered output for either an email or inbox notification.
type RenderedTemplate struct {
	// Subject is the rendered email subject line (used by email templates).
	Subject string
	// Title is the rendered localized inbox title (used by inbox templates).
	Title string
	// TextBody is the rendered plain-text body.
	TextBody string
	// HTMLBody is the rendered HTML body (optional for inbox templates).
	HTMLBody string
}

// TemplateSpec registers one open-set notification template without sealed unexported interface methods.
type TemplateSpec struct {
	// ID is the stable versioned template identifier (for example auth.otp.v1).
	ID string
	// Channel selects whether this template renders outbound emails or personal inbox entries.
	Channel TemplateChannel
	// DecodeJSON unmarshals persisted JSON payload bytes into the strongly-typed payload passed to Render.
	DecodeJSON func(raw []byte) (any, error)
	// Render produces localized rendered content for locale and a decoded payload.
	Render func(locale string, payload any) (RenderedTemplate, error)
	// FS optionally exposes the embedded template asset filesystem backing this template.
	FS fs.FS
}

// TemplateRegistry is an open-set, concurrency-safe registry of notification templates keyed by ID.
type TemplateRegistry struct {
	mu        sync.RWMutex
	templates map[string]TemplateSpec
}

// CategorySpec declares policy metadata for one notification category.
type CategorySpec struct {
	// Category is the canonical uppercase category identifier.
	Category notifpub.Category
	// Mandatory reports whether recipients are prohibited from opting out of this category.
	Mandatory bool
	// DefaultEmailEnabled reports whether email delivery defaults to enabled without an explicit preference.
	DefaultEmailEnabled bool
	// DefaultInAppEnabled reports whether in-app inbox delivery defaults to enabled without an explicit preference.
	DefaultInAppEnabled bool
}

// CategoryRegistry is an open-set, concurrency-safe registry of notification categories and opt-out policy.
type CategoryRegistry struct {
	mu         sync.RWMutex
	categories map[notifpub.Category]CategorySpec
}

// NewTemplateRegistry constructs a TemplateRegistry and registers any initial specs.
func NewTemplateRegistry(specs ...TemplateSpec) (*TemplateRegistry, error) {
	reg := &TemplateRegistry{templates: make(map[string]TemplateSpec, len(specs))}
	for _, spec := range specs {
		if err := reg.Register(spec); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// Valid reports whether c is a supported TemplateChannel.
func (c TemplateChannel) Valid() bool {
	return c == TemplateChannelEmail || c == TemplateChannelInbox
}

// Register validates and stores spec under its normalized template ID.
func (r *TemplateRegistry) Register(spec TemplateSpec) error {
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		return fmt.Errorf("%w: empty template ID", ErrInvalidTemplate)
	}
	if !spec.Channel.Valid() {
		return fmt.Errorf("%w: unsupported channel %q for %q", ErrInvalidTemplate, spec.Channel, id)
	}
	if spec.DecodeJSON == nil {
		return fmt.Errorf("%w: nil DecodeJSON for %q", ErrInvalidTemplate, id)
	}
	if spec.Render == nil {
		return fmt.Errorf("%w: nil Render for %q", ErrInvalidTemplate, id)
	}
	spec.ID = id

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.templates[id]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateTemplate, id)
	}
	r.templates[id] = spec
	return nil
}

// MustRegister registers spec and panics if registration fails.
func (r *TemplateRegistry) MustRegister(spec TemplateSpec) {
	if err := r.Register(spec); err != nil {
		panic(err)
	}
}

// Lookup retrieves the TemplateSpec registered under id.
func (r *TemplateRegistry) Lookup(id string) (TemplateSpec, bool) {
	if r == nil {
		return TemplateSpec{}, false
	}
	r.mu.RLock()
	spec, ok := r.templates[strings.TrimSpace(id)]
	r.mu.RUnlock()
	return spec, ok
}

// List returns registered templates sorted by ID. If channel is non-empty, only templates matching channel are returned.
func (r *TemplateRegistry) List(channel TemplateChannel) []TemplateSpec {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	var out []TemplateSpec
	for _, spec := range r.templates {
		if channel != "" && spec.Channel != channel {
			continue
		}
		out = append(out, spec)
	}
	r.mu.RUnlock()

	slices.SortFunc(out, func(a, b TemplateSpec) int {
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

// NewCategoryRegistry constructs a CategoryRegistry and registers any initial specs.
func NewCategoryRegistry(specs ...CategorySpec) (*CategoryRegistry, error) {
	reg := &CategoryRegistry{categories: make(map[notifpub.Category]CategorySpec, len(specs))}
	for _, spec := range specs {
		if err := reg.Register(spec); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// Register validates and stores spec under its canonical uppercase category identifier.
func (r *CategoryRegistry) Register(spec CategorySpec) error {
	cat := normalizeCategory(spec.Category)
	if cat == "" {
		return fmt.Errorf("%w: empty category", ErrInvalidCategory)
	}
	spec.Category = cat

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.categories[cat]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateCategory, cat)
	}
	r.categories[cat] = spec
	return nil
}

// MustRegister registers spec and panics if registration fails.
func (r *CategoryRegistry) MustRegister(spec CategorySpec) {
	if err := r.Register(spec); err != nil {
		panic(err)
	}
}

// Lookup retrieves the CategorySpec registered for category.
func (r *CategoryRegistry) Lookup(category notifpub.Category) (CategorySpec, bool) {
	if r == nil {
		return CategorySpec{}, false
	}
	r.mu.RLock()
	spec, ok := r.categories[normalizeCategory(category)]
	r.mu.RUnlock()
	return spec, ok
}

// Valid reports whether category is registered in r.
func (r *CategoryRegistry) Valid(category notifpub.Category) bool {
	_, ok := r.Lookup(category)
	return ok
}

// IsMandatory reports whether category is registered and marked Mandatory.
func (r *CategoryRegistry) IsMandatory(category notifpub.Category) bool {
	spec, ok := r.Lookup(category)
	return ok && spec.Mandatory
}

// List returns all registered CategorySpecs sorted by category identifier.
func (r *CategoryRegistry) List() []CategorySpec {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]CategorySpec, 0, len(r.categories))
	for _, spec := range r.categories {
		out = append(out, spec)
	}
	r.mu.RUnlock()

	slices.SortFunc(out, func(a, b CategorySpec) int {
		return cmp.Compare(a.Category, b.Category)
	})
	return out
}

func normalizeCategory(cat notifpub.Category) notifpub.Category {
	return notifpub.Category(strings.ToUpper(strings.TrimSpace(string(cat))))
}
