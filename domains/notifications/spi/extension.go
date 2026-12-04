package spi

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/felinics/memoh/v2/kernel/authctx"
)

// ErrInvalidTemplatePack indicates a TemplatePack lacks a valid Name, template/catalog filesystem, or non-empty template identifiers.
var ErrInvalidTemplatePack = errors.New("notifications spi: invalid template pack")

// TemplatePack packages embedded template assets and/or localized JSON i18n catalogs contributed by an extension.
// Packs may supply compiled locale-agnostic templates via TemplatesFS/TemplatesDir (reusing OSS shared partials),
// legacy per-locale templates via FS, localized JSON message bundles via CatalogFS/CatalogDir, or both.
type TemplatePack struct {
	// Name uniquely identifies the template pack for diagnostics and merge deduplication.
	Name string
	// FS contains embedded template files (retained for backward compatibility when TemplatesFS is nil).
	FS fs.FS
	// TemplatesFS contains compiled template files (dist/*.tmpl) reusing OSS shared partials.
	TemplatesFS fs.FS
	// TemplatesDir optionally selects a subdirectory within TemplatesFS or FS (defaults to "dist" or ".").
	TemplatesDir string
	// CatalogFS optionally supplies localized "<bcp47>.json" message bundles merged via i18n.Catalog.Merge.
	CatalogFS fs.FS
	// CatalogDir optionally selects a subdirectory within CatalogFS (defaults to "locales" or ".").
	CatalogDir string
	// EmailTemplateIDs lists versioned email template identifiers included in TemplatesFS or FS.
	EmailTemplateIDs []string
	// InboxTemplateIDs lists versioned inbox template identifiers included in TemplatesFS or FS.
	InboxTemplateIDs []string
}

// Extension aggregates optional service-provider hooks injected into the notifications module
// by a composition root or external edition.
type Extension struct {
	// TemplatePacks supplies additional embedded template and i18n catalog asset bundles.
	TemplatePacks []TemplatePack
	// Templates registers open-set programmatic TemplateSpecs in the notifications TemplateRegistry.
	Templates []TemplateSpec
	// ExtraCategories registers additional notification categories and preference defaults.
	ExtraCategories []CategorySpec
	// Brand optionally supplies edition-level email brand defaults (logo, tagline, legal notice, address, and links)
	// applied beneath explicit operator Config.Brand overrides.
	Brand *BrandConfig
	// EmailProvider optionally overrides the constructed outbound email provider directly.
	EmailProvider EmailProvider
	// EmailProviderFactories registers additional outbound email provider drivers by lowercase name.
	EmailProviderFactories map[string]EmailProviderFactory
	// StaffAuditor optionally overrides the default stateless admin auditor with durable audit persistence.
	StaffAuditor authctx.AdminAuditor
}

// EffectiveTemplatesFS returns TemplatesFS when non-nil, falling back to the legacy FS field.
func (p TemplatePack) EffectiveTemplatesFS() fs.FS {
	if p.TemplatesFS != nil {
		return p.TemplatesFS
	}
	return p.FS
}

// Validate checks that p has a non-empty Name, at least one filesystem (TemplatesFS, FS, or CatalogFS),
// a template filesystem whenever EmailTemplateIDs or InboxTemplateIDs are declared, and no blank template IDs.
func (p TemplatePack) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("%w: empty pack name", ErrInvalidTemplatePack)
	}
	tplFS := p.EffectiveTemplatesFS()
	if tplFS == nil && p.CatalogFS == nil {
		return fmt.Errorf("%w: nil template and catalog FS for pack %q", ErrInvalidTemplatePack, p.Name)
	}
	if (len(p.EmailTemplateIDs) > 0 || len(p.InboxTemplateIDs) > 0) && tplFS == nil {
		return fmt.Errorf("%w: templates declared without TemplatesFS or FS in pack %q", ErrInvalidTemplatePack, p.Name)
	}
	for _, id := range p.EmailTemplateIDs {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("%w: empty email template ID in pack %q", ErrInvalidTemplatePack, p.Name)
		}
	}
	for _, id := range p.InboxTemplateIDs {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("%w: empty inbox template ID in pack %q", ErrInvalidTemplatePack, p.Name)
		}
	}
	return nil
}

// MergeExtensions combines multiple notifications extensions in registration order.
// Slice fields are concatenated, Brand configs are overlaid sequentially (later non-empty fields win),
// EmailProviderFactories maps are merged (later non-nil entry wins on same key),
// and the last non-nil EmailProvider and StaffAuditor win.
func MergeExtensions(exts ...Extension) Extension {
	var out Extension
	for _, ext := range exts {
		out.TemplatePacks = append(out.TemplatePacks, ext.TemplatePacks...)
		out.Templates = append(out.Templates, ext.Templates...)
		out.ExtraCategories = append(out.ExtraCategories, ext.ExtraCategories...)
		if ext.Brand != nil {
			if out.Brand == nil {
				cp := ext.Brand.Clone()
				out.Brand = &cp
			} else {
				merged := out.Brand.Merge(*ext.Brand)
				out.Brand = &merged
			}
		}
		if ext.EmailProvider != nil {
			out.EmailProvider = ext.EmailProvider
		}
		if len(ext.EmailProviderFactories) > 0 {
			if out.EmailProviderFactories == nil {
				out.EmailProviderFactories = make(map[string]EmailProviderFactory, len(ext.EmailProviderFactories))
			}
			for driver, factory := range ext.EmailProviderFactories {
				if key := normalizeDriverName(driver); key != "" && factory != nil {
					out.EmailProviderFactories[key] = factory
				}
			}
		}
		if ext.StaffAuditor != nil {
			out.StaffAuditor = ext.StaffAuditor
		}
	}
	return out
}
