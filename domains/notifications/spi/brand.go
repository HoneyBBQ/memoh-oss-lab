package spi

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"slices"
	"strings"
)

const (
	// DefaultBrandAppName is the neutral OSS default application name injected into notification templates.
	DefaultBrandAppName = "Memoh"

	defaultLogoWidth  = 40
	defaultLogoHeight = 35
)

// ErrInvalidBrandConfig indicates a BrandConfig contains malformed URLs, negative dimensions, or CRLF characters.
var ErrInvalidBrandConfig = errors.New("notifications spi: invalid brand config")

// BrandLink describes an optional helper navigation link rendered above the email brand footer divider.
type BrandLink struct {
	// LabelKey is an optional i18n catalog key resolved for the recipient locale before falling back to Label.
	LabelKey string `json:"label_key,omitzero" doc:"Optional i18n catalog key for the link label"`
	// Label is the static display label used when LabelKey is empty or absent from the active catalog.
	Label string `json:"label,omitzero" doc:"Display label for the footer link"`
	// URL is the absolute http:// or https:// destination URL for the footer link.
	URL string `json:"url" doc:"Destination URL for the footer link"`
}

// BrandConfig configures parameterized email branding injected into shared email partials and footers.
type BrandConfig struct {
	// AppName is the display name shown in headings, subjects, and the email footer (defaults to DefaultBrandAppName).
	AppName string `json:"app_name,omitzero" doc:"Brand application display name injected into notification templates"`
	// LogoURL is an optional absolute http:// or https:// image URL rendered beside the brand name in the footer.
	LogoURL string `json:"logo_url,omitzero" doc:"Optional brand logo image URL rendered in the email footer"`
	// LogoWidth is the explicit HTML width attribute in pixels for LogoURL (defaults to 40 when LogoURL is set).
	LogoWidth int `json:"logo_width,omitzero" doc:"Optional brand logo width in pixels"`
	// LogoHeight is the explicit HTML height attribute in pixels for LogoURL (defaults to 35 when LogoURL is set).
	LogoHeight int `json:"logo_height,omitzero" doc:"Optional brand logo height in pixels"`
	// AppURL is an optional primary product website URL linked from the brand tagline.
	AppURL string `json:"app_url,omitzero" doc:"Optional primary brand website URL"`
	// AppDomain is an optional short display host for AppURL (derived from AppURL host when empty).
	AppDomain string `json:"app_domain,omitzero" doc:"Optional short display domain shown for AppURL"`
	// Tagline is an optional static fallback tagline shown beside the brand mark in the email footer.
	Tagline string `json:"tagline,omitzero" doc:"Optional static brand tagline rendered in the email footer"`
	// TaglineKey is an optional i18n catalog key for localized brand tagline rendering (overrides Tagline when present).
	TaglineKey string `json:"tagline_key,omitzero" doc:"Optional i18n catalog key for a localized brand tagline"`
	// LegalNotice is an optional copyright or legal notice line rendered at the bottom of the email footer.
	LegalNotice string `json:"legal_notice,omitzero" doc:"Optional legal or copyright notice line in the email footer"`
	// AddressLine is an optional physical mailing address line rendered below LegalNotice.
	AddressLine string `json:"address_line,omitzero" doc:"Optional mailing address line rendered in the email footer"`
	// FooterLinks lists optional helper links rendered above the email footer divider.
	FooterLinks []BrandLink `json:"footer_links,omitzero" doc:"Optional helper links rendered above the email footer divider"`
	// SupportEmail is an optional contact email address injected into templates and footers.
	SupportEmail string `json:"support_email,omitzero" doc:"Optional contact email address injected into notification templates"`
}

// DefaultBrandConfig returns the neutral OSS BrandConfig with DefaultBrandAppName and no external assets or legal text.
func DefaultBrandConfig() BrandConfig {
	return BrandConfig{
		AppName: DefaultBrandAppName,
	}
}

// Clone returns a deep copy of b with FooterLinks independently allocated.
func (b BrandConfig) Clone() BrandConfig {
	cp := b
	cp.FooterLinks = slices.Clone(b.FooterLinks)
	return cp
}

// Merge overlays non-empty fields from override onto a copy of b and returns the combined BrandConfig.
func (b BrandConfig) Merge(override BrandConfig) BrandConfig {
	out := b.Clone()
	mergeBrandTextFields(&out, override)
	mergeBrandDimensionAndLinks(&out, override)
	return out
}

// Normalize fills derived defaults (AppName, AppDomain, LogoWidth, LogoHeight) on a copy of b.
func (b BrandConfig) Normalize() BrandConfig {
	out := b.Clone()
	out.AppName = strings.TrimSpace(out.AppName)
	if out.AppName == "" {
		out.AppName = DefaultBrandAppName
	}
	out.LogoURL = strings.TrimSpace(out.LogoURL)
	out.AppURL = strings.TrimSpace(out.AppURL)
	out.AppDomain = strings.TrimSpace(out.AppDomain)
	if out.AppDomain == "" && out.AppURL != "" {
		if parsed, err := url.Parse(out.AppURL); err == nil && parsed.Host != "" {
			out.AppDomain = parsed.Host
		}
	}
	if out.LogoURL != "" {
		if out.LogoWidth <= 0 {
			out.LogoWidth = defaultLogoWidth
		}
		if out.LogoHeight <= 0 {
			out.LogoHeight = defaultLogoHeight
		}
	}
	out.Tagline = strings.TrimSpace(out.Tagline)
	out.TaglineKey = strings.TrimSpace(out.TaglineKey)
	out.LegalNotice = strings.TrimSpace(out.LegalNotice)
	out.AddressLine = strings.TrimSpace(out.AddressLine)
	out.SupportEmail = strings.TrimSpace(out.SupportEmail)
	return out
}

// Validate checks that URLs, dimensions, email addresses, and single-line header fields in b are well-formed.
func (b BrandConfig) Validate() error {
	var errs []error
	appendBrandFieldErrors(b, &errs)
	appendBrandLinkErrors(b.FooterLinks, &errs)
	return errors.Join(errs...)
}

func mergeBrandTextFields(out *BrandConfig, override BrandConfig) {
	if v := strings.TrimSpace(override.AppName); v != "" {
		out.AppName = v
	}
	if v := strings.TrimSpace(override.LogoURL); v != "" {
		out.LogoURL = v
	}
	if v := strings.TrimSpace(override.AppURL); v != "" {
		out.AppURL = v
	}
	if v := strings.TrimSpace(override.AppDomain); v != "" {
		out.AppDomain = v
	}
	if v := strings.TrimSpace(override.Tagline); v != "" {
		out.Tagline = v
	}
	if v := strings.TrimSpace(override.TaglineKey); v != "" {
		out.TaglineKey = v
	}
	if v := strings.TrimSpace(override.LegalNotice); v != "" {
		out.LegalNotice = v
	}
	if v := strings.TrimSpace(override.AddressLine); v != "" {
		out.AddressLine = v
	}
	if v := strings.TrimSpace(override.SupportEmail); v != "" {
		out.SupportEmail = v
	}
}

func mergeBrandDimensionAndLinks(out *BrandConfig, override BrandConfig) {
	if override.LogoWidth > 0 {
		out.LogoWidth = override.LogoWidth
	}
	if override.LogoHeight > 0 {
		out.LogoHeight = override.LogoHeight
	}
	if len(override.FooterLinks) > 0 {
		out.FooterLinks = slices.Clone(override.FooterLinks)
	}
}

func appendBrandFieldErrors(b BrandConfig, errs *[]error) {
	for name, val := range map[string]string{
		"app_name":     b.AppName,
		"app_domain":   b.AppDomain,
		"tagline_key":  b.TaglineKey,
		"legal_notice": b.LegalNotice,
		"address_line": b.AddressLine,
	} {
		if strings.ContainsAny(val, "\r\n") {
			*errs = append(*errs, fmt.Errorf("%w: %s must not contain CRLF", ErrInvalidBrandConfig, name))
		}
	}
	if b.LogoWidth < 0 || b.LogoHeight < 0 {
		*errs = append(*errs, fmt.Errorf("%w: logo_width and logo_height must be non-negative", ErrInvalidBrandConfig))
	}
	if err := validateOptionalBrandURL("logo_url", b.LogoURL); err != nil {
		*errs = append(*errs, err)
	}
	if err := validateOptionalBrandURL("app_url", b.AppURL); err != nil {
		*errs = append(*errs, err)
	}
	if email := strings.TrimSpace(b.SupportEmail); email != "" {
		if strings.ContainsAny(email, "\r\n") {
			*errs = append(*errs, fmt.Errorf("%w: support_email must not contain CRLF", ErrInvalidBrandConfig))
		} else if _, err := mail.ParseAddress(email); err != nil {
			*errs = append(*errs, fmt.Errorf("%w: invalid support_email %q: %w", ErrInvalidBrandConfig, email, err))
		}
	}
}

func appendBrandLinkErrors(links []BrandLink, errs *[]error) {
	for i, link := range links {
		if strings.TrimSpace(link.Label) == "" && strings.TrimSpace(link.LabelKey) == "" {
			*errs = append(*errs, fmt.Errorf("%w: footer_links[%d] requires label or label_key", ErrInvalidBrandConfig, i))
		}
		if strings.ContainsAny(link.Label, "\r\n") || strings.ContainsAny(link.LabelKey, "\r\n") {
			*errs = append(*errs, fmt.Errorf("%w: footer_links[%d] label must not contain CRLF", ErrInvalidBrandConfig, i))
		}
		if err := validateRequiredBrandURL(fmt.Sprintf("footer_links[%d].url", i), link.URL); err != nil {
			*errs = append(*errs, err)
		}
	}
}

func validateOptionalBrandURL(field, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return validateRequiredBrandURL(field, raw)
}

func validateRequiredBrandURL(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return fmt.Errorf("%w: %s must be a valid http:// or https:// URL", ErrInvalidBrandConfig, field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%w: %s %q must be a valid http:// or https:// URL", ErrInvalidBrandConfig, field, raw)
	}
	return nil
}
