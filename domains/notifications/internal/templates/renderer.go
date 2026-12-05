package templates

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"maps"
	"slices"
	"strings"
	texttemplate "text/template"

	"github.com/felinics/memoh/v2/domains/notifications/internal/ports"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

// MaxRenderedHTMLBytes enforces the baseline < 90 KB anti-clipping budget (well below Gmail's 102 KB cutoff).
const MaxRenderedHTMLBytes = 90 * 1024

const (
	embeddedDistDir     = "dist"
	embeddedPartialsDir = "dist/partials"
	embeddedLocalesDir  = "locales"
)

var (
	//go:embed dist/*.tmpl dist/partials/*.tmpl
	embeddedDist embed.FS

	//go:embed locales/*.json
	embeddedLocales embed.FS

	_ ports.TemplateEngine = (*Renderer)(nil)
)

type compiledEmailSet struct {
	subject *texttemplate.Template
	html    *htmltemplate.Template
	text    *texttemplate.Template
}

type compiledInboxSet struct {
	title *texttemplate.Template
	body  *texttemplate.Template
}

type emailRenderInput struct {
	payload         any
	frontendBaseURL string
	unsubscribeURL  string
}

type partialSource struct {
	name string
	body string
}

// Options configures Renderer locales, brand variables, filesystem overrides, and SPI extensions.
type Options struct {
	SupportedLocales  []string
	DefaultLocale     string
	OverrideDir       string
	LocaleOverrideDir string
	AppName           string
	SupportEmail      string
	Brand             notifspi.BrandConfig
	FrontendBaseURL   string
	Matcher           *i18n.Matcher
	TemplatePacks     []notifspi.TemplatePack
	ExtraTemplates    []notifspi.TemplateSpec
}

// Renderer executes precompiled locale-agnostic email and inbox templates backed by kernel/i18n Catalogs
// and the open TemplateRegistry SPI.
type Renderer struct {
	matcher         *i18n.Matcher
	catalog         *i18n.Catalog
	compiledLocales []string
	brand           notifspi.BrandConfig
	frontendBaseURL string
	registry        *notifspi.TemplateRegistry
	wrappedEmailIDs map[string]struct{}
	byLocale        map[string]map[string]compiledEmailSet
	inboxLocale     map[string]map[string]compiledInboxSet
}

// NewRenderer loads embedded and extension i18n catalogs, compiles locale-agnostic templates with shared partials,
// registers built-in and extension templates, and smoke-renders all built-in templates across loaded locales.
func NewRenderer(opts Options) (*Renderer, error) {
	cat, err := loadMergedCatalog(opts.TemplatePacks, opts.LocaleOverrideDir)
	if err != nil {
		return nil, err
	}
	matcher, err := resolveMatcher(opts, cat)
	if err != nil {
		return nil, err
	}
	overrideRoot, err := openOverrideRoot(opts.OverrideDir)
	if err != nil {
		return nil, err
	}
	if overrideRoot != nil {
		defer func() { _ = overrideRoot.Close() }()
	}

	partials, err := collectPartialSources(overrideRoot, opts.TemplatePacks)
	if err != nil {
		return nil, err
	}

	r := newEmptyRenderer(matcher, cat, opts)
	if err := r.compileBuiltinAssets(overrideRoot, partials); err != nil {
		return nil, err
	}
	if err := r.compileTemplatePacks(overrideRoot, partials, opts.TemplatePacks); err != nil {
		return nil, err
	}
	if err := r.registerTemplates(opts.ExtraTemplates, opts.TemplatePacks); err != nil {
		return nil, err
	}
	if err := r.smokeRenderAll(); err != nil {
		return nil, err
	}
	return r, nil
}

// AllTemplateIDs returns the built-in OSS email template IDs.
func AllTemplateIDs() []string {
	return []string{
		public.TemplateAuthOTPV1,
		public.TemplateAuthEmailChangeV1,
		public.TemplateSecurityAlertV1,
		public.TemplateSecurityBreakGlassV1,
		public.TemplateTeamInvitedV1,
		public.TemplateOperationalNoticeV1,
		public.TemplateWaitlistJoinedV1,
		public.TemplateWaitlistApprovedV1,
	}
}

// AllInboxTemplateIDs returns the built-in OSS write-time localized personal inbox template IDs.
func AllInboxTemplateIDs() []string {
	return []string{
		public.TemplateInboxSecurityAlertV1,
		public.TemplateInboxSystemNoticeV1,
	}
}

// AllLocales returns the built-in 4 canonical BCP 47 locales bundled in OSS message catalogs.
func AllLocales() []string {
	return []string{
		i18n.LocaleEnUS,
		i18n.LocaleZhCN,
		i18n.LocaleZhHK,
		i18n.LocaleJaJP,
	}
}

// Registry returns the backing open-set TemplateRegistry populated with built-in and extension templates.
func (r *Renderer) Registry() *notifspi.TemplateRegistry {
	return r.registry
}

// Catalog returns the merged i18n message catalog backing the renderer.
func (r *Renderer) Catalog() *i18n.Catalog {
	return r.catalog
}

// CompiledLocales returns a sorted defensive copy of all locales compiled in this renderer.
func (r *Renderer) CompiledLocales() []string {
	return slices.Clone(r.compiledLocales)
}

// NormalizeLocale negotiates raw locale tags onto the renderer's configured canonical locales.
func (r *Renderer) NormalizeLocale(locale string) string {
	return r.matcher.Normalize(locale)
}

// DecodeEmailPayload unmarshals persisted JSON payload bytes using the registered email TemplateSpec.
func (r *Renderer) DecodeEmailPayload(templateID string, rawJSON []byte) (any, error) {
	spec, ok := r.registry.Lookup(templateID)
	if !ok || spec.Channel != notifspi.TemplateChannelEmail {
		return nil, fmt.Errorf("templates: unregistered email template %q", templateID)
	}
	payload, err := spec.DecodeJSON(rawJSON)
	if err != nil {
		return nil, fmt.Errorf("templates: decode email payload %q: %w", spec.ID, err)
	}
	return payload, nil
}

// RenderEmail renders any registered email template (built-in or extension) via the open TemplateRegistry.
func (r *Renderer) RenderEmail(
	locale, templateID string,
	payload any,
	frontendBaseURL, unsubscribeURL string,
) (notifspi.RenderedTemplate, error) {
	return r.renderEmailForResolvedLocale(r.NormalizeLocale(locale), templateID, payload, frontendBaseURL, unsubscribeURL)
}

// RenderEmailPreview renders any registered email template allowing direct preview of any compiled catalog locale
// (including zh-HK, ja-JP, or operator-added override locales) regardless of matcher restrictions.
func (r *Renderer) RenderEmailPreview(
	locale, templateID string,
	payload any,
	frontendBaseURL, unsubscribeURL string,
) (notifspi.RenderedTemplate, error) {
	return r.renderEmailForResolvedLocale(r.resolveCompiledLocale(locale), templateID, payload, frontendBaseURL, unsubscribeURL)
}

// RenderInbox renders any registered personal inbox template (built-in or extension) via the open TemplateRegistry.
func (r *Renderer) RenderInbox(locale string, payload public.InboxPayload) (string, notifspi.RenderedTemplate, error) {
	return r.renderInboxForResolvedLocale(r.NormalizeLocale(locale), payload)
}

// RenderInboxPreview renders any registered personal inbox template for any compiled catalog locale.
func (r *Renderer) RenderInboxPreview(locale string, payload public.InboxPayload) (string, notifspi.RenderedTemplate, error) {
	return r.renderInboxForResolvedLocale(r.resolveCompiledLocale(locale), payload)
}

// RenderCompiledEmail executes a precompiled email asset set by locale and template ID with brand defaults merged.
func (r *Renderer) RenderCompiledEmail(locale, templateID string, data map[string]any) (notifspi.RenderedTemplate, error) {
	return r.execute(r.resolveCompiledLocale(locale), templateID, data)
}

// RenderCompiledInbox executes a precompiled inbox asset set by locale and template ID with brand defaults merged.
func (r *Renderer) RenderCompiledInbox(locale, templateID string, data map[string]any) (notifspi.RenderedTemplate, error) {
	return r.executeInbox(r.resolveCompiledLocale(locale), templateID, data)
}

func (r *Renderer) renderEmailForResolvedLocale(
	loc, templateID string,
	payload any,
	frontendBaseURL, unsubscribeURL string,
) (notifspi.RenderedTemplate, error) {
	if payload == nil {
		return notifspi.RenderedTemplate{}, errors.New("templates: nil email payload")
	}
	spec, ok := r.registry.Lookup(templateID)
	if !ok || spec.Channel != notifspi.TemplateChannelEmail {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: unregistered email template %q", templateID)
	}

	input := payload
	if _, wrapped := r.wrappedEmailIDs[spec.ID]; wrapped {
		baseURL := strings.TrimSpace(frontendBaseURL)
		if baseURL == "" {
			baseURL = r.frontendBaseURL
		}
		input = emailRenderInput{
			payload:         payload,
			frontendBaseURL: baseURL,
			unsubscribeURL:  strings.TrimSpace(unsubscribeURL),
		}
	}

	out, err := spec.Render(loc, input)
	if err != nil {
		return notifspi.RenderedTemplate{}, err
	}
	return validateRenderedEmail(loc, spec.ID, out)
}

func (r *Renderer) renderInboxForResolvedLocale(loc string, payload public.InboxPayload) (string, notifspi.RenderedTemplate, error) {
	if payload == nil {
		return "", notifspi.RenderedTemplate{}, errors.New("templates: nil inbox payload")
	}
	spec, ok := r.registry.Lookup(payload.InboxTemplateID())
	if !ok || spec.Channel != notifspi.TemplateChannelInbox {
		return "", notifspi.RenderedTemplate{}, fmt.Errorf("templates: unregistered inbox template %q", payload.InboxTemplateID())
	}

	out, err := spec.Render(loc, payload)
	if err != nil {
		return "", notifspi.RenderedTemplate{}, err
	}
	validated, err := validateRenderedInbox(loc, spec.ID, out)
	if err != nil {
		return "", notifspi.RenderedTemplate{}, err
	}
	return loc, validated, nil
}

func (r *Renderer) resolveCompiledLocale(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		if _, ok := r.byLocale[trimmed]; ok {
			return trimmed
		}
		for loc := range r.byLocale {
			if strings.EqualFold(loc, trimmed) {
				return loc
			}
		}
	}
	return r.NormalizeLocale(raw)
}

func (r *Renderer) withBaseData(locale string, data map[string]any) map[string]any {
	meta := r.catalog.Meta(locale)
	brand := buildBrandView(r.catalog, r.brand, locale)

	merged := make(map[string]any, len(data)+8)
	maps.Copy(merged, data)
	merged["Locale"] = locale
	merged["Dir"] = meta.Dir
	merged["Brand"] = brand
	merged["AppName"] = brand.AppName
	merged["SupportEmail"] = brand.SupportEmail
	if _, hasPreheader := merged["Preheader"]; !hasPreheader {
		merged["Preheader"] = ""
	}
	if _, hasUnsub := merged[fieldUnsubscribeURL]; !hasUnsub {
		merged[fieldUnsubscribeURL] = ""
	}
	return merged
}

func (r *Renderer) execute(locale, templateID string, data map[string]any) (notifspi.RenderedTemplate, error) {
	locMap, ok := r.byLocale[locale]
	if !ok {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: unregistered locale %q", locale)
	}
	pair, ok := locMap[templateID]
	if !ok {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: unregistered template %q for locale %q", templateID, locale)
	}

	merged := r.withBaseData(locale, data)

	var subjBuf bytes.Buffer
	if err := pair.subject.Execute(&subjBuf, merged); err != nil {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: execute subject (%s, %s): %w", locale, templateID, err)
	}
	var htmlBuf bytes.Buffer
	if err := pair.html.Execute(&htmlBuf, merged); err != nil {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: execute HTML (%s, %s): %w", locale, templateID, err)
	}
	var txtBuf bytes.Buffer
	if err := pair.text.Execute(&txtBuf, merged); err != nil {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: execute text (%s, %s): %w", locale, templateID, err)
	}

	return validateRenderedEmail(locale, templateID, notifspi.RenderedTemplate{
		Subject:  subjBuf.String(),
		TextBody: txtBuf.String(),
		HTMLBody: htmlBuf.String(),
	})
}

func (r *Renderer) executeInbox(locale, templateID string, data map[string]any) (notifspi.RenderedTemplate, error) {
	locMap, ok := r.inboxLocale[locale]
	if !ok {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: unregistered locale %q", locale)
	}
	pair, ok := locMap[templateID]
	if !ok {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: unregistered inbox template %q for locale %q", templateID, locale)
	}

	merged := r.withBaseData(locale, data)

	var titleBuf bytes.Buffer
	if err := pair.title.Execute(&titleBuf, merged); err != nil {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: execute inbox title (%s, %s): %w", locale, templateID, err)
	}
	var bodyBuf bytes.Buffer
	if err := pair.body.Execute(&bodyBuf, merged); err != nil {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: execute inbox body (%s, %s): %w", locale, templateID, err)
	}

	return validateRenderedInbox(locale, templateID, notifspi.RenderedTemplate{
		Title:    titleBuf.String(),
		TextBody: bodyBuf.String(),
	})
}
