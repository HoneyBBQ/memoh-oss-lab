package templates

import (
	"bytes"
	"embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"maps"
	"os"
	"path"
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

func (r *Renderer) compileBuiltinAssets(overrideRoot *os.Root, partials []partialSource) error {
	for _, loc := range r.compiledLocales {
		funcs := buildTemplateFuncs(r.catalog, loc)
		emailSet, err := compileEmailSet(overrideRoot, embeddedDist, embeddedDistDir, partials, funcs, loc, AllTemplateIDs())
		if err != nil {
			return err
		}
		maps.Copy(r.byLocale[loc], emailSet)

		inboxSet, err := compileInboxSet(overrideRoot, embeddedDist, embeddedDistDir, funcs, loc, AllInboxTemplateIDs())
		if err != nil {
			return err
		}
		maps.Copy(r.inboxLocale[loc], inboxSet)
	}
	return nil
}

func (r *Renderer) compileTemplatePacks(overrideRoot *os.Root, partials []partialSource, packs []notifspi.TemplatePack) error {
	for _, pack := range packs {
		tplFS := pack.EffectiveTemplatesFS()
		if tplFS == nil || (len(pack.EmailTemplateIDs) == 0 && len(pack.InboxTemplateIDs) == 0) {
			continue
		}
		for _, loc := range r.compiledLocales {
			funcs := buildTemplateFuncs(r.catalog, loc)
			if len(pack.EmailTemplateIDs) > 0 {
				emailSet, err := compileEmailSet(overrideRoot, tplFS, pack.TemplatesDir, partials, funcs, loc, pack.EmailTemplateIDs)
				if err != nil {
					return fmt.Errorf("templates: pack %q: %w", pack.Name, err)
				}
				maps.Copy(r.byLocale[loc], emailSet)
			}
			if len(pack.InboxTemplateIDs) > 0 {
				inboxSet, err := compileInboxSet(overrideRoot, tplFS, pack.TemplatesDir, funcs, loc, pack.InboxTemplateIDs)
				if err != nil {
					return fmt.Errorf("templates: pack %q: %w", pack.Name, err)
				}
				maps.Copy(r.inboxLocale[loc], inboxSet)
			}
		}
	}
	return nil
}

func (r *Renderer) registerTemplates(extra []notifspi.TemplateSpec, packs []notifspi.TemplatePack) error {
	if err := r.registerBuiltinSpecs(); err != nil {
		return err
	}
	for _, spec := range extra {
		if err := r.registry.Register(spec); err != nil {
			return fmt.Errorf("templates: register extra template %q: %w", spec.ID, err)
		}
	}
	return r.registerPackFallbackSpecs(packs)
}

func (r *Renderer) registerPackFallbackSpecs(packs []notifspi.TemplatePack) error {
	for _, pack := range packs {
		tplFS := pack.EffectiveTemplatesFS()
		for _, rawID := range pack.EmailTemplateIDs {
			id := strings.TrimSpace(rawID)
			if _, exists := r.registry.Lookup(id); exists {
				continue
			}
			if err := r.registerDynamicPackEmailSpec(id, tplFS); err != nil {
				return err
			}
		}
		for _, rawID := range pack.InboxTemplateIDs {
			id := strings.TrimSpace(rawID)
			if _, exists := r.registry.Lookup(id); exists {
				continue
			}
			if err := r.registerDynamicPackInboxSpec(id, tplFS); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Renderer) registerDynamicPackEmailSpec(id string, assetFS fs.FS) error {
	r.wrappedEmailIDs[id] = struct{}{}
	return r.registry.Register(notifspi.TemplateSpec{
		ID:         id,
		Channel:    notifspi.TemplateChannelEmail,
		FS:         assetFS,
		DecodeJSON: decodeMapJSON,
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			data, baseURL, unsubURL, err := extractMapEmailData(raw, r.frontendBaseURL)
			if err != nil {
				return notifspi.RenderedTemplate{}, err
			}
			enrichPackEmailData(data, baseURL, unsubURL)
			return r.execute(r.resolveCompiledLocale(locale), id, data)
		},
	})
}

func (r *Renderer) registerDynamicPackInboxSpec(id string, assetFS fs.FS) error {
	return r.registry.Register(notifspi.TemplateSpec{
		ID:         id,
		Channel:    notifspi.TemplateChannelInbox,
		FS:         assetFS,
		DecodeJSON: decodeMapJSON,
		Render: func(locale string, raw any) (notifspi.RenderedTemplate, error) {
			data, err := toTemplateMap(raw)
			if err != nil {
				return notifspi.RenderedTemplate{}, err
			}
			return r.executeInbox(r.resolveCompiledLocale(locale), id, data)
		},
	})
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

func loadMergedCatalog(packs []notifspi.TemplatePack, overrideDir string) (*i18n.Catalog, error) {
	cat, err := i18n.LoadCatalogFS(embeddedLocales, embeddedLocalesDir)
	if err != nil {
		return nil, fmt.Errorf("templates: load embedded locales: %w", err)
	}
	for _, pack := range packs {
		if err := pack.Validate(); err != nil {
			return nil, fmt.Errorf("templates: validate template pack: %w", err)
		}
		if pack.CatalogFS == nil {
			continue
		}
		dir := resolvePackCatalogDir(pack.CatalogFS, pack.CatalogDir)
		packCat, err := i18n.LoadCatalogFS(pack.CatalogFS, dir)
		if err != nil {
			return nil, fmt.Errorf("templates: load catalog for pack %q: %w", pack.Name, err)
		}
		if err := cat.Merge(packCat); err != nil {
			return nil, fmt.Errorf("templates: merge catalog for pack %q: %w", pack.Name, err)
		}
	}
	if trimmed := strings.TrimSpace(overrideDir); trimmed != "" {
		overrideCat, err := i18n.LoadOverrideDir(trimmed)
		if err != nil {
			return nil, fmt.Errorf("templates: load locale_override_dir: %w", err)
		}
		cat.ApplyOverrides(overrideCat)
	}
	return cat, nil
}

func resolvePackCatalogDir(fsys fs.FS, explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return path.Clean(trimmed)
	}
	if info, err := fs.Stat(fsys, embeddedLocalesDir); err == nil && info.IsDir() {
		return embeddedLocalesDir
	}
	return "."
}

func collectPartialSources(overrideRoot *os.Root, packs []notifspi.TemplatePack) ([]partialSource, error) {
	byName := make(map[string]string)
	if err := readPartialsFromFS(embeddedDist, embeddedPartialsDir, byName); err != nil {
		return nil, fmt.Errorf("templates: load embedded partials: %w", err)
	}
	for _, pack := range packs {
		tplFS := pack.EffectiveTemplatesFS()
		if tplFS == nil {
			continue
		}
		for _, candidate := range partialDirCandidates(pack.TemplatesDir) {
			if info, err := fs.Stat(tplFS, candidate); err == nil && info.IsDir() {
				if err := readPartialsFromFS(tplFS, candidate, byName); err != nil {
					return nil, fmt.Errorf("templates: load partials for pack %q: %w", pack.Name, err)
				}
				break
			}
		}
	}
	if overrideRoot != nil {
		if info, err := overrideRoot.Stat("partials"); err == nil && info.IsDir() {
			if err := readPartialsFromFS(overrideRoot.FS(), "partials", byName); err != nil {
				return nil, fmt.Errorf("templates: load override partials: %w", err)
			}
		}
	}
	names := slices.Sorted(maps.Keys(byName))
	out := make([]partialSource, 0, len(names))
	for _, name := range names {
		out = append(out, partialSource{name: name, body: byName[name]})
	}
	return out, nil
}

func partialDirCandidates(templatesDir string) []string {
	if trimmed := strings.TrimSpace(templatesDir); trimmed != "" {
		return []string{path.Join(path.Clean(trimmed), "partials")}
	}
	return []string{"dist/partials", "partials"}
}

func readPartialsFromFS(fsys fs.FS, dir string, dst map[string]string) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tmpl") || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		full := path.Join(dir, entry.Name())
		raw, err := fs.ReadFile(fsys, full)
		if err != nil {
			return err
		}
		dst[entry.Name()] = string(raw)
	}
	return nil
}

func newEmptyRenderer(matcher *i18n.Matcher, cat *i18n.Catalog, opts Options) *Renderer {
	compiled := unionLocales(matcher.SupportedLocales(), cat.Locales())
	byLocale := make(map[string]map[string]compiledEmailSet, len(compiled))
	inboxLocale := make(map[string]map[string]compiledInboxSet, len(compiled))
	for _, loc := range compiled {
		byLocale[loc] = make(map[string]compiledEmailSet)
		inboxLocale[loc] = make(map[string]compiledInboxSet)
	}
	reg, _ := notifspi.NewTemplateRegistry()
	return &Renderer{
		matcher:         matcher,
		catalog:         cat,
		compiledLocales: compiled,
		brand:           resolveBrandOption(opts),
		frontendBaseURL: strings.TrimRight(strings.TrimSpace(opts.FrontendBaseURL), "/"),
		registry:        reg,
		wrappedEmailIDs: make(map[string]struct{}),
		byLocale:        byLocale,
		inboxLocale:     inboxLocale,
	}
}

func unionLocales(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, loc := range list {
			trimmed := strings.TrimSpace(loc)
			if trimmed == "" {
				continue
			}
			if _, ok := seen[trimmed]; !ok {
				seen[trimmed] = struct{}{}
				out = append(out, trimmed)
			}
		}
	}
	slices.Sort(out)
	return out
}

func openOverrideRoot(dir string) (*os.Root, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, nil //nolint:nilnil // Empty override directory means use embedded assets only.
	}
	root, err := os.OpenRoot(trimmed)
	if err != nil {
		return nil, fmt.Errorf("templates: open override_dir: %w", err)
	}
	return root, nil
}

func resolveMatcher(opts Options, cat *i18n.Catalog) (*i18n.Matcher, error) {
	if opts.Matcher != nil {
		return opts.Matcher, nil
	}
	def := strings.TrimSpace(opts.DefaultLocale)
	if def == "" {
		def = i18n.LocaleEnUS
	}
	sup := opts.SupportedLocales
	if len(sup) == 0 {
		sup = cat.Locales()
	}
	if len(sup) == 0 {
		sup = AllLocales()
	}
	return i18n.NewMatcher(i18n.Config{
		DefaultLocale:    def,
		SupportedLocales: sup,
	})
}

func compileEmailSet(
	overrideRoot *os.Root,
	assetFS fs.FS,
	templatesDir string,
	partials []partialSource,
	funcs htmltemplate.FuncMap,
	loc string,
	ids []string,
) (map[string]compiledEmailSet, error) {
	sets := make(map[string]compiledEmailSet, len(ids))
	for _, rawID := range ids {
		tplID := strings.TrimSpace(rawID)
		subjTpl, err := parseTextTemplate(overrideRoot, assetFS, templatesDir, funcs, loc, tplID, "subject")
		if err != nil {
			return nil, err
		}
		htmlTpl, err := parseHTMLTemplate(overrideRoot, assetFS, templatesDir, partials, funcs, loc, tplID, "html")
		if err != nil {
			return nil, err
		}
		txtTpl, err := parseTextTemplate(overrideRoot, assetFS, templatesDir, funcs, loc, tplID, "txt")
		if err != nil {
			return nil, err
		}
		sets[tplID] = compiledEmailSet{subject: subjTpl, html: htmlTpl, text: txtTpl}
	}
	return sets, nil
}

func compileInboxSet(
	overrideRoot *os.Root,
	assetFS fs.FS,
	templatesDir string,
	funcs htmltemplate.FuncMap,
	loc string,
	ids []string,
) (map[string]compiledInboxSet, error) {
	sets := make(map[string]compiledInboxSet, len(ids))
	for _, rawID := range ids {
		tplID := strings.TrimSpace(rawID)
		titleTpl, err := parseTextTemplate(overrideRoot, assetFS, templatesDir, funcs, loc, tplID, "subject")
		if err != nil {
			return nil, err
		}
		bodyTpl, err := parseTextTemplate(overrideRoot, assetFS, templatesDir, funcs, loc, tplID, "txt")
		if err != nil {
			return nil, err
		}
		sets[tplID] = compiledInboxSet{title: titleTpl, body: bodyTpl}
	}
	return sets, nil
}

func parseTextTemplate(
	overrideRoot *os.Root,
	assetFS fs.FS,
	templatesDir string,
	funcs htmltemplate.FuncMap,
	loc, tplID, ext string,
) (*texttemplate.Template, error) {
	raw, err := readTemplateAsset(overrideRoot, assetFS, templatesDir, loc, tplID, ext)
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("%s/%s.%s.tmpl", loc, tplID, ext)
	tpl, err := texttemplate.New(name).Funcs(funcs).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("templates: parse %s: %w", name, err)
	}
	return tpl, nil
}

func parseHTMLTemplate(
	overrideRoot *os.Root,
	assetFS fs.FS,
	templatesDir string,
	partials []partialSource,
	funcs htmltemplate.FuncMap,
	loc, tplID, ext string,
) (*htmltemplate.Template, error) {
	raw, err := readTemplateAsset(overrideRoot, assetFS, templatesDir, loc, tplID, ext)
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("%s/%s.%s.tmpl", loc, tplID, ext)
	root := htmltemplate.New(name).Funcs(funcs).Option("missingkey=error")
	for _, p := range partials {
		if _, parseErr := root.New("partials/" + p.name).Parse(p.body); parseErr != nil {
			return nil, fmt.Errorf("templates: parse partial %s: %w", p.name, parseErr)
		}
	}
	tpl, err := root.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("templates: parse %s: %w", name, err)
	}
	return tpl, nil
}

func readTemplateAsset(overrideRoot *os.Root, assetFS fs.FS, templatesDir, loc, tplID, ext string) ([]byte, error) {
	fileName := fmt.Sprintf("%s.%s.tmpl", tplID, ext)
	locRel := path.Join(loc, fileName)

	if overrideRoot != nil {
		for _, ovPath := range []string{locRel, fileName} {
			raw, err := overrideRoot.ReadFile(ovPath)
			if err == nil {
				return raw, nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("templates: read override %s: %w", ovPath, err)
			}
		}
	}

	for _, candidate := range templateAssetCandidates(templatesDir, locRel, fileName) {
		raw, err := fs.ReadFile(assetFS, candidate)
		if err == nil {
			return raw, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("templates: read %s: %w", candidate, err)
		}
	}
	return nil, fmt.Errorf("templates: asset %s not found: %w", fileName, fs.ErrNotExist)
}

func templateAssetCandidates(templatesDir, locRel, fileName string) []string {
	var out []string
	if trimmed := strings.TrimSpace(templatesDir); trimmed != "" {
		dir := path.Clean(trimmed)
		if dir != "." {
			out = append(out, path.Join(dir, locRel), path.Join(dir, fileName))
		}
	} else {
		out = append(out, path.Join(embeddedDistDir, locRel), path.Join(embeddedDistDir, fileName))
	}
	return append(out, locRel, fileName)
}

func validateRenderedEmail(locale, templateID string, out notifspi.RenderedTemplate) (notifspi.RenderedTemplate, error) {
	subject := SanitizeHeader(out.Subject)
	if subject == "" {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: empty rendered subject (%s, %s)", locale, templateID)
	}
	if len(out.HTMLBody) >= MaxRenderedHTMLBytes {
		return notifspi.RenderedTemplate{}, fmt.Errorf(
			"templates: rendered HTML (%s, %s) size %d exceeds %d byte budget",
			locale, templateID, len(out.HTMLBody), MaxRenderedHTMLBytes,
		)
	}
	out.Subject = subject
	return out, nil
}

func validateRenderedInbox(locale, templateID string, out notifspi.RenderedTemplate) (notifspi.RenderedTemplate, error) {
	title := SanitizeHeader(out.Title)
	if title == "" {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: empty inbox title (%s, %s)", locale, templateID)
	}
	body := strings.TrimSpace(out.TextBody)
	if body == "" {
		return notifspi.RenderedTemplate{}, fmt.Errorf("templates: empty inbox body (%s, %s)", locale, templateID)
	}
	out.Title = title
	out.TextBody = body
	return out, nil
}

func decodeMapJSON(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return map[string]any{}, nil
	}
	return m, nil
}

func extractMapEmailData(raw any, fallbackBaseURL string) (map[string]any, string, string, error) {
	baseURL := fallbackBaseURL
	unsubURL := ""
	payload := raw
	if in, ok := raw.(emailRenderInput); ok {
		payload = in.payload
		if in.frontendBaseURL != "" {
			baseURL = in.frontendBaseURL
		}
		unsubURL = in.unsubscribeURL
	}
	data, err := toTemplateMap(payload)
	if err != nil {
		return nil, "", "", err
	}
	return data, baseURL, unsubURL, nil
}

func toTemplateMap(raw any) (map[string]any, error) {
	if m, ok := raw.(map[string]any); ok {
		cloned := make(map[string]any, len(m))
		maps.Copy(cloned, m)
		return cloned, nil
	}
	buf, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("templates: encode payload %T: %w", raw, err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf, &m); err != nil {
		return nil, fmt.Errorf("templates: convert payload %T to map: %w", raw, err)
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

func enrichPackEmailData(data map[string]any, baseURL, unsubURL string) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if _, hasActionURL := data["ActionURL"]; !hasActionURL {
		if actionPath, ok := data["ActionPath"].(string); ok {
			data["ActionURL"] = buildActionURL(base, actionPath)
		}
	}
	if _, hasUnsub := data[fieldUnsubscribeURL]; !hasUnsub {
		data[fieldUnsubscribeURL] = strings.TrimSpace(unsubURL)
	}
}

func buildActionURL(base, actionPath string) string {
	trimmed := strings.TrimSpace(actionPath)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.ContainsAny(trimmed, "\\\r\n") {
		return ""
	}
	if base == "" {
		return trimmed
	}
	return base + trimmed
}
