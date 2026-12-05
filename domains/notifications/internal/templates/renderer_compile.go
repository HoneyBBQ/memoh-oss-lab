package templates

import (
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

	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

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
