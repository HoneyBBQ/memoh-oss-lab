package i18n

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

const (
	metaKeyName = "_meta"

	// DirLTR is the left-to-right text direction metadata value.
	DirLTR = "ltr"
	// DirRTL is the right-to-left text direction metadata value.
	DirRTL = "rtl"

	pluralFormZero  = "zero"
	pluralFormOne   = "one"
	pluralFormTwo   = "two"
	pluralFormFew   = "few"
	pluralFormMany  = "many"
	pluralFormOther = "other"
)

var validPluralForms = map[string]struct{}{
	pluralFormZero:  {},
	pluralFormOne:   {},
	pluralFormTwo:   {},
	pluralFormFew:   {},
	pluralFormMany:  {},
	pluralFormOther: {},
}

// LocaleMeta describes display metadata declared under the optional "_meta" object in a locale JSON file.
type LocaleMeta struct {
	// Dir is the text direction for the locale ("ltr" or "rtl", defaulting to "ltr").
	Dir string `json:"dir,omitempty"`
	// FontFamily is an optional CSS font stack override for the locale.
	FontFamily string `json:"font_family,omitempty"`
}

// Catalog stores localized JSON message bundles, locale metadata, CLDR plural forms, and placeholder interpolation.
type Catalog struct {
	mu            sync.RWMutex
	defaultLocale string
	locales       map[string]*localeBundle
	matcher       *Matcher
}

type localeBundle struct {
	meta     LocaleMeta
	messages map[string]messageEntry
}

type messageEntry struct {
	isPlural bool
	scalar   string
	plural   map[string]string
}

// NewCatalog returns an empty Catalog configured with LocaleEnUS as its fallback locale.
func NewCatalog() *Catalog {
	return &Catalog{
		defaultLocale: LocaleEnUS,
		locales:       make(map[string]*localeBundle),
	}
}

// LoadCatalogFS loads all "<bcp47>.json" message bundles from dir within fsys.
func LoadCatalogFS(fsys fs.FS, dir string) (*Catalog, error) {
	if fsys == nil {
		return nil, errors.New("i18n: catalog filesystem is nil")
	}
	cleanDir := cleanFSDir(dir)
	entries, err := fs.ReadDir(fsys, cleanDir)
	if err != nil {
		return nil, fmt.Errorf("i18n: read catalog dir %q: %w", cleanDir, err)
	}

	cat := NewCatalog()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if err := loadLocaleEntry(cat, fsys, cleanDir, entry.Name()); err != nil {
			return nil, err
		}
	}
	cat.rebuildMatcherLocked()
	return cat, nil
}

// LoadOverrideDir loads operator locale override JSON files from dir using a path-traversal-safe os.Root.
// If dir contains a "locales" subdirectory and no top-level JSON files, files are loaded from "locales".
func LoadOverrideDir(dir string) (*Catalog, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, errors.New("i18n: override directory path is required")
	}
	root, err := os.OpenRoot(trimmed)
	if err != nil {
		return nil, fmt.Errorf("i18n: open override dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	rootFS := root.FS()
	hasTopJSON, err := dirHasJSONFiles(rootFS, ".")
	if err != nil {
		return nil, fmt.Errorf("i18n: scan override dir: %w", err)
	}
	if hasTopJSON {
		return LoadCatalogFS(rootFS, ".")
	}
	if info, statErr := fs.Stat(rootFS, "locales"); statErr == nil && info.IsDir() {
		return LoadCatalogFS(rootFS, "locales")
	}
	return NewCatalog(), nil
}

// DefaultLocale returns the catalog's fallback canonical locale tag.
func (c *Catalog) DefaultLocale() string {
	if c == nil {
		return LocaleEnUS
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.defaultLocale == "" {
		return LocaleEnUS
	}
	return c.defaultLocale
}

// SetDefaultLocale configures the fallback BCP 47 locale tag used when a key is absent in the requested locale.
func (c *Catalog) SetDefaultLocale(locale string) error {
	trimmed := strings.TrimSpace(locale)
	if trimmed == "" {
		return errors.New("i18n: default locale is required")
	}
	if _, err := language.Parse(trimmed); err != nil {
		return fmt.Errorf("i18n: invalid default locale %q: %w", trimmed, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.defaultLocale = trimmed
	c.rebuildMatcherLocked()
	return nil
}

// Locales returns the sorted canonical BCP 47 locale tags loaded in the catalog.
func (c *Catalog) Locales() []string {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return sortedKeys(c.locales)
}

// Merge combines another catalog pack into c, rejecting any duplicate message key collisions in the same locale.
func (c *Catalog) Merge(other *Catalog) error {
	if other == nil {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	other.mu.RLock()
	defer other.mu.RUnlock()

	if err := checkMergeConflicts(c.locales, other.locales); err != nil {
		return err
	}
	applyBundles(c.locales, other.locales, false)
	c.rebuildMatcherLocked()
	return nil
}

// ApplyOverrides overlays override onto c, overwriting matching keys and adding new locales or keys.
func (c *Catalog) ApplyOverrides(override *Catalog) {
	if c == nil || override == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	override.mu.RLock()
	defer override.mu.RUnlock()

	applyBundles(c.locales, override.locales, true)
	c.rebuildMatcherLocked()
}

// Meta returns display metadata for locale with Dir defaulting to "ltr".
func (c *Catalog) Meta(locale string) LocaleMeta {
	meta := LocaleMeta{Dir: DirLTR}
	if c == nil {
		return meta
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	loc := c.resolveLocaleLocked(locale)
	if bundle, ok := c.locales[loc]; ok {
		if bundle.meta.Dir != "" {
			meta.Dir = bundle.meta.Dir
		}
		meta.FontFamily = bundle.meta.FontFamily
	}
	return meta
}

// Lookup resolves key for locale (falling back to DefaultLocale) and performs single-pass {name} substitution.
func (c *Catalog) Lookup(locale, key string, args map[string]any) (string, bool) {
	if c == nil || key == "" {
		return "", false
	}

	c.mu.RLock()
	entry, resolvedLocale, ok := c.lookupEntryLocked(locale, key)
	c.mu.RUnlock()
	if !ok {
		return "", false
	}

	raw := entry.scalar
	if entry.isPlural {
		count := 0
		if args != nil {
			if n, convOK := anyToInt64(args["count"]); convOK {
				count = int(n)
			}
		}
		raw = selectPluralForm(resolvedLocale, count, entry.plural)
	}
	return substitutePlaceholders(raw, args), true
}

// T translates key for locale using optional alternating key/value pairs or a single map[string]any.
// When key is not found, T returns key verbatim.
func (c *Catalog) T(locale, key string, args ...any) string {
	val, ok := c.Lookup(locale, key, argsToMap(args))
	if !ok {
		return key
	}
	return val
}

// TPlural translates a pluralized key for locale using CLDR cardinal rules for count and optional placeholder args.
// When key is not found, TPlural returns key verbatim.
func (c *Catalog) TPlural(locale, key string, count int, args ...any) string {
	if c == nil || key == "" {
		return key
	}

	c.mu.RLock()
	entry, resolvedLocale, ok := c.lookupEntryLocked(locale, key)
	c.mu.RUnlock()
	if !ok {
		return key
	}

	argMap := withCountArg(argsToMap(args), count)
	raw := entry.scalar
	if entry.isPlural {
		raw = selectPluralForm(resolvedLocale, count, entry.plural)
	}
	return substitutePlaceholders(raw, argMap)
}

// VerifyCompleteness validates that every required locale exists, every key is present and non-empty across all
// locales, plural/scalar shapes match, and named {placeholder} sets are identical across locales.
func (c *Catalog) VerifyCompleteness(requiredLocales ...string) error {
	if c == nil {
		return errors.New("i18n: catalog is nil")
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	var errs []error
	for _, req := range requiredLocales {
		if _, ok := c.findLocaleKeyLocked(req); !ok {
			errs = append(errs, fmt.Errorf("i18n: required locale %q is missing from catalog", req))
		}
	}

	loaded := sortedKeys(c.locales)
	if len(loaded) == 0 {
		errs = append(errs, errors.New("i18n: catalog contains no locales"))
		return errors.Join(errs...)
	}

	allKeys := collectUnionKeys(c.locales)
	for _, key := range allKeys {
		errs = append(errs, verifyKeyAcrossLocales(c.locales, loaded, c.defaultLocale, key)...)
	}
	return errors.Join(errs...)
}

// TemplateFuncs returns template functions bound to locale (with UTC as the default timezone for dates).
func (c *Catalog) TemplateFuncs(locale string) template.FuncMap {
	return c.TemplateFuncsWithTimezone(locale, "UTC")
}

// TemplateFuncsWithTimezone returns template functions bound to locale and default IANA timezone tz.
func (c *Catalog) TemplateFuncsWithTimezone(locale, tz string) template.FuncMap {
	return template.FuncMap{
		"t": func(key string, args ...any) string {
			return c.T(locale, key, args...)
		},
		"tPlural": func(key string, count any, args ...any) string {
			return c.TPlural(locale, key, anyToCountInt(count), args...)
		},
		"localizeMoney": func(minorUnits any, currencyCode string) string {
			return formatMoneyAny(locale, minorUnits, currencyCode)
		},
		"localizeDate": func(value any, overrideTZ ...string) string {
			return formatDateAny(locale, value, pickTimezone(tz, overrideTZ))
		},
		"localizeDateTime": func(value any, overrideTZ ...string) string {
			return formatDateTimeAny(locale, value, pickTimezone(tz, overrideTZ))
		},
		"localizeNumber": func(value any) string {
			return formatNumberAny(locale, value)
		},
	}
}

// TemplateFuncsWithLocale returns unbound template functions that accept locale as their first argument.
func (c *Catalog) TemplateFuncsWithLocale() template.FuncMap {
	return template.FuncMap{
		"t": func(locale, key string, args ...any) string {
			return c.T(locale, key, args...)
		},
		"tPlural": func(locale, key string, count any, args ...any) string {
			return c.TPlural(locale, key, anyToCountInt(count), args...)
		},
		"localizeMoney": formatMoneyAny,
		"localizeDate": func(locale string, value any, tz ...string) string {
			return formatDateAny(locale, value, pickTimezone("UTC", tz))
		},
		"localizeDateTime": func(locale string, value any, tz ...string) string {
			return formatDateTimeAny(locale, value, pickTimezone("UTC", tz))
		},
		"localizeNumber": formatNumberAny,
	}
}

func (c *Catalog) rebuildMatcherLocked() {
	if len(c.locales) == 0 {
		c.matcher = nil
		return
	}

	supported := sortedKeys(c.locales)
	def := supported[0]
	if canonicalDef, ok := c.findLocaleKeyLocked(c.defaultLocale); ok {
		def = canonicalDef
	}
	m, err := NewMatcher(Config{
		DefaultLocale:    def,
		SupportedLocales: supported,
	})
	if err == nil {
		c.matcher = m
	}
}

func (c *Catalog) findLocaleKeyLocked(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	if _, ok := c.locales[trimmed]; ok {
		return trimmed, true
	}
	for k := range c.locales {
		if strings.EqualFold(k, trimmed) {
			return k, true
		}
	}
	return "", false
}

func (c *Catalog) resolveLocaleLocked(raw string) string {
	if exact, ok := c.findLocaleKeyLocked(raw); ok {
		return exact
	}
	if c.matcher != nil {
		if matched, ok := c.matcher.MatchTag(raw); ok {
			return matched
		}
		return c.matcher.DefaultLocale()
	}
	return c.defaultLocale
}

func (c *Catalog) lookupEntryLocked(locale, key string) (messageEntry, string, bool) {
	resolved := c.resolveLocaleLocked(locale)
	if bundle, ok := c.locales[resolved]; ok {
		if entry, exists := bundle.messages[key]; exists {
			return entry, resolved, true
		}
	}
	defKey, hasDef := c.findLocaleKeyLocked(c.defaultLocale)
	if hasDef && defKey != resolved {
		if entry, exists := c.locales[defKey].messages[key]; exists {
			return entry, defKey, true
		}
	}
	return messageEntry{}, "", false
}

func cleanFSDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "."
	}
	return path.Clean(trimmed)
}

func dirHasJSONFiles(fsys fs.FS, dir string) (bool, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			return true, nil
		}
	}
	return false, nil
}

func loadLocaleEntry(cat *Catalog, fsys fs.FS, dir, fileName string) error {
	locale := strings.TrimSuffix(fileName, ".json")
	if _, err := language.Parse(locale); err != nil {
		return fmt.Errorf("i18n: invalid locale filename %q: %w", fileName, err)
	}

	fullPath := fileName
	if dir != "." {
		fullPath = path.Join(dir, fileName)
	}
	raw, err := fs.ReadFile(fsys, fullPath)
	if err != nil {
		return fmt.Errorf("i18n: read locale %q: %w", fullPath, err)
	}

	bundle, err := parseLocaleBundle(raw)
	if err != nil {
		return fmt.Errorf("i18n: parse locale %q: %w", fullPath, err)
	}
	if _, dup := cat.findLocaleKeyLocked(locale); dup {
		return fmt.Errorf("i18n: duplicate locale file for %q", locale)
	}
	cat.locales[locale] = bundle
	return nil
}

func parseLocaleBundle(raw []byte) (*localeBundle, error) {
	var top map[string]jsontext.Value
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, err
	}

	bundle := &localeBundle{
		messages: make(map[string]messageEntry),
	}
	if rawMeta, hasMeta := top[metaKeyName]; hasMeta {
		meta, err := parseLocaleMeta(rawMeta)
		if err != nil {
			return nil, err
		}
		bundle.meta = meta
		delete(top, metaKeyName)
	}
	if err := flattenMessages("", top, bundle.messages); err != nil {
		return nil, err
	}
	return bundle, nil
}

func parseLocaleMeta(raw jsontext.Value) (LocaleMeta, error) {
	var meta LocaleMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return LocaleMeta{}, fmt.Errorf("invalid %s: %w", metaKeyName, err)
	}
	meta.Dir = strings.ToLower(strings.TrimSpace(meta.Dir))
	if meta.Dir != "" && meta.Dir != DirLTR && meta.Dir != DirRTL {
		return LocaleMeta{}, fmt.Errorf("invalid %s.dir %q: expected %q or %q", metaKeyName, meta.Dir, DirLTR, DirRTL)
	}
	meta.FontFamily = strings.TrimSpace(meta.FontFamily)
	return meta, nil
}

func flattenMessages(prefix string, obj map[string]jsontext.Value, out map[string]messageEntry) error {
	for _, k := range sortedKeys(obj) {
		val := obj[k]
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		if err := parseMessageValue(fullKey, val, out); err != nil {
			return err
		}
	}
	return nil
}

func parseMessageValue(fullKey string, raw jsontext.Value, out map[string]messageEntry) error {
	switch raw.Kind() {
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("key %q: %w", fullKey, err)
		}
		if _, dup := out[fullKey]; dup {
			return fmt.Errorf("duplicate message key %q", fullKey)
		}
		out[fullKey] = messageEntry{scalar: s}
		return nil
	case '{':
		return parseObjectMessage(fullKey, raw, out)
	default:
		return fmt.Errorf("key %q: unsupported JSON value kind %q", fullKey, raw.Kind())
	}
}

func parseObjectMessage(fullKey string, raw jsontext.Value, out map[string]messageEntry) error {
	var sub map[string]jsontext.Value
	if err := json.Unmarshal(raw, &sub); err != nil {
		return fmt.Errorf("key %q: %w", fullKey, err)
	}
	if len(sub) == 0 {
		return fmt.Errorf("key %q: empty message object", fullKey)
	}
	if !allKeysArePluralForms(sub) {
		return flattenMessages(fullKey, sub, out)
	}
	return parsePluralEntry(fullKey, sub, out)
}

func parsePluralEntry(fullKey string, sub map[string]jsontext.Value, out map[string]messageEntry) error {
	if _, hasOther := sub[pluralFormOther]; !hasOther {
		return fmt.Errorf("plural key %q must define %q form", fullKey, pluralFormOther)
	}
	forms := make(map[string]string, len(sub))
	for _, formKey := range sortedKeys(sub) {
		rawForm := sub[formKey]
		if rawForm.Kind() != '"' {
			return fmt.Errorf("plural key %q form %q must be a string", fullKey, formKey)
		}
		var text string
		if err := json.Unmarshal(rawForm, &text); err != nil {
			return fmt.Errorf("plural key %q form %q: %w", fullKey, formKey, err)
		}
		forms[formKey] = text
	}
	if _, dup := out[fullKey]; dup {
		return fmt.Errorf("duplicate message key %q", fullKey)
	}
	out[fullKey] = messageEntry{isPlural: true, plural: forms}
	return nil
}

func allKeysArePluralForms(obj map[string]jsontext.Value) bool {
	for k := range obj {
		if _, ok := validPluralForms[k]; !ok {
			return false
		}
	}
	return true
}

func checkMergeConflicts(dst, src map[string]*localeBundle) error {
	for _, loc := range sortedKeys(src) {
		dstBundle, exists := dst[loc]
		if !exists {
			continue
		}
		srcBundle := src[loc]
		if err := checkMetaConflict(loc, dstBundle.meta, srcBundle.meta); err != nil {
			return err
		}
		for _, key := range sortedKeys(srcBundle.messages) {
			if _, dup := dstBundle.messages[key]; dup {
				return fmt.Errorf("i18n: duplicate catalog key %q in locale %q", key, loc)
			}
		}
	}
	return nil
}

func checkMetaConflict(locale string, dst, src LocaleMeta) error {
	if dst.Dir != "" && src.Dir != "" && dst.Dir != src.Dir {
		return fmt.Errorf("i18n: conflicting _meta.dir in locale %q (%q vs %q)", locale, dst.Dir, src.Dir)
	}
	if dst.FontFamily != "" && src.FontFamily != "" && dst.FontFamily != src.FontFamily {
		return fmt.Errorf("i18n: conflicting _meta.font_family in locale %q", locale)
	}
	return nil
}

func applyBundles(dst, src map[string]*localeBundle, overwriteMeta bool) {
	for _, loc := range sortedKeys(src) {
		srcBundle := src[loc]
		dstBundle, exists := dst[loc]
		if !exists {
			dstBundle = &localeBundle{messages: make(map[string]messageEntry, len(srcBundle.messages))}
			dst[loc] = dstBundle
		}
		mergeMeta(&dstBundle.meta, srcBundle.meta, overwriteMeta)
		for k, entry := range srcBundle.messages {
			dstBundle.messages[k] = cloneMessageEntry(entry)
		}
	}
}

func mergeMeta(dst *LocaleMeta, src LocaleMeta, overwrite bool) {
	if src.Dir != "" && (overwrite || dst.Dir == "") {
		dst.Dir = src.Dir
	}
	if src.FontFamily != "" && (overwrite || dst.FontFamily == "") {
		dst.FontFamily = src.FontFamily
	}
}

func cloneMessageEntry(entry messageEntry) messageEntry {
	if !entry.isPlural {
		return entry
	}
	return messageEntry{
		isPlural: true,
		plural:   maps.Clone(entry.plural),
	}
}

func selectPluralForm(locale string, count int, forms map[string]string) string {
	absCount := count
	if absCount < 0 {
		if absCount == math.MinInt {
			absCount = -(absCount % 10_000_000)
		} else {
			absCount = -absCount
		}
	}
	form := plural.Cardinal.MatchPlural(parseFormatTag(locale), absCount, 0, 0, 0, 0)
	if text, ok := forms[pluralFormName(form)]; ok {
		return text
	}
	return forms[pluralFormOther]
}

func pluralFormName(form plural.Form) string {
	switch form {
	case plural.Zero:
		return pluralFormZero
	case plural.One:
		return pluralFormOne
	case plural.Two:
		return pluralFormTwo
	case plural.Few:
		return pluralFormFew
	case plural.Many:
		return pluralFormMany
	case plural.Other:
		return pluralFormOther
	default:
		return pluralFormOther
	}
}

func argsToMap(args []any) map[string]any {
	if len(args) == 0 {
		return nil
	}
	if len(args) == 1 {
		if m, ok := args[0].(map[string]any); ok {
			return m
		}
		return nil
	}
	out := make(map[string]any, len(args)/2)
	for i := 0; i+1 < len(args); i += 2 {
		key, ok := args[i].(string)
		if !ok {
			key = fmt.Sprint(args[i])
		}
		out[key] = args[i+1]
	}
	return out
}

func withCountArg(args map[string]any, count int) map[string]any {
	if args == nil {
		return map[string]any{"count": count}
	}
	if _, exists := args["count"]; exists {
		return args
	}
	cloned := make(map[string]any, len(args)+1)
	maps.Copy(cloned, args)
	cloned["count"] = count
	return cloned
}

func substitutePlaceholders(tmpl string, args map[string]any) string {
	if len(args) == 0 || !strings.ContainsRune(tmpl, '{') {
		return tmpl
	}

	var sb strings.Builder
	sb.Grow(len(tmpl))

	for i := 0; i < len(tmpl); {
		relOpen := strings.IndexByte(tmpl[i:], '{')
		if relOpen < 0 {
			sb.WriteString(tmpl[i:])
			break
		}
		openIdx := i + relOpen
		sb.WriteString(tmpl[i:openIdx])

		name, endIdx, ok := scanPlaceholderAt(tmpl, openIdx)
		if ok {
			if val, exists := args[name]; exists {
				_, _ = fmt.Fprint(&sb, val)
				i = endIdx
				continue
			}
		}
		sb.WriteByte('{')
		i = openIdx + 1
	}
	return sb.String()
}

func extractPlaceholders(tmpl string) []string {
	if !strings.ContainsRune(tmpl, '{') {
		return nil
	}
	seen := make(map[string]struct{})
	for i := 0; i < len(tmpl); {
		relOpen := strings.IndexByte(tmpl[i:], '{')
		if relOpen < 0 {
			break
		}
		openIdx := i + relOpen
		name, endIdx, ok := scanPlaceholderAt(tmpl, openIdx)
		if ok {
			seen[name] = struct{}{}
			i = endIdx
			continue
		}
		i = openIdx + 1
	}
	return sortedKeys(seen)
}

func extractEntryPlaceholders(entry messageEntry) []string {
	if !entry.isPlural {
		return extractPlaceholders(entry.scalar)
	}
	seen := make(map[string]struct{})
	for _, text := range entry.plural {
		for _, name := range extractPlaceholders(text) {
			seen[name] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

func scanPlaceholderAt(s string, openIdx int) (string, int, bool) {
	for j := openIdx + 1; j < len(s); j++ {
		ch := s[j]
		if ch == '{' {
			return "", 0, false
		}
		if ch == '}' {
			name := s[openIdx+1 : j]
			if isValidPlaceholderName(name) {
				return name, j + 1, true
			}
			return "", 0, false
		}
	}
	return "", 0, false
}

func isValidPlaceholderName(name string) bool {
	if name == "" {
		return false
	}
	for idx, r := range name {
		if idx == 0 && !unicode.IsLetter(r) && r != '_' {
			return false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			return false
		}
	}
	return true
}

func collectUnionKeys(bundles map[string]*localeBundle) []string {
	union := make(map[string]struct{})
	for _, b := range bundles {
		for k := range b.messages {
			union[k] = struct{}{}
		}
	}
	return sortedKeys(union)
}

func verifyKeyAcrossLocales(bundles map[string]*localeBundle, locales []string, defaultLocale, key string) []error {
	refLocale, refEntry := selectReferenceEntry(bundles, locales, defaultLocale, key)
	refPlaceholders := extractEntryPlaceholders(refEntry)

	var errs []error
	for _, loc := range locales {
		entry, exists := bundles[loc].messages[key]
		if !exists {
			errs = append(errs, fmt.Errorf("i18n: locale %q missing key %q", loc, key))
			continue
		}
		errs = append(errs, verifyEntryValues(loc, key, entry)...)
		if entry.isPlural != refEntry.isPlural {
			errs = append(errs, fmt.Errorf(
				"i18n: locale %q key %q shape mismatch (plural=%v, expected plural=%v from %q)",
				loc, key, entry.isPlural, refEntry.isPlural, refLocale,
			))
			continue
		}
		gotPlaceholders := extractEntryPlaceholders(entry)
		if !slices.Equal(gotPlaceholders, refPlaceholders) {
			errs = append(errs, fmt.Errorf(
				"i18n: locale %q key %q placeholder mismatch: got %v, want %v (from %q)",
				loc, key, gotPlaceholders, refPlaceholders, refLocale,
			))
		}
	}
	return errs
}

func selectReferenceEntry(bundles map[string]*localeBundle, locales []string, defaultLocale, key string) (string, messageEntry) {
	if b, ok := bundles[defaultLocale]; ok {
		if entry, exists := b.messages[key]; exists {
			return defaultLocale, entry
		}
	}
	for _, loc := range locales {
		if entry, exists := bundles[loc].messages[key]; exists {
			return loc, entry
		}
	}
	return "", messageEntry{}
}

func verifyEntryValues(locale, key string, entry messageEntry) []error {
	if !entry.isPlural {
		if strings.TrimSpace(entry.scalar) == "" {
			return []error{fmt.Errorf("i18n: locale %q has empty value for key %q", locale, key)}
		}
		return nil
	}
	var errs []error
	if _, hasOther := entry.plural[pluralFormOther]; !hasOther {
		errs = append(errs, fmt.Errorf("i18n: locale %q plural key %q missing %q form", locale, key, pluralFormOther))
	}
	for _, form := range sortedKeys(entry.plural) {
		if strings.TrimSpace(entry.plural[form]) == "" {
			errs = append(errs, fmt.Errorf("i18n: locale %q plural key %q has empty %q form", locale, key, form))
		}
	}
	return errs
}

func pickTimezone(defaultTZ string, overrides []string) string {
	for _, candidate := range overrides {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed
		}
	}
	return defaultTZ
}

func anyToCountInt(v any) int {
	if n, ok := anyToInt64(v); ok {
		return int(n)
	}
	return 0
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
