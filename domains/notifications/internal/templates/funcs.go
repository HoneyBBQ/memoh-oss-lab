package templates

import (
	"errors"
	"fmt"
	"html"
	htmltemplate "html/template"
	"maps"
	"reflect"
	"strings"
	"unicode/utf8"

	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/i18n"
)

const (
	logoCellGapPx   = 12
	defaultTagSep   = " — "
	taglinePunctSet = ",.:;-—·，、：。"
)

type brandLinkView struct {
	Label string
	URL   string
}

type brandView struct {
	AppName        string
	LogoURL        string
	LogoWidth      int
	LogoHeight     int
	LogoCellWidth  int
	AppURL         string
	AppDomain      string
	TaglineLeadSep string
	TaglineLines   []string
	LegalNotice    string
	AddressLine    string
	FooterLinks    []brandLinkView
	SupportEmail   string
}

type detailRow struct {
	Label string
	Value string
}

func buildTemplateFuncs(cat *i18n.Catalog, locale string) htmltemplate.FuncMap {
	funcs := cat.TemplateFuncs(locale)
	maps.Copy(funcs, htmltemplate.FuncMap{
		"dict":      templateDict,
		"default":   templateDefault,
		"safeURL":   templateSafeURL,
		"safeHTML":  templateSafeHTML,
		"markdown":  templateMarkdown,
		"join":      strings.Join,
		"upper":     strings.ToUpper,
		"lower":     strings.ToLower,
		"trim":      strings.TrimSpace,
		"replace":   strings.ReplaceAll,
		"hasPrefix": strings.HasPrefix,
		"hasSuffix": strings.HasSuffix,
		"contains":  strings.Contains,
		"add":       func(a, b int) int { return a + b },
		"sub":       func(a, b int) int { return a - b },
		"mul":       func(a, b int) int { return a * b },
		"div":       templateDiv,
	})
	return funcs
}

func templateDict(values ...any) (map[string]any, error) {
	if len(values)%2 != 0 {
		return nil, errors.New("templates: dict requires an even number of key/value arguments")
	}
	out := make(map[string]any, len(values)/2)
	for i := 0; i < len(values); i += 2 {
		key, ok := values[i].(string)
		if !ok {
			return nil, fmt.Errorf("templates: dict key %d must be string, got %T", i, values[i])
		}
		out[key] = values[i+1]
	}
	return out, nil
}

func templateDefault(fallback, val any) any {
	if isEmptyTemplateValue(val) {
		return fallback
	}
	return val
}

func isEmptyTemplateValue(val any) bool {
	if val == nil {
		return true
	}
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v) == ""
	case htmltemplate.HTML:
		return strings.TrimSpace(string(v)) == ""
	case htmltemplate.URL:
		return strings.TrimSpace(string(v)) == ""
	case bool:
		return !v
	}
	rv := reflect.ValueOf(val)
	switch rv.Kind() {
	case reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() == 0
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return rv.Float() == 0
	default:
		return false
	}
}

func templateSafeURL(raw string) htmltemplate.URL {
	trimmed := strings.TrimSpace(raw)
	if isSafeEmailHref(trimmed) {
		return htmltemplate.URL(trimmed) //nolint:gosec // Validated http/https/mailto URL via isSafeEmailHref.
	}
	return ""
}

func templateSafeHTML(v any) htmltemplate.HTML {
	if h, ok := v.(htmltemplate.HTML); ok {
		return h
	}
	return htmltemplate.HTML(html.EscapeString(fmt.Sprint(v))) //nolint:gosec // Plain strings are escaped before wrapping.
}

func templateMarkdown(md string) (htmltemplate.HTML, error) {
	return RenderSafeMarkdown(md)
}

func templateDiv(a, b int) int {
	if b == 0 {
		return 0
	}
	return a / b
}

func resolveBrandOption(opts Options) notifspi.BrandConfig {
	base := notifspi.DefaultBrandConfig()
	if v := SanitizeHeader(opts.AppName); v != "" {
		base.AppName = v
	}
	if v := SanitizeHeader(opts.SupportEmail); v != "" {
		base.SupportEmail = v
	}
	merged := base.Merge(opts.Brand).Normalize()
	merged.AppName = SanitizeHeader(merged.AppName)
	if merged.AppName == "" {
		merged.AppName = notifspi.DefaultBrandAppName
	}
	merged.SupportEmail = SanitizeHeader(merged.SupportEmail)
	merged.LegalNotice = SanitizeHeader(merged.LegalNotice)
	merged.AddressLine = SanitizeHeader(merged.AddressLine)
	return merged
}

func buildBrandView(cat *i18n.Catalog, b notifspi.BrandConfig, locale string) brandView {
	view := brandView{
		AppName:      b.AppName,
		LogoURL:      b.LogoURL,
		LogoWidth:    b.LogoWidth,
		LogoHeight:   b.LogoHeight,
		AppURL:       b.AppURL,
		AppDomain:    b.AppDomain,
		LegalNotice:  b.LegalNotice,
		AddressLine:  b.AddressLine,
		SupportEmail: b.SupportEmail,
	}
	if view.LogoURL != "" {
		view.LogoCellWidth = view.LogoWidth + logoCellGapPx
	}

	rawTagline := b.Tagline
	if b.TaglineKey != "" {
		if localized, ok := cat.Lookup(locale, b.TaglineKey, nil); ok && strings.TrimSpace(localized) != "" {
			rawTagline = localized
		}
	}
	if rawTagline != "" {
		view.TaglineLines = strings.Split(rawTagline, "\n")
		if view.AppURL != "" {
			firstRune, _ := utf8.DecodeRuneInString(rawTagline)
			if !strings.ContainsRune(taglinePunctSet, firstRune) {
				view.TaglineLeadSep = defaultTagSep
			}
		}
	}

	if len(b.FooterLinks) > 0 {
		view.FooterLinks = make([]brandLinkView, 0, len(b.FooterLinks))
		for _, link := range b.FooterLinks {
			label := resolveBrandLinkLabel(cat, locale, link)
			if label == "" || strings.TrimSpace(link.URL) == "" {
				continue
			}
			view.FooterLinks = append(view.FooterLinks, brandLinkView{
				Label: label,
				URL:   strings.TrimSpace(link.URL),
			})
		}
	}
	return view
}

func resolveBrandLinkLabel(cat *i18n.Catalog, locale string, link notifspi.BrandLink) string {
	if link.LabelKey != "" {
		if localized, ok := cat.Lookup(locale, link.LabelKey, nil); ok && strings.TrimSpace(localized) != "" {
			return localized
		}
	}
	return strings.TrimSpace(link.Label)
}
