package main

import (
	"strings"
	"unicode"
)

type specificity struct {
	ids     int
	classes int
	tags    int
}

type attrSelector struct {
	name     string
	hasValue bool
	value    string
}

type selectorStep struct {
	combinator byte // 0 for rightmost, ' ' for descendant, '>' for direct child
	tag        string
	id         string
	classes    []string
	attrs      []attrSelector
}

type cssSelector struct {
	steps []selectorStep
	spec  specificity
}

type cssDecl struct {
	prop      string
	value     string
	important bool
	order     int
}

type cssRule struct {
	selector cssSelector
	decls    []cssDecl
}

type stylesheet struct {
	rules           []cssRule
	preservedBlocks []string
	mediaClasses    map[string]struct{}
	nextOrder       int
}

type resolvedDecl struct {
	prop      string
	value     string
	important bool
	inline    bool
	spec      specificity
	order     int
}

func newStylesheet() stylesheet {
	return stylesheet{
		mediaClasses: make(map[string]struct{}),
	}
}

func (s *stylesheet) parse(raw string) {
	cleaned := stripCSSComments(raw)
	for i := 0; i < len(cleaned); {
		i = skipWhitespace(cleaned, i)
		if i >= len(cleaned) {
			break
		}
		if cleaned[i] == '@' {
			i = s.consumeAtRule(cleaned, i)
			continue
		}
		i = s.consumeStyleRule(cleaned, i)
	}
}

func (s *stylesheet) consumeAtRule(css string, start int) int {
	braceIdx, semiIdx := findAtRuleDelimiter(css, start)
	if semiIdx >= 0 && (braceIdx < 0 || semiIdx < braceIdx) {
		stmt := strings.TrimSpace(css[start : semiIdx+1])
		if stmt != "" {
			s.preservedBlocks = append(s.preservedBlocks, stmt)
		}
		return semiIdx + 1
	}
	if braceIdx < 0 {
		return len(css)
	}
	end := findMatchingBrace(css, braceIdx)
	block := strings.TrimSpace(css[start:end])
	if block != "" {
		s.preservedBlocks = append(s.preservedBlocks, block)
		collectClassNamesInBlock(block, s.mediaClasses)
	}
	return end
}

func (s *stylesheet) consumeStyleRule(css string, start int) int {
	braceIdx := findOutsideQuotes(css, start, '{')
	if braceIdx < 0 {
		return len(css)
	}
	end := findMatchingBrace(css, braceIdx)
	selText := strings.TrimSpace(css[start:braceIdx])
	body := css[braceIdx+1 : max(braceIdx+1, end-1)]

	decls := s.parseDeclarations(body)
	if len(decls) == 0 || selText == "" {
		return end
	}

	var preservedSels []string
	for _, rawSel := range splitCSSList(selText, ',') {
		selStr := strings.TrimSpace(rawSel)
		if selStr == "" {
			continue
		}
		if hasPseudoSelector(selStr) {
			preservedSels = append(preservedSels, selStr)
			collectClassNamesInBlock(selStr, s.mediaClasses)
			continue
		}
		if parsed, ok := parseSelector(selStr); ok {
			s.rules = append(s.rules, cssRule{selector: parsed, decls: decls})
		}
	}
	if len(preservedSels) > 0 {
		s.preservedBlocks = append(s.preservedBlocks, strings.Join(preservedSels, ", ")+" { "+formatDecls(decls)+" }")
	}
	return end
}

func (s *stylesheet) parseDeclarations(body string) []cssDecl {
	var out []cssDecl
	for _, item := range splitCSSList(body, ';') {
		decl, ok := parseSingleDeclaration(item, s.nextOrder)
		if !ok {
			continue
		}
		s.nextOrder++
		out = append(out, decl)
	}
	return out
}

func (s *stylesheet) merge(other stylesheet) {
	offset := s.nextOrder
	for _, r := range other.rules {
		shifted := make([]cssDecl, len(r.decls))
		for i, d := range r.decls {
			d.order += offset
			shifted[i] = d
		}
		s.rules = append(s.rules, cssRule{selector: r.selector, decls: shifted})
	}
	s.nextOrder += other.nextOrder
	s.preservedBlocks = append(s.preservedBlocks, other.preservedBlocks...)
	for cls := range other.mediaClasses {
		s.mediaClasses[cls] = struct{}{}
	}
}

func stripCSSComments(src string) string {
	var sb strings.Builder
	sb.Grow(len(src))
	var quote byte
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			sb.WriteByte(ch)
			if ch == '\\' && i+1 < len(src) {
				i++
				sb.WriteByte(src[i])
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			sb.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 1
			continue
		}
		sb.WriteByte(ch)
	}
	return sb.String()
}

func skipWhitespace(s string, i int) int {
	for i < len(s) && unicode.IsSpace(rune(s[i])) {
		i++
	}
	return i
}

func findAtRuleDelimiter(s string, start int) (int, int) {
	braceIdx, semiIdx := -1, -1
	var quote byte
	for i := start; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '{' && braceIdx < 0 {
			braceIdx = i
			break
		}
		if ch == ';' && semiIdx < 0 {
			semiIdx = i
			break
		}
	}
	return braceIdx, semiIdx
}

func findOutsideQuotes(s string, start int, target byte) int {
	var quote byte
	for i := start; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == target {
			return i
		}
	}
	return -1
}

func findMatchingBrace(s string, openIdx int) int {
	depth := 0
	var quote byte
	for i := openIdx; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

func splitCSSList(s string, sep byte) []string {
	var parts []string
	var quote byte
	parenDepth, bracketDepth := 0, 0
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case '(':
			parenDepth++
		case ')':
			parenDepth = max(0, parenDepth-1)
		case '[':
			bracketDepth++
		case ']':
			bracketDepth = max(0, bracketDepth-1)
		default:
			if ch == sep && parenDepth == 0 && bracketDepth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseSingleDeclaration(raw string, order int) (cssDecl, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return cssDecl{}, false
	}
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return cssDecl{}, false
	}
	prop := strings.ToLower(strings.TrimSpace(trimmed[:colon]))
	val := strings.TrimSpace(trimmed[colon+1:])
	if prop == "" || val == "" {
		return cssDecl{}, false
	}

	important := false
	lowerVal := strings.ToLower(val)
	if strings.HasSuffix(lowerVal, "!important") {
		important = true
		val = strings.TrimSpace(val[:len(val)-len("!important")])
	}
	if val == "" {
		return cssDecl{}, false
	}
	return cssDecl{prop: prop, value: val, important: important, order: order}, true
}

func formatDecls(decls []cssDecl) string {
	parts := make([]string, 0, len(decls))
	for _, d := range decls {
		if d.important {
			parts = append(parts, d.prop+": "+d.value+" !important")
		} else {
			parts = append(parts, d.prop+": "+d.value)
		}
	}
	return strings.Join(parts, "; ")
}

func hasPseudoSelector(sel string) bool {
	var quote byte
	bracketDepth := 0
	for i := range len(sel) {
		ch := sel[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case '[':
			bracketDepth++
		case ']':
			bracketDepth = max(0, bracketDepth-1)
		case ':':
			if bracketDepth == 0 {
				return true
			}
		}
	}
	return false
}
