package main

import (
	"cmp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

type selectorChainTokenizer struct {
	tokens       []string
	combinators  []byte
	buf          strings.Builder
	bracketDepth int
	quote        byte
}

func parseSelector(raw string) (cssSelector, bool) {
	tokens, combinators, ok := tokenizeSelectorChain(raw)
	if !ok || len(tokens) == 0 {
		return cssSelector{}, false
	}

	steps := make([]selectorStep, 0, len(tokens))
	var spec specificity
	for idx, tok := range tokens {
		step, stepSpec, valid := parseCompoundSelector(tok)
		if !valid {
			return cssSelector{}, false
		}
		if idx < len(combinators) {
			step.combinator = combinators[idx]
		}
		steps = append(steps, step)
		spec.ids += stepSpec.ids
		spec.classes += stepSpec.classes
		spec.tags += stepSpec.tags
	}
	return cssSelector{steps: steps, spec: spec}, true
}

func tokenizeSelectorChain(raw string) ([]string, []byte, bool) {
	var tk selectorChainTokenizer
	for i := range len(raw) {
		if !tk.step(raw[i]) {
			return nil, nil, false
		}
	}
	tk.flush(0)
	if len(tk.combinators) >= len(tk.tokens) && len(tk.tokens) > 0 {
		tk.combinators = tk.combinators[:len(tk.tokens)-1]
	}
	return tk.tokens, tk.combinators, len(tk.tokens) > 0
}

func (tk *selectorChainTokenizer) step(ch byte) bool {
	if tk.quote != 0 {
		tk.buf.WriteByte(ch)
		if ch == tk.quote {
			tk.quote = 0
		}
		return true
	}
	if ch == '"' || ch == '\'' {
		tk.quote = ch
		tk.buf.WriteByte(ch)
		return true
	}
	if ch == '[' {
		tk.bracketDepth++
		tk.buf.WriteByte(ch)
		return true
	}
	if ch == ']' {
		tk.bracketDepth = max(0, tk.bracketDepth-1)
		tk.buf.WriteByte(ch)
		return true
	}
	if tk.bracketDepth == 0 {
		switch {
		case ch == '>':
			tk.flush('>')
			return true
		case ch == '+' || ch == '~':
			return false
		case unicode.IsSpace(rune(ch)):
			tk.flush(' ')
			return true
		}
	}
	tk.buf.WriteByte(ch)
	return true
}

func (tk *selectorChainTokenizer) flush(comb byte) {
	if tk.buf.Len() > 0 {
		tk.tokens = append(tk.tokens, tk.buf.String())
		tk.buf.Reset()
	}
	if comb == 0 || len(tk.tokens) == 0 {
		return
	}
	if len(tk.combinators) < len(tk.tokens) {
		tk.combinators = append(tk.combinators, comb)
	} else if comb == '>' {
		tk.combinators[len(tk.combinators)-1] = '>'
	}
}

func parseCompoundSelector(tok string) (selectorStep, specificity, bool) {
	var step selectorStep
	var spec specificity

	for i := 0; i < len(tok); {
		next, ok := parseCompoundAtom(tok, i, &step, &spec)
		if !ok {
			return selectorStep{}, specificity{}, false
		}
		i = next
	}
	return step, spec, true
}

func parseCompoundAtom(tok string, i int, step *selectorStep, spec *specificity) (int, bool) {
	switch tok[i] {
	case '.':
		return parseClassOrIDAtom(tok, i, true, step, spec)
	case '#':
		return parseClassOrIDAtom(tok, i, false, step, spec)
	case '[':
		attr, next, ok := parseAttrSelector(tok, i)
		if !ok {
			return 0, false
		}
		step.attrs = append(step.attrs, attr)
		spec.classes++
		return next, true
	case '*':
		step.tag = "*"
		return i + 1, true
	default:
		name, next := scanCSSIdent(tok, i)
		if name == "" {
			return 0, false
		}
		step.tag = strings.ToLower(name)
		spec.tags++
		return next, true
	}
}

func parseClassOrIDAtom(tok string, i int, isClass bool, step *selectorStep, spec *specificity) (int, bool) {
	name, next := scanCSSIdent(tok, i+1)
	if name == "" {
		return 0, false
	}
	if isClass {
		step.classes = append(step.classes, name)
		spec.classes++
	} else {
		step.id = name
		spec.ids++
	}
	return next, true
}

func parseAttrSelector(tok string, start int) (attrSelector, int, bool) {
	closeIdx := strings.IndexByte(tok[start+1:], ']')
	if closeIdx < 0 {
		return attrSelector{}, 0, false
	}
	inner := strings.TrimSpace(tok[start+1 : start+1+closeIdx])
	next := start + 1 + closeIdx + 1
	if inner == "" {
		return attrSelector{}, 0, false
	}
	rawName, rawVal, hasEq := strings.Cut(inner, "=")
	if !hasEq {
		return attrSelector{name: strings.ToLower(inner)}, next, true
	}
	name := strings.ToLower(strings.TrimSpace(rawName))
	val := strings.Trim(strings.TrimSpace(rawVal), `"'`)
	return attrSelector{name: name, hasValue: true, value: val}, next, name != ""
}

func scanCSSIdent(s string, start int) (string, int) {
	i := start
	for i < len(s) {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			i++
			continue
		}
		break
	}
	return s[start:i], i
}

func isCSSClassStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '-'
}

func collectClassNamesInBlock(block string, out map[string]struct{}) {
	for i := 0; i < len(block); i++ {
		if block[i] != '.' || i+1 >= len(block) || !isCSSClassStart(block[i+1]) {
			continue
		}
		name, next := scanCSSIdent(block, i+1)
		if name != "" {
			out[name] = struct{}{}
		}
		i = next - 1
	}
}

func matchesSelector(node *html.Node, sel cssSelector) bool {
	if node == nil || node.Type != html.ElementNode || len(sel.steps) == 0 {
		return false
	}
	last := len(sel.steps) - 1
	if !matchesStep(node, sel.steps[last]) {
		return false
	}
	return matchAncestors(node, sel.steps, last-1)
}

func matchAncestors(node *html.Node, steps []selectorStep, idx int) bool {
	if idx < 0 {
		return true
	}
	comb := steps[idx].combinator
	if comb == '>' {
		parent := node.Parent
		if parent == nil || parent.Type != html.ElementNode || !matchesStep(parent, steps[idx]) {
			return false
		}
		return matchAncestors(parent, steps, idx-1)
	}
	for anc := node.Parent; anc != nil; anc = anc.Parent {
		if anc.Type == html.ElementNode && matchesStep(anc, steps[idx]) {
			if matchAncestors(anc, steps, idx-1) {
				return true
			}
		}
	}
	return false
}

func matchesStep(node *html.Node, step selectorStep) bool {
	if step.tag != "" && step.tag != "*" && !strings.EqualFold(node.Data, step.tag) {
		return false
	}
	if step.id != "" && getAttr(node, "id") != step.id {
		return false
	}
	if len(step.classes) > 0 {
		nodeClasses := strings.Fields(getAttr(node, "class"))
		for _, want := range step.classes {
			if !slices.Contains(nodeClasses, want) {
				return false
			}
		}
	}
	for _, attr := range step.attrs {
		val, exists := lookupAttr(node, attr.name)
		if !exists {
			return false
		}
		if attr.hasValue && val != attr.value {
			return false
		}
	}
	return true
}

func computeInlineStyle(node *html.Node, rules []cssRule, baseOrder int) string {
	winners := make(map[string]resolvedDecl)
	for _, rule := range rules {
		if !matchesSelector(node, rule.selector) {
			continue
		}
		for _, decl := range rule.decls {
			candidate := resolvedDecl{
				prop:      decl.prop,
				value:     decl.value,
				important: decl.important,
				spec:      rule.selector.spec,
				order:     decl.order,
			}
			applyCascade(winners, candidate)
		}
	}

	if existing, ok := lookupAttr(node, "style"); ok && strings.TrimSpace(existing) != "" {
		order := baseOrder
		for _, item := range splitCSSList(existing, ';') {
			decl, valid := parseSingleDeclaration(item, order)
			if !valid {
				continue
			}
			order++
			applyCascade(winners, resolvedDecl{
				prop:      decl.prop,
				value:     decl.value,
				important: decl.important,
				inline:    true,
				order:     decl.order,
			})
		}
	}

	if len(winners) == 0 {
		return ""
	}
	ordered := make([]resolvedDecl, 0, len(winners))
	for _, d := range winners {
		ordered = append(ordered, d)
	}
	slices.SortFunc(ordered, func(a, b resolvedDecl) int {
		if c := cmp.Compare(a.order, b.order); c != 0 {
			return c
		}
		return cmp.Compare(a.prop, b.prop)
	})

	parts := make([]string, 0, len(ordered))
	for _, d := range ordered {
		if d.important {
			parts = append(parts, d.prop+":"+d.value+" !important")
		} else {
			parts = append(parts, d.prop+":"+d.value)
		}
	}
	return strings.Join(parts, ";")
}

func applyCascade(winners map[string]resolvedDecl, cand resolvedDecl) {
	prev, exists := winners[cand.prop]
	if !exists || beatsDecl(cand, prev) {
		winners[cand.prop] = cand
	}
}

func beatsDecl(a, b resolvedDecl) bool {
	if a.important != b.important {
		return a.important
	}
	if a.inline != b.inline {
		return a.inline
	}
	if a.spec.ids != b.spec.ids {
		return a.spec.ids > b.spec.ids
	}
	if a.spec.classes != b.spec.classes {
		return a.spec.classes > b.spec.classes
	}
	if a.spec.tags != b.spec.tags {
		return a.spec.tags > b.spec.tags
	}
	return a.order >= b.order
}

func lookupAttr(node *html.Node, name string) (string, bool) {
	for _, a := range node.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

func getAttr(node *html.Node, name string) string {
	v, _ := lookupAttr(node, name)
	return v
}
