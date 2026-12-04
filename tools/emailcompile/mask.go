package main

import (
	"fmt"
	"strings"
)

const (
	tokenKindNode tokenKind = iota + 1
	tokenKindAttr
	tokenKindTag
	tokenKindRaw
)

const (
	markerPrefix = "__gotmpl_"
	tagNameStyle = "style"
)

type tokenKind uint8

type maskedToken struct {
	kind        tokenKind
	placeholder string
	original    string
}

type maskScanner struct {
	src           string
	out           strings.Builder
	tokens        []maskedToken
	inHTMLComment bool
	inTag         bool
	inQuote       byte
	tagNameBuf    strings.Builder
	capturingTag  bool
	isClosingTag  bool
	rawTag        string
}

func maskGoTemplates(src string) (string, []maskedToken, error) {
	sc := &maskScanner{src: src}
	sc.out.Grow(len(src) + 64)

	for i := 0; i < len(src); {
		if i+1 < len(src) && src[i] == '{' && src[i+1] == '{' {
			next, err := sc.consumeGoAction(i)
			if err != nil {
				return "", nil, err
			}
			i = next
			continue
		}
		i = sc.consumeHTMLStep(i)
	}
	return sc.out.String(), sc.tokens, nil
}

func unmaskGoTemplates(rendered string, tokens []maskedToken) string {
	if len(tokens) == 0 {
		return rendered
	}
	pairs := make([]string, 0, len(tokens)*4)
	for _, tok := range tokens {
		if tok.kind == tokenKindTag {
			pairs = append(pairs, tok.placeholder+`=""`, tok.original)
		}
		pairs = append(pairs, tok.placeholder, tok.original)
	}
	return strings.NewReplacer(pairs...).Replace(rendered)
}

func (sc *maskScanner) consumeGoAction(start int) (int, error) {
	end, ok := scanGoActionEnd(sc.src, start)
	if !ok {
		return 0, fmt.Errorf("emailcompile: unclosed Go template action at byte %d", start)
	}
	orig := sc.src[start:end]
	idx := len(sc.tokens)

	var tok maskedToken
	switch {
	case sc.inTag && sc.inQuote != 0:
		tok = maskedToken{
			kind:        tokenKindAttr,
			placeholder: fmt.Sprintf("__gotmpl_attr_%04d__", idx),
			original:    orig,
		}
	case sc.inTag && sc.inQuote == 0:
		tok = maskedToken{
			kind:        tokenKindTag,
			placeholder: fmt.Sprintf("__gotmpl_tag_%04d__", idx),
			original:    orig,
		}
	case sc.inHTMLComment || sc.rawTag != "":
		tok = maskedToken{
			kind:        tokenKindRaw,
			placeholder: fmt.Sprintf("__gotmpl_raw_%04d__", idx),
			original:    orig,
		}
	default:
		tok = maskedToken{
			kind:        tokenKindNode,
			placeholder: fmt.Sprintf("<!--__gotmpl_node_%04d__-->", idx),
			original:    orig,
		}
	}

	sc.tokens = append(sc.tokens, tok)
	sc.out.WriteString(tok.placeholder)
	return end, nil
}

func (sc *maskScanner) consumeHTMLStep(i int) int {
	if sc.inHTMLComment {
		if strings.HasPrefix(sc.src[i:], "-->") {
			sc.inHTMLComment = false
			sc.out.WriteString("-->")
			return i + 3
		}
		sc.out.WriteByte(sc.src[i])
		return i + 1
	}

	if sc.rawTag != "" {
		return sc.consumeRawTagStep(i)
	}

	if !sc.inTag {
		return sc.consumeOutsideTagStep(i)
	}
	return sc.consumeInsideTagStep(i)
}

func (sc *maskScanner) consumeRawTagStep(i int) int {
	closePrefix := "</" + sc.rawTag
	if len(sc.src)-i >= len(closePrefix) && strings.EqualFold(sc.src[i:i+len(closePrefix)], closePrefix) {
		after := i + len(closePrefix)
		if after < len(sc.src) && (sc.src[after] == '>' || sc.src[after] == ' ' || sc.src[after] == '\t' || sc.src[after] == '\n') {
			sc.rawTag = ""
			sc.inTag = true
			sc.isClosingTag = true
			sc.capturingTag = false
			sc.out.WriteString(sc.src[i:after])
			return after
		}
	}
	sc.out.WriteByte(sc.src[i])
	return i + 1
}

func (sc *maskScanner) consumeOutsideTagStep(i int) int {
	if strings.HasPrefix(sc.src[i:], "<!--") {
		sc.inHTMLComment = true
		sc.out.WriteString("<!--")
		return i + 4
	}
	if sc.src[i] == '<' && i+1 < len(sc.src) && isTagStartByte(sc.src[i+1]) {
		sc.inTag = true
		sc.inQuote = 0
		sc.tagNameBuf.Reset()
		sc.isClosingTag = sc.src[i+1] == '/'
		sc.capturingTag = sc.src[i+1] != '!'
		sc.out.WriteByte('<')
		if sc.isClosingTag {
			sc.out.WriteByte('/')
			return i + 2
		}
		return i + 1
	}
	sc.out.WriteByte(sc.src[i])
	return i + 1
}

func (sc *maskScanner) consumeInsideTagStep(i int) int {
	ch := sc.src[i]
	sc.out.WriteByte(ch)

	if sc.inQuote != 0 {
		if ch == sc.inQuote {
			sc.inQuote = 0
		}
		return i + 1
	}

	if sc.capturingTag {
		if isASCIIAlphaNum(ch) {
			sc.tagNameBuf.WriteByte(ch)
			return i + 1
		}
		sc.capturingTag = false
	}

	switch ch {
	case '"', '\'':
		sc.inQuote = ch
	case '>':
		sc.inTag = false
		selfClosing := i > 0 && sc.src[i-1] == '/'
		if !sc.isClosingTag && !selfClosing {
			tag := strings.ToLower(sc.tagNameBuf.String())
			if isRawContentTag(tag) {
				sc.rawTag = tag
			}
		}
	}
	return i + 1
}

func scanGoActionEnd(src string, start int) (int, bool) {
	if end, handled, ok := scanGoCommentActionEnd(src, start+2); handled {
		return end, ok
	}

	var quote byte
	for i := start + 2; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if quote != '`' && ch == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' || ch == '`' {
			quote = ch
			continue
		}
		if ch == '}' && i+1 < len(src) && src[i+1] == '}' {
			return i + 2, true
		}
	}
	return 0, false
}

func scanGoCommentActionEnd(src string, bodyStart int) (int, bool, bool) {
	trimmed := strings.TrimLeft(src[bodyStart:], "- \t\r\n")
	if !strings.HasPrefix(trimmed, "/*") {
		return 0, false, false
	}
	commentStart := len(src) - len(trimmed) + 2
	closeComment := strings.Index(src[commentStart:], "*/")
	if closeComment < 0 {
		return 0, true, false
	}
	afterComment := commentStart + closeComment + 2
	closeAction := strings.Index(src[afterComment:], "}}")
	if closeAction < 0 {
		return 0, true, false
	}
	return afterComment + closeAction + 2, true, true
}

func isTagStartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '/' || b == '!'
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isRawContentTag(tag string) bool {
	return tag == "title" || tag == "textarea" || tag == tagNameStyle || tag == "script"
}
