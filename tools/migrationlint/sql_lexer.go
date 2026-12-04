package main

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	tokWord sqlTokenKind = iota
	tokQuotedIdent
	tokString
	tokPunct
)

type sqlTokenKind uint8

type sqlToken struct {
	kind sqlTokenKind
	text string
}

type tableRef struct {
	schema string
	table  string
}

func (t sqlToken) isIdent() bool {
	return t.kind == tokWord || t.kind == tokQuotedIdent
}

func (r tableRef) canonical() string {
	if r.schema != "" && r.schema != schemaPublic {
		return r.schema + "." + r.table
	}
	return r.table
}

func readTableRef(tokens []sqlToken, idx int) (tableRef, int, bool) {
	if idx >= len(tokens) || !tokens[idx].isIdent() {
		return tableRef{}, idx, false
	}
	first := strings.ToLower(tokens[idx].text)
	if idx+2 < len(tokens) && tokens[idx+1].text == "." && tokens[idx+2].isIdent() {
		second := strings.ToLower(tokens[idx+2].text)
		return tableRef{schema: first, table: second}, idx + 3, true
	}
	return tableRef{table: first}, idx + 1, true
}

func findMatchingParen(tokens []sqlToken, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		switch tokens[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isWord(tokens []sqlToken, idx int, wantLower string) bool {
	return idx >= 0 && idx < len(tokens) && tokens[idx].kind == tokWord && strings.EqualFold(tokens[idx].text, wantLower)
}

func splitTokensOnSemicolon(tokens []sqlToken) [][]sqlToken {
	var stmts [][]sqlToken
	var cur []sqlToken
	for _, t := range tokens {
		if t.kind == tokPunct && t.text == ";" {
			if len(cur) > 0 {
				stmts = append(stmts, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}
	return stmts
}

// tokenizeSQL lexes SQL into word, quoted-identifier, string, and punctuation tokens while skipping comments.
// If opaqueDollarStrings is true, $$...$$ blocks are emitted as single tokString tokens; otherwise $$ delimiters are
// skipped so statements inside DO $$ ... $$ blocks are tokenized normally.
func tokenizeSQL(s string, opaqueDollarStrings bool) []sqlToken {
	var out []sqlToken
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if next, ok := skipSQLComment(s, i); ok {
			i = next
			continue
		}
		tok, next := scanNextSQLToken(s, i, opaqueDollarStrings)
		if tok != nil {
			out = append(out, *tok)
		}
		i = next
	}
	return out
}

func scanNextSQLToken(s string, i int, opaqueDollarStrings bool) (*sqlToken, int) {
	c := s[i]
	n := len(s)
	switch c {
	case '\'':
		return &sqlToken{kind: tokString, text: "''"}, skipSingleQuotedSQL(s, i, nil)
	case '"':
		ident, next := readDoubleQuotedIdent(s, i)
		return &sqlToken{kind: tokQuotedIdent, text: ident}, next
	case '$':
		return scanDollarSQLToken(s, i, opaqueDollarStrings)
	}
	if w := identStartWidth(s[i:]); w > 0 {
		j := i + w
		for j < n {
			cw := identContinueWidth(s[j:])
			if cw == 0 {
				break
			}
			j += cw
		}
		return &sqlToken{kind: tokWord, text: s[i:j]}, j
	}
	if c == ':' && i+1 < n && s[i+1] == ':' {
		return &sqlToken{kind: tokPunct, text: "::"}, i + 2
	}
	return &sqlToken{kind: tokPunct, text: s[i : i+1]}, i + 1
}

func scanDollarSQLToken(s string, i int, opaqueDollarStrings bool) (*sqlToken, int) {
	if tag, ok := matchDollarTag(s[i:]); ok {
		if !opaqueDollarStrings {
			return nil, i + len(tag)
		}
		endRel := strings.Index(s[i+len(tag):], tag)
		if endRel >= 0 {
			return &sqlToken{kind: tokString, text: "$$"}, i + len(tag) + endRel + len(tag)
		}
		return &sqlToken{kind: tokString, text: "$$"}, len(s)
	}
	j := i + 1
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	return &sqlToken{kind: tokPunct, text: s[i:j]}, j
}

func skipSQLComment(s string, i int) (int, bool) {
	if s[i] == '-' && i+1 < len(s) && s[i+1] == '-' {
		return skipLineComment(s, i+2), true
	}
	if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
		return skipBlockComment(s, i+2), true
	}
	return i, false
}

func skipLineComment(s string, i int) int {
	for i < len(s) && s[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(s string, i int) int {
	n := len(s)
	for depth := 1; i < n && depth > 0; {
		isOpen := s[i] == '/' && i+1 < n && s[i+1] == '*'
		isClose := s[i] == '*' && i+1 < n && s[i+1] == '/'
		if isOpen {
			depth++
			i += 2
			continue
		}
		if isClose {
			depth--
			i += 2
			continue
		}
		i++
	}
	return i
}

func skipSingleQuotedSQL(s string, i int, copyTo *strings.Builder) int {
	n := len(s)
	if copyTo != nil {
		copyTo.WriteByte(s[i])
	}
	i++
	for i < n {
		if copyTo != nil {
			copyTo.WriteByte(s[i])
		}
		if s[i] == '\'' {
			i++
			if i < n && s[i] == '\'' {
				if copyTo != nil {
					copyTo.WriteByte(s[i])
				}
				i++
				continue
			}
			break
		}
		i++
	}
	return i
}

func readDoubleQuotedIdent(s string, i int) (string, int) {
	n := len(s)
	i++
	var sb strings.Builder
	for i < n {
		if s[i] == '"' {
			i++
			if i < n && s[i] == '"' {
				sb.WriteByte('"')
				i++
				continue
			}
			break
		}
		sb.WriteByte(s[i])
		i++
	}
	return sb.String(), i
}

func stripSQLComments(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		if next, ok := skipSQLComment(s, i); ok {
			if s[i] == '/' {
				sb.WriteByte(' ')
			}
			i = next
			continue
		}
		if s[i] == '\'' {
			i = skipSingleQuotedSQL(s, i, &sb)
			continue
		}
		sb.WriteByte(s[i])
		i++
	}
	return sb.String()
}

func sanitizeSQLKeepDollarBodies(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		if next, ok := skipSQLComment(s, i); ok {
			if s[i] == '/' {
				sb.WriteByte(' ')
			}
			i = next
			continue
		}
		if s[i] == '\'' {
			sb.WriteString("''")
			i = skipSingleQuotedSQL(s, i, nil)
			continue
		}
		if s[i] == '$' {
			if tag, ok := matchDollarTag(s[i:]); ok {
				sb.WriteByte(' ')
				i += len(tag)
				continue
			}
		}
		sb.WriteByte(s[i])
		i++
	}
	return sb.String()
}

func matchDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	w := identStartWidth(s[1:])
	if w == 0 {
		return "", false
	}
	for i := 1 + w; i < len(s); {
		if s[i] == '$' {
			return s[:i+1], true
		}
		cw := identContinueWidth(s[i:])
		if cw == 0 {
			return "", false
		}
		i += cw
	}
	return "", false
}

func normalizeIdentifierRef(raw string) string {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.ReplaceAll(cleaned, `"`, "")
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(fields[0])
}

func identStartWidth(s string) int {
	if s == "" {
		return 0
	}
	c := s[0]
	if c < utf8.RuneSelf {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			return 1
		}
		return 0
	}
	r, size := utf8.DecodeRuneInString(s)
	if r != utf8.RuneError && unicode.IsLetter(r) {
		return size
	}
	return 0
}

func identContinueWidth(s string) int {
	if s == "" {
		return 0
	}
	c := s[0]
	if c < utf8.RuneSelf {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$' {
			return 1
		}
		return 0
	}
	r, size := utf8.DecodeRuneInString(s)
	if r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
		return size
	}
	return 0
}
