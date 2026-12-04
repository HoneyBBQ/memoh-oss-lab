package main

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	schemaPublic = "public"
	privAll      = "ALL"
	privTrigger  = "TRIGGER"
	kwCheck      = "check"
)

const (
	tokWord sqlTokenKind = iota
	tokQuotedIdent
	tokString
	tokDollarString
	tokNumber
	tokPunct
)

var sqlKeywordsBeforeParen = map[string]bool{
	"and": true, "or": true, "not": true, "in": true, "exists": true,
	kwCheck: true, "using": true, "where": true, "having": true, "filter": true,
	"values": true, "from": true, "on": true, "as": true, "when": true,
	"case": true, "then": true, "else": true, "distinct": true, "return": true,
}

type sqlTokenKind uint8

type sqlToken struct {
	kind sqlTokenKind
	text string
}

type tableRef struct {
	schema string
	table  string
}

func (r tableRef) normSchema() string {
	if r.schema == "" {
		return schemaPublic
	}
	return strings.ToLower(r.schema)
}

func (r tableRef) qualifiedKey() string {
	return r.normSchema() + "." + strings.ToLower(r.table)
}

func (t sqlToken) isIdent() bool {
	return t.kind == tokWord || t.kind == tokQuotedIdent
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

func parseIdentList(tokens []sqlToken) []string {
	items := splitTopLevelComma(tokens)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if len(item) > 0 && item[0].isIdent() {
			out = append(out, strings.ToLower(item[0].text))
		}
	}
	return out
}

func splitTopLevelComma(tokens []sqlToken) [][]sqlToken {
	var parts [][]sqlToken
	cur := make([]sqlToken, 0, len(tokens))
	depth := 0
	for _, tok := range tokens {
		switch tok.text {
		case "(", "[":
			depth++
		case ")", "]":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				parts = append(parts, cur)
				cur = nil
				continue
			}
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		parts = append(parts, cur)
	}
	return parts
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

func tokenizeSQL(s string) []sqlToken {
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
		tok, next := scanNextSQLToken(s, i)
		out = append(out, tok)
		i = next
	}
	return out
}

func skipSQLComment(s string, i int) (int, bool) {
	if s[i] == '-' && i+1 < len(s) && s[i+1] == '-' {
		i += 2
		for i < len(s) && s[i] != '\n' {
			i++
		}
		return i, true
	}
	if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
		return skipNestedBlockComment(s, i+2), true
	}
	return i, false
}

func skipNestedBlockComment(s string, i int) int {
	n := len(s)
	for depth := 1; i < n && depth > 0; {
		if s[i] == '/' && i+1 < n && s[i+1] == '*' {
			depth++
			i += 2
			continue
		}
		if s[i] == '*' && i+1 < n && s[i+1] == '/' {
			depth--
			i += 2
			continue
		}
		i++
	}
	return i
}

func scanNextSQLToken(s string, i int) (sqlToken, int) {
	c := s[i]
	n := len(s)
	switch {
	case c == '\'':
		return scanSingleQuotedToken(s, i)
	case c == '"':
		return scanDoubleQuotedToken(s, i)
	case c == '$':
		return scanDollarToken(s, i)
	case c >= '0' && c <= '9':
		j := i + 1
		for j < n && ((s[j] >= '0' && s[j] <= '9') || s[j] == '.') {
			j++
		}
		return sqlToken{kind: tokNumber, text: s[i:j]}, j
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
		return sqlToken{kind: tokWord, text: s[i:j]}, j
	}
	if op, width := matchMultiCharOp(s[i:]); width > 0 {
		return sqlToken{kind: tokPunct, text: op}, i + width
	}
	return sqlToken{kind: tokPunct, text: s[i : i+1]}, i + 1
}

func scanSingleQuotedToken(s string, i int) (sqlToken, int) {
	n := len(s)
	i++
	var sb strings.Builder
	for i < n {
		if s[i] == '\'' {
			i++
			if i < n && s[i] == '\'' {
				sb.WriteByte('\'')
				i++
				continue
			}
			break
		}
		sb.WriteByte(s[i])
		i++
	}
	return sqlToken{kind: tokString, text: sb.String()}, i
}

func scanDoubleQuotedToken(s string, i int) (sqlToken, int) {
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
	return sqlToken{kind: tokQuotedIdent, text: sb.String()}, i
}

func scanDollarToken(s string, i int) (sqlToken, int) {
	n := len(s)
	if tag, ok := matchDollarTag(s[i:]); ok {
		bodyStart := i + len(tag)
		endRel := strings.Index(s[bodyStart:], tag)
		if endRel >= 0 {
			return sqlToken{kind: tokDollarString, text: s[bodyStart : bodyStart+endRel]}, bodyStart + endRel + len(tag)
		}
		return sqlToken{kind: tokDollarString, text: s[bodyStart:]}, n
	}
	j := i + 1
	for j < n && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	return sqlToken{kind: tokPunct, text: s[i:j]}, j
}

func matchMultiCharOp(s string) (string, int) {
	for _, op := range []string{"::", "<>", "!=", "<=", ">=", "||", "->>", "->", "#>>", "#>", "@>", "<@", "!~*", "!~", "~*"} {
		if strings.HasPrefix(s, op) {
			return op, len(op)
		}
	}
	return "", 0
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

func formatTokens(tokens []sqlToken) string {
	var sb strings.Builder
	for i, tok := range tokens {
		rendered := renderSingleToken(tok)
		if i > 0 && needsSpaceBetween(tokens[i-1], tok, i == 1 || isUnaryPrefixPosition(tokens[i-2])) {
			sb.WriteByte(' ')
		}
		sb.WriteString(rendered)
	}
	return sb.String()
}

func renderSingleToken(tok sqlToken) string {
	switch tok.kind {
	case tokString:
		return "'" + strings.ReplaceAll(tok.text, "'", "''") + "'"
	case tokQuotedIdent:
		return `"` + strings.ReplaceAll(tok.text, `"`, `""`) + `"`
	case tokDollarString:
		return "$$" + tok.text + "$$"
	default:
		return tok.text
	}
}

func isUnaryPrefixPosition(prevPrev sqlToken) bool {
	switch prevPrev.text {
	case "(", "[", ",", "=", "<>", "!=", "<", "<=", ">", ">=":
		return true
	}
	return prevPrev.kind == tokWord && sqlKeywordsBeforeParen[strings.ToLower(prevPrev.text)]
}

func needsSpaceBetween(prev, curr sqlToken, prevWasAfterOp bool) bool {
	if isNoSpaceAfterToken(prev.text) || isNoSpaceBeforeToken(curr.text) {
		return false
	}
	if curr.text == "[" && (prev.isIdent() || prev.text == "]" || prev.text == ")") {
		return false
	}
	// Unary minus/plus right at the start of an expression or after an operator/open-paren.
	if (prev.text == "-" || prev.text == "+") && prevWasAfterOp && curr.kind == tokNumber {
		return false
	}
	if curr.text == "(" && prev.isIdent() {
		// Function calls omit space before '('; SQL keywords keep a space.
		return prev.kind == tokWord && sqlKeywordsBeforeParen[strings.ToLower(prev.text)]
	}
	return true
}

func isNoSpaceAfterToken(tok string) bool {
	return tok == "(" || tok == "[" || tok == "." || tok == "::"
}

func isNoSpaceBeforeToken(tok string) bool {
	return tok == ")" || tok == "]" || tok == "," || tok == ";" || tok == "." || tok == "::"
}
