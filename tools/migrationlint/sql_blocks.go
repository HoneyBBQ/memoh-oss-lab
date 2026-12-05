package main

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const sqlcNameDirectivePrefix = "name:"

type sqlStatementBlock struct {
	headerComments []string
	rawSQL         string
}

func splitSQLStatementBlocks(sqlText string) []sqlStatementBlock {
	var blocks []sqlStatementBlock
	n := len(sqlText)
	for i := 0; i < n; {
		var headerComments []string
		headerComments, i = scanLeadingHeader(sqlText, i)
		if i >= n {
			break
		}
		if sqlText[i] == ';' {
			i = skipAfterSemicolon(sqlText, i)
			continue
		}
		end := scanStatementEnd(sqlText, i)
		if raw := strings.TrimSpace(sqlText[i:end]); raw != "" {
			blocks = append(blocks, sqlStatementBlock{
				headerComments: headerComments,
				rawSQL:         raw,
			})
		}
		if end < n && sqlText[end] == ';' {
			i = skipAfterSemicolon(sqlText, end)
		} else {
			i = end
		}
	}
	return blocks
}

func scanLeadingHeader(s string, i int) ([]string, int) {
	var comments []string
	n := len(s)
	sawOnLine := false
	for i < n {
		switch s[i] {
		case ' ', '\t', '\r':
			i++
		case '\n':
			if !sawOnLine && extractSQLCQueryName(comments) == "" {
				comments = nil
			}
			sawOnLine = false
			i++
		case '-':
			if i+1 < n && s[i+1] == '-' {
				end := skipLineEnd(s, i+2)
				comments = append(comments, strings.TrimSpace(s[i:end]))
				sawOnLine = true
				i = end
				continue
			}
			return comments, i
		case '/':
			if i+1 < n && s[i+1] == '*' {
				i = skipNestedBlockComment(s, i+2)
				sawOnLine = true
				continue
			}
			return comments, i
		default:
			return comments, i
		}
	}
	return comments, i
}

func skipAfterSemicolon(s string, semiIdx int) int {
	n := len(s)
	i := semiIdx + 1
	for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	if i+1 < n && s[i] == '-' && s[i+1] == '-' {
		i = skipLineEnd(s, i+2)
	}
	if i < n && s[i] == '\n' {
		i++
	}
	return i
}

func scanStatementEnd(s string, i int) int {
	n := len(s)
	for i < n {
		switch s[i] {
		case ';':
			return i
		case '\'':
			i = skipSingleQuotedLiteral(s, i)
		case '"':
			i = skipDoubleQuotedLiteral(s, i)
		case '-':
			if i+1 < n && s[i+1] == '-' {
				i = skipLineEnd(s, i+2)
			} else {
				i++
			}
		case '/':
			if i+1 < n && s[i+1] == '*' {
				i = skipNestedBlockComment(s, i+2)
			} else {
				i++
			}
		case '$':
			if tag, ok := matchSQLDollarTag(s[i:]); ok {
				i = skipDollarQuotedBody(s, i, tag)
			} else {
				i++
			}
		default:
			i++
		}
	}
	return n
}

func extractSQLCQueryName(comments []string) string {
	for _, line := range comments {
		after, ok := strings.CutPrefix(strings.TrimSpace(line), "--")
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(after)
		rest, hasName := strings.CutPrefix(trimmed, sqlcNameDirectivePrefix)
		if !hasName {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			return fields[0]
		}
	}
	return ""
}

func hasWhitelistDirective(comments []string, directive string) bool {
	for _, line := range comments {
		after, ok := strings.CutPrefix(strings.TrimSpace(line), "--")
		if !ok {
			continue
		}
		rest, matched := strings.CutPrefix(strings.TrimSpace(after), directive)
		if !matched || rest == "" {
			continue
		}
		if rest[0] == ':' {
			rest = rest[1:]
		} else if rest[0] != ' ' && rest[0] != '\t' {
			continue
		}
		if strings.TrimSpace(rest) != "" {
			return true
		}
	}
	return false
}

func skipLineEnd(s string, i int) int {
	for i < len(s) && s[i] != '\n' {
		i++
	}
	return i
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

func skipSingleQuotedLiteral(s string, i int) int {
	n := len(s)
	i++
	for i < n {
		if s[i] == '\'' {
			i++
			if i < n && s[i] == '\'' {
				i++
				continue
			}
			break
		}
		i++
	}
	return i
}

func skipDoubleQuotedLiteral(s string, i int) int {
	n := len(s)
	i++
	for i < n {
		if s[i] == '"' {
			i++
			if i < n && s[i] == '"' {
				i++
				continue
			}
			break
		}
		i++
	}
	return i
}

func skipDollarQuotedBody(s string, i int, tag string) int {
	bodyStart := i + len(tag)
	endRel := strings.Index(s[bodyStart:], tag)
	if endRel < 0 {
		return len(s)
	}
	return bodyStart + endRel + len(tag)
}

func matchSQLDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	r, w := utf8.DecodeRuneInString(s[1:])
	if r == utf8.RuneError || (!unicode.IsLetter(r) && r != '_') {
		return "", false
	}
	for i := 1 + w; i < len(s); {
		if s[i] == '$' {
			return s[:i+1], true
		}
		cr, cw := utf8.DecodeRuneInString(s[i:])
		if cr == utf8.RuneError || (!unicode.IsLetter(cr) && !unicode.IsDigit(cr) && cr != '_') {
			return "", false
		}
		i += cw
	}
	return "", false
}
