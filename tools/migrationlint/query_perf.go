package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/felinics/memoh/v2/tools/internal/sqllex"
)

const (
	checkCodeReadOnlyQueryNoDML     = "check_readonly_query_no_dml"
	checkCodeScannerNoOffset        = "check_scanner_no_offset"
	checkCodeRetentionDeleteBounded = "check_retention_delete_bounded"

	allowDMLInReadDirective       = "migrationlint:allow-dml-in-read"
	allowOffsetDirective          = "migrationlint:allow-offset"
	allowUnboundedDeleteDirective = "migrationlint:allow-unbounded-delete"
)

var (
	readOnlyQueryPrefixes = []string{"Get", "List", "Find", "Count"}
	retentionNamePrefixes = []string{
		"Purge",
		"Expire",
		"Prune",
		"Cleanup",
		"CleanUp",
		"DeleteExpired",
		"DeleteOld",
		"DeleteAged",
		"DeleteStale",
	}
)

func checkDomainQueryPerformance(sqlText, displayPath string) []Violation {
	blocks := splitSQLStatementBlocks(sqlText)
	var violations []Violation
	for _, block := range blocks {
		tokens := sqllex.Tokenize(block.rawSQL, queryLexOpts)
		if len(tokens) == 0 {
			continue
		}
		queryName := extractSQLCQueryName(block.headerComments)
		violations = append(violations, checkReadOnlyQueryNoDML(block, queryName, tokens, displayPath)...)
		violations = append(violations, checkScannerNoOffset(block, queryName, tokens, displayPath)...)
		violations = append(violations, checkRetentionDeleteBounded(block, queryName, tokens, displayPath)...)
	}
	return violations
}

func checkReadOnlyQueryNoDML(block sqlStatementBlock, queryName string, tokens []sqllex.Token, displayPath string) []Violation {
	if !hasReadOnlyQueryPrefix(queryName) {
		return nil
	}
	if hasWhitelistDirective(block.headerComments, allowDMLInReadDirective) {
		return nil
	}
	dmlKw := findForbiddenReadDML(tokens)
	if dmlKw == "" {
		return nil
	}
	return []Violation{{
		Check: checkCodeReadOnlyQueryNoDML,
		File:  displayPath,
		Message: fmt.Sprintf(
			"read-named query %q must not contain %s DML (annotate with \"-- %s <reason>\" if intentionally mutating)",
			queryName, dmlKw, allowDMLInReadDirective,
		),
	}}
}

func hasReadOnlyQueryPrefix(queryName string) bool {
	for _, prefix := range readOnlyQueryPrefixes {
		if strings.HasPrefix(queryName, prefix) {
			return true
		}
	}
	return false
}

func findForbiddenReadDML(tokens []sqllex.Token) string {
	starts := computeStmtStarts(tokens, true)
	for idx := range starts {
		if kw := readDMLKeyword(tokens, idx); kw != "" {
			return kw
		}
	}
	for _, body := range extractAllCTEBodies(tokens) {
		if kw := findForbiddenReadDML(body); kw != "" {
			return kw
		}
	}
	for i := range tokens {
		if i > 0 && tokens[i-1].Text == "(" && isParenthesizedDMLStart(tokens, i) {
			return strings.ToUpper(tokens[i].Text)
		}
	}
	return ""
}

func readDMLKeyword(tokens []sqllex.Token, idx int) string {
	if idx < 0 || idx >= len(tokens) || tokens[idx].Kind != sqllex.KindWord {
		return ""
	}
	switch strings.ToLower(tokens[idx].Text) {
	case sqlKwInsert, sqlKwUpdate, sqlKwDelete, sqlKwMerge:
		return strings.ToUpper(tokens[idx].Text)
	default:
		return ""
	}
}

func isParenthesizedDMLStart(tokens []sqllex.Token, idx int) bool {
	if idx < 0 || idx >= len(tokens) || tokens[idx].Kind != sqllex.KindWord {
		return false
	}
	switch strings.ToLower(tokens[idx].Text) {
	case sqlKwInsert, sqlKwMerge:
		return sqllex.IsWord(tokens, idx+1, sqlKwInto)
	case sqlKwDelete:
		return sqllex.IsWord(tokens, idx+1, sqlKwFrom)
	case sqlKwUpdate:
		if idx == 0 || tokens[idx-1].Text != "(" {
			return false
		}
		closeIdx := sqllex.FindMatchingParen(tokens, idx-1)
		if closeIdx <= idx {
			return false
		}
		return hasTopLevelWord(tokens[idx+1:closeIdx], "set")
	default:
		return false
	}
}

func extractAllCTEBodies(tokens []sqllex.Token) [][]sqllex.Token {
	var bodies [][]sqllex.Token
	for i := range tokens {
		if !sqllex.IsWord(tokens, i, sqlKwWith) || (i > 0 && tokens[i-1].Text != "(") {
			continue
		}
		j := i + 1
		if sqllex.IsWord(tokens, j, "recursive") {
			j++
		}
		for j < len(tokens) {
			body, nextIdx, ok := parseSingleCTEBody(tokens, j)
			if !ok {
				break
			}
			bodies = append(bodies, body)
			if nextIdx < len(tokens) && tokens[nextIdx].Text == "," {
				j = nextIdx + 1
				continue
			}
			break
		}
	}
	return bodies
}

func parseSingleCTEBody(stmt []sqllex.Token, j int) ([]sqllex.Token, int, bool) {
	if j >= len(stmt) || !stmt[j].IsIdent() {
		return nil, j, false
	}
	j++
	if j < len(stmt) && stmt[j].Text == "(" {
		closeIdx := sqllex.FindMatchingParen(stmt, j)
		if closeIdx < 0 {
			return nil, j, false
		}
		j = closeIdx + 1
	}
	if !sqllex.IsWord(stmt, j, "as") {
		return nil, j, false
	}
	j++
	if sqllex.IsWord(stmt, j, "not") {
		j++
	}
	if sqllex.IsWord(stmt, j, "materialized") {
		j++
	}
	if j >= len(stmt) || stmt[j].Text != "(" {
		return nil, j, false
	}
	closeIdx := sqllex.FindMatchingParen(stmt, j)
	if closeIdx < 0 {
		return nil, j, false
	}
	return stmt[j+1 : closeIdx], closeIdx + 1, true
}

func checkScannerNoOffset(block sqlStatementBlock, queryName string, tokens []sqllex.Token, displayPath string) []Violation {
	if !hasOffsetKeyword(tokens) {
		return nil
	}
	if hasWhitelistDirective(block.headerComments, allowOffsetDirective) {
		return nil
	}
	label := "query"
	if queryName != "" {
		label = fmt.Sprintf("query %q", queryName)
	}
	return []Violation{{
		Check: checkCodeScannerNoOffset,
		File:  displayPath,
		Message: fmt.Sprintf(
			"%s uses OFFSET pagination; use keyset cursor pagination instead (or annotate with \"-- %s <reason>\")",
			label, allowOffsetDirective,
		),
	}}
}

func hasOffsetKeyword(tokens []sqllex.Token) bool {
	for i := range tokens {
		if !sqllex.IsWord(tokens, i, "offset") {
			continue
		}
		if i > 0 && tokens[i-1].Text == "." {
			continue
		}
		if isInsideSQLCArgMacro(tokens, i) {
			continue
		}
		return true
	}
	return false
}

func isInsideSQLCArgMacro(tokens []sqllex.Token, idx int) bool {
	return idx >= 4 &&
		tokens[idx-1].Text == "(" &&
		(sqllex.IsWord(tokens, idx-2, "arg") || sqllex.IsWord(tokens, idx-2, "narg")) &&
		tokens[idx-3].Text == "." &&
		sqllex.IsWord(tokens, idx-4, "sqlc")
}

func checkRetentionDeleteBounded(block sqlStatementBlock, queryName string, tokens []sqllex.Token, displayPath string) []Violation {
	if !isDeleteQuery(tokens) {
		return nil
	}
	if hasWhitelistDirective(block.headerComments, allowUnboundedDeleteDirective) {
		return nil
	}
	byName := hasRetentionDeletePrefix(queryName)
	byRange := !byName && hasRangeOrTimePredicate(tokens) && !isSingleEntityEqualityDelete(tokens)
	if !byName && !byRange {
		return nil
	}
	if hasBoundedDeleteLimit(tokens) {
		return nil
	}
	label := "DELETE query"
	if queryName != "" {
		label = fmt.Sprintf("DELETE query %q", queryName)
	}
	return []Violation{{
		Check: checkCodeRetentionDeleteBounded,
		File:  displayPath,
		Message: fmt.Sprintf(
			"bulk/retention %s must bound batch size with LIMIT (e.g., WHERE id/ctid IN (SELECT ... LIMIT ...) or CTE WITH doomed AS (SELECT ... LIMIT ...); or annotate with \"-- %s <reason>\")",
			label, allowUnboundedDeleteDirective,
		),
	}}
}

func isDeleteQuery(tokens []sqllex.Token) bool {
	for idx := range computeStmtStarts(tokens, true) {
		if sqllex.IsWord(tokens, idx, sqlKwDelete) {
			return true
		}
	}
	return slices.ContainsFunc(extractAllCTEBodies(tokens), isDeleteQuery)
}

func hasRetentionDeletePrefix(queryName string) bool {
	for _, prefix := range retentionNamePrefixes {
		if strings.HasPrefix(queryName, prefix) {
			return true
		}
	}
	return false
}

func hasRangeOrTimePredicate(tokens []sqllex.Token) bool {
	for i, tok := range tokens {
		if tok.Kind == sqllex.KindPunct {
			switch tok.Text {
			case "<", "<=", ">", ">=":
				return true
			}
		}
		if sqllex.IsWord(tokens, i, "interval") || sqllex.IsWord(tokens, i, "between") {
			return true
		}
	}
	return false
}

func isSingleEntityEqualityDelete(tokens []sqllex.Token) bool {
	delIdx := findTopLevelDeleteStart(tokens)
	if delIdx < 0 {
		return false
	}
	whereClause := extractDeleteWhereClause(tokens[delIdx:])
	whereClause = unwrapOuterParens(whereClause)
	if len(whereClause) == 0 || hasTopLevelWord(whereClause, "or") {
		return false
	}
	for _, conjunct := range splitTopLevelWord(whereClause, "and") {
		if isEntityKeyEqualityConjunct(unwrapOuterParens(conjunct)) {
			return true
		}
	}
	return false
}

func findTopLevelDeleteStart(tokens []sqllex.Token) int {
	for idx := range computeStmtStarts(tokens, true) {
		if sqllex.IsWord(tokens, idx, sqlKwDelete) {
			return idx
		}
	}
	return -1
}

func extractDeleteWhereClause(delTokens []sqllex.Token) []sqllex.Token {
	depth := 0
	whereStart := -1
	for i := range delTokens {
		switch delTokens[i].Text {
		case "(":
			depth++
			continue
		case ")":
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if whereStart < 0 && sqllex.IsWord(delTokens, i, "where") {
			whereStart = i + 1
			continue
		}
		if whereStart >= 0 && sqllex.IsWord(delTokens, i, "returning") {
			return delTokens[whereStart:i]
		}
	}
	if whereStart < 0 {
		return nil
	}
	return delTokens[whereStart:]
}

func unwrapOuterParens(tokens []sqllex.Token) []sqllex.Token {
	for len(tokens) >= 2 && tokens[0].Text == "(" && sqllex.FindMatchingParen(tokens, 0) == len(tokens)-1 {
		tokens = tokens[1 : len(tokens)-1]
	}
	return tokens
}

func hasTopLevelWord(tokens []sqllex.Token, wordLower string) bool {
	depth := 0
	for i := range tokens {
		switch tokens[i].Text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && sqllex.IsWord(tokens, i, wordLower) {
				return true
			}
		}
	}
	return false
}

func splitTopLevelWord(tokens []sqllex.Token, wordLower string) [][]sqllex.Token {
	var parts [][]sqllex.Token
	depth := 0
	start := 0
	for i := range tokens {
		switch tokens[i].Text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && sqllex.IsWord(tokens, i, wordLower) {
				if i > start {
					parts = append(parts, tokens[start:i])
				}
				start = i + 1
			}
		}
	}
	if start < len(tokens) {
		parts = append(parts, tokens[start:])
	}
	return parts
}

func isEntityKeyEqualityConjunct(conjunct []sqllex.Token) bool {
	eqIdx := findTopLevelEquals(conjunct)
	if eqIdx <= 0 || eqIdx >= len(conjunct)-1 {
		return false
	}
	lhs := conjunct[:eqIdx]
	rhs := conjunct[eqIdx+1:]
	return (isEntityKeyColExpr(lhs) && isScalarParamOrLiteralExpr(rhs)) ||
		(isEntityKeyColExpr(rhs) && isScalarParamOrLiteralExpr(lhs))
}

func findTopLevelEquals(tokens []sqllex.Token) int {
	depth := 0
	for i := range tokens {
		switch tokens[i].Text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		case "=":
			if depth == 0 && tokens[i].Kind == sqllex.KindPunct {
				return i
			}
		}
	}
	return -1
}

func isEntityKeyColExpr(expr []sqllex.Token) bool {
	expr = unwrapOuterParens(expr)
	var col string
	switch {
	case len(expr) == 1 && expr[0].IsIdent():
		col = strings.ToLower(expr[0].Text)
	case len(expr) == 3 && expr[0].IsIdent() && expr[1].Text == "." && expr[2].IsIdent():
		col = strings.ToLower(expr[2].Text)
	default:
		return false
	}
	switch col {
	case "id", "ctid", "key", "code", "slug", "handle", "email", "email_normalized":
		return true
	}
	return strings.HasSuffix(col, "_id") ||
		strings.HasSuffix(col, "_key") ||
		strings.HasSuffix(col, "_sha256") ||
		strings.HasSuffix(col, "_hmac")
}

func isScalarParamOrLiteralExpr(expr []sqllex.Token) bool {
	expr = unwrapOuterParens(expr)
	if len(expr) == 0 {
		return false
	}
	end := stripTrailingTypeCasts(expr)
	base := unwrapOuterParens(expr[:end])
	if len(base) == 1 {
		tok := base[0]
		if tok.Kind == sqllex.KindString || tok.Kind == sqllex.KindNumber {
			return true
		}
		return tok.Kind == sqllex.KindPunct && len(tok.Text) >= 2 && tok.Text[0] == '$'
	}
	return isSQLCParamExpr(base)
}

func stripTrailingTypeCasts(expr []sqllex.Token) int {
	end := len(expr)
	for end >= 3 {
		castIdx := end - 2
		if expr[castIdx].Text == "[" && end >= 5 {
			castIdx -= 2
		}
		if castIdx > 0 && expr[castIdx].Text == "::" {
			end = castIdx
			continue
		}
		break
	}
	return end
}

func isSQLCParamExpr(tokens []sqllex.Token) bool {
	return len(tokens) >= 6 &&
		sqllex.IsWord(tokens, 0, "sqlc") &&
		tokens[1].Text == "." &&
		(sqllex.IsWord(tokens, 2, "arg") || sqllex.IsWord(tokens, 2, "narg")) &&
		tokens[3].Text == "(" &&
		sqllex.FindMatchingParen(tokens, 3) == len(tokens)-1
}

func hasBoundedDeleteLimit(tokens []sqllex.Token) bool {
	if slices.ContainsFunc(extractAllCTEBodies(tokens), isCTEBodyBounded) {
		return true
	}
	delIdx := findTopLevelDeleteStart(tokens)
	if delIdx < 0 {
		return false
	}
	delTokens := tokens[delIdx:]
	if hasBoundedUsingSubquery(delTokens) {
		return true
	}
	whereClause := unwrapOuterParens(extractDeleteWhereClause(delTokens))
	if len(whereClause) == 0 || hasTopLevelWord(whereClause, "or") {
		return false
	}
	return hasBoundedInOrAnySubquery(whereClause)
}

func isCTEBodyBounded(body []sqllex.Token) bool {
	if hasTopLevelBound(body) {
		return true
	}
	return isDeleteQuery(body) && hasBoundedDeleteLimit(body)
}

func hasBoundedUsingSubquery(delTokens []sqllex.Token) bool {
	depth := 0
	for i := range delTokens {
		switch delTokens[i].Text {
		case "(":
			depth++
			continue
		case ")":
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if sqllex.IsWord(delTokens, i, "where") || sqllex.IsWord(delTokens, i, "returning") {
			return false
		}
		if sqllex.IsWord(delTokens, i, sqlKwUsing) && i+1 < len(delTokens) && delTokens[i+1].Text == "(" {
			closeIdx := sqllex.FindMatchingParen(delTokens, i+1)
			if closeIdx > i+1 && hasTopLevelBound(delTokens[i+2:closeIdx]) {
				return true
			}
		}
	}
	return false
}

func hasBoundedInOrAnySubquery(whereTokens []sqllex.Token) bool {
	for _, conjunct := range splitTopLevelWord(whereTokens, "and") {
		if conjunctHasBoundedSubquery(unwrapOuterParens(conjunct)) {
			return true
		}
	}
	return false
}

func conjunctHasBoundedSubquery(conjunct []sqllex.Token) bool {
	depth := 0
	for i := range conjunct {
		if conjunct[i].Text == "(" {
			if depth == 0 && i > 0 && (sqllex.IsWord(conjunct, i-1, "in") || sqllex.IsWord(conjunct, i-1, "any")) {
				closeIdx := sqllex.FindMatchingParen(conjunct, i)
				if closeIdx > i && checkInOrAnyBodyBounded(conjunct[i+1:closeIdx]) {
					return true
				}
			}
			depth++
		} else if conjunct[i].Text == ")" && depth > 0 {
			depth--
		}
	}
	return false
}

func checkInOrAnyBodyBounded(body []sqllex.Token) bool {
	if hasTopLevelBound(body) {
		return true
	}
	if sqllex.IsWord(body, 0, "array") && len(body) >= 3 && body[1].Text == "(" {
		closeIdx := sqllex.FindMatchingParen(body, 1)
		if closeIdx > 1 && hasTopLevelBound(body[2:closeIdx]) {
			return true
		}
	}
	return false
}

func hasTopLevelBound(subquery []sqllex.Token) bool {
	depth := 0
	for i := range subquery {
		switch subquery[i].Text {
		case "(":
			depth++
			continue
		case ")":
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if sqllex.IsWord(subquery, i, "limit") &&
			i+1 < len(subquery) &&
			!sqllex.IsWord(subquery, i+1, "all") &&
			!sqllex.IsWord(subquery, i+1, "null") {
			return true
		}
		if sqllex.IsWord(subquery, i, "fetch") &&
			(sqllex.IsWord(subquery, i+1, "first") || sqllex.IsWord(subquery, i+1, "next")) {
			return true
		}
	}
	return false
}
