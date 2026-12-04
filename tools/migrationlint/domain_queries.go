package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var pgSetReturningFuncs = []string{
	"unnest",
	"generate_series",
	"generate_subscripts",
	"jsonb_array_elements",
	"jsonb_array_elements_text",
	"jsonb_each",
	"jsonb_each_text",
	"jsonb_object_keys",
	"jsonb_to_record",
	"jsonb_to_recordset",
	"json_array_elements",
	"json_array_elements_text",
	"json_each",
	"json_each_text",
	"regexp_split_to_table",
	"string_to_table",
}

var scalarFromFuncs = []string{
	"extract",
	"trim",
	"btrim",
	"ltrim",
	"rtrim",
	"substring",
	"overlay",
}

// LintDomains enforces Check 2 (cross-domain table boundaries) and Check 3 (wildcard row serialization) across domainsDir.
func LintDomains(domainsDir string, cfg Config) ([]Violation, error) {
	root, err := os.OpenRoot(domainsDir)
	if err != nil {
		return nil, fmt.Errorf("open domains root %q: %w", domainsDir, err)
	}
	defer func() { _ = root.Close() }()

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("read domains dir %q: %w", domainsDir, err)
	}

	var violations []Violation
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		domainViolations, walkErr := lintDomainDir(root, domainsDir, entry.Name(), cfg)
		if walkErr != nil {
			return nil, walkErr
		}
		violations = append(violations, domainViolations...)
	}

	return violations, nil
}

func lintDomainDir(root *os.Root, domainsDir, domain string, cfg Config) ([]Violation, error) {
	var violations []Violation
	err := fs.WalkDir(root.FS(), domain, func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(filepath.Base(relPath), ".") {
				return fs.SkipDir
			}
			return nil
		}
		relPath = filepath.ToSlash(relPath)
		if !strings.HasSuffix(strings.ToLower(relPath), ".sql") || !strings.Contains(relPath, "/queries/") {
			return nil
		}
		rawBytes, readErr := root.ReadFile(relPath)
		if readErr != nil {
			return readErr
		}
		displayPath := filepath.ToSlash(filepath.Join(domainsDir, relPath))
		sqlText := string(rawBytes)
		violations = append(violations, checkWildcardRowSerialization(sqlText, displayPath)...)
		if domain != "_template" && strings.HasPrefix(relPath, domain+"/internal/store/queries/") {
			violations = append(violations, checkDomainQueryBoundaries(domain, sqlText, displayPath, cfg.domain(domain))...)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk domain %q: %w", domain, err)
	}
	return violations, nil
}

func checkDomainQueryBoundaries(domain, sqlText, displayPath string, policy domainPolicy) []Violation {
	tokens := tokenizeSQL(sqlText, true)
	stmts := splitTokensOnSemicolon(tokens)

	var violations []Violation
	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		cteNames := collectCTENames(stmt)
		refs := extractTableRefsFromTokens(stmt, true)
		for _, ref := range refs {
			if ref.schema == "" && cteNames[ref.table] {
				continue
			}
			expectedSchema := policy.Schema
			if ref.table == tableSysEventInbox {
				expectedSchema = schemaPublic
			}
			if normalizedSchema(ref.schema) != expectedSchema {
				if v, handled := checkMirrorCrossSchemaReadOnly(domain, stmt, ref, displayPath, policy); handled {
					if v != nil {
						violations = append(violations, *v)
					}
					continue
				}
				violations = append(violations, Violation{
					Check:   checkSchemaIsolation,
					File:    displayPath,
					Message: fmt.Sprintf("domain %q query must reference %q in schema %q", domain, ref.canonical(), expectedSchema),
				})
				continue
			}
			if ref.table == tableSysEventInbox || strings.HasPrefix(ref.table, policy.Prefix) {
				continue
			}
			violations = append(violations, Violation{
				Check: "check2_cross_domain_table",
				File:  displayPath,
				Message: fmt.Sprintf(
					"domain %q query references table %q outside allowed prefix %q (or shared \"sys_event_inbox\")",
					domain, ref.canonical(), policy.Prefix,
				),
			})
		}
	}
	return violations
}

func collectCTENames(stmt []sqlToken) map[string]bool {
	ctes := make(map[string]bool)
	for i := range stmt {
		if !isWord(stmt, i, "with") || (i > 0 && stmt[i-1].text != "(") {
			continue
		}
		j := i + 1
		if isWord(stmt, j, "recursive") {
			j++
		}
		for j < len(stmt) {
			cteName, nextIdx, ok := parseSingleCTEHeader(stmt, j)
			if !ok {
				break
			}
			ctes[cteName] = true
			if nextIdx < len(stmt) && stmt[nextIdx].text == "," {
				j = nextIdx + 1
				continue
			}
			break
		}
	}
	return ctes
}

func parseSingleCTEHeader(stmt []sqlToken, j int) (string, int, bool) {
	if j >= len(stmt) || !stmt[j].isIdent() {
		return "", j, false
	}
	cteName := strings.ToLower(stmt[j].text)
	j++
	if j < len(stmt) && stmt[j].text == "(" {
		closeIdx := findMatchingParen(stmt, j)
		if closeIdx < 0 {
			return "", j, false
		}
		j = closeIdx + 1
	}
	if !isWord(stmt, j, "as") {
		return "", j, false
	}
	j++
	if isWord(stmt, j, "not") {
		j++
	}
	if isWord(stmt, j, "materialized") {
		j++
	}
	if j >= len(stmt) || stmt[j].text != "(" {
		return "", j, false
	}
	closeIdx := findMatchingParen(stmt, j)
	if closeIdx < 0 {
		return "", j, false
	}
	return cteName, closeIdx + 1, true
}

func extractTableRefsFromTokens(tokens []sqlToken, atStmtBoundary bool) []tableRef {
	stmtStarts := computeStmtStarts(tokens, atStmtBoundary)
	inDeleteOrMerge := isDeleteOrMergeStmt(tokens, stmtStarts)
	var refs []tableRef

	for i := 0; i < len(tokens); i++ {
		if tokens[i].text == "(" {
			if nested, nextIdx, ok := extractParenTableRefs(tokens, i); ok {
				refs = append(refs, nested...)
				i = nextIdx
				continue
			}
		}
		matched, nextIdx, ok := matchClauseTableRefs(tokens, i, stmtStarts, inDeleteOrMerge)
		if ok {
			refs = append(refs, matched...)
			i = nextIdx - 1
		}
	}

	return refs
}

func computeStmtStarts(tokens []sqlToken, atStmtBoundary bool) map[int]bool {
	if !atStmtBoundary || len(tokens) == 0 {
		return nil
	}
	starts := make(map[int]bool, 2)
	idx := skipExplainPrefix(tokens, 0)
	if idx >= len(tokens) {
		return starts
	}
	starts[idx] = true
	if isWord(tokens, idx, "with") {
		if afterCTE := skipWithCTEHeaders(tokens, idx); afterCTE < len(tokens) {
			starts[afterCTE] = true
		}
	}
	return starts
}

func skipExplainPrefix(tokens []sqlToken, idx int) int {
	if !isWord(tokens, idx, "explain") {
		return idx
	}
	idx++
	if idx < len(tokens) && tokens[idx].text == "(" {
		if closeIdx := findMatchingParen(tokens, idx); closeIdx > idx {
			idx = closeIdx + 1
		}
	}
	for idx < len(tokens) && (isWord(tokens, idx, "analyze") || isWord(tokens, idx, "verbose")) {
		idx++
	}
	return idx
}

func skipWithCTEHeaders(tokens []sqlToken, withIdx int) int {
	j := withIdx + 1
	if isWord(tokens, j, "recursive") {
		j++
	}
	for j < len(tokens) {
		_, nextIdx, ok := parseSingleCTEHeader(tokens, j)
		if !ok {
			return j
		}
		j = nextIdx
		if j < len(tokens) && tokens[j].text == "," {
			j++
			continue
		}
		break
	}
	return j
}

func isDeleteOrMergeStmt(tokens []sqlToken, stmtStarts map[int]bool) bool {
	for idx := range stmtStarts {
		if isWord(tokens, idx, "delete") || isWord(tokens, idx, "merge") {
			return true
		}
	}
	return false
}

func extractParenTableRefs(tokens []sqlToken, openIdx int) ([]tableRef, int, bool) {
	closeIdx := findMatchingParen(tokens, openIdx)
	if closeIdx <= openIdx {
		return nil, openIdx, false
	}
	prevFunc := ""
	if openIdx > 0 && tokens[openIdx-1].isIdent() {
		prevFunc = strings.ToLower(tokens[openIdx-1].text)
	}
	if slices.Contains(scalarFromFuncs, prevFunc) {
		return nil, closeIdx, true
	}
	return extractTableRefsFromTokens(tokens[openIdx+1:closeIdx], true), closeIdx, true
}

func matchClauseTableRefs(tokens []sqlToken, i int, stmtStarts map[int]bool, inDeleteOrMerge bool) ([]tableRef, int, bool) {
	if tokens[i].kind != tokWord {
		return nil, i, false
	}
	switch strings.ToLower(tokens[i].text) {
	case "from":
		if i > 0 && isWord(tokens, i-1, "distinct") {
			return nil, i, false
		}
		refs, nextIdx := extractFromClause(tokens, i+1, inDeleteOrMerge)
		return refs, nextIdx, true
	case sqlKwUsing:
		if !inDeleteOrMerge {
			return nil, i, false
		}
		refs, nextIdx := extractFromClause(tokens, i+1, false)
		return refs, nextIdx, true
	case "join":
		refs, nextIdx := parseFromItem(tokens, i+1)
		return refs, nextIdx, len(refs) > 0
	case sqlKwInto:
		if i > 0 && (isWord(tokens, i-1, "insert") || isWord(tokens, i-1, "merge")) {
			if ref, nextIdx, ok := readTableRef(tokens, i+1); ok {
				return []tableRef{ref}, nextIdx, true
			}
		}
	case sqlKwUpdate:
		return matchUpdateTarget(tokens, i, stmtStarts)
	case sqlKwTruncate, sqlKwLock:
		return matchTableListStatement(tokens, i, stmtStarts)
	}
	return nil, i, false
}

func matchUpdateTarget(tokens []sqlToken, i int, stmtStarts map[int]bool) ([]tableRef, int, bool) {
	if !stmtStarts[i] {
		return nil, i, false
	}
	j := i + 1
	if isWord(tokens, j, "only") {
		j++
	}
	ref, nextIdx, ok := readTableRef(tokens, j)
	if !ok {
		return nil, i, false
	}
	return []tableRef{ref}, nextIdx, true
}

func matchTableListStatement(tokens []sqlToken, i int, stmtStarts map[int]bool) ([]tableRef, int, bool) {
	if !stmtStarts[i] {
		return nil, i, false
	}
	k := i + 1
	if isWord(tokens, k, "table") {
		k++
	}
	var refs []tableRef
	for k < len(tokens) {
		if isWord(tokens, k, "only") {
			k++
		}
		ref, nextIdx, ok := readTableRef(tokens, k)
		if !ok {
			break
		}
		refs = append(refs, ref)
		k = nextIdx
		if k < len(tokens) && tokens[k].text == "*" {
			k++
		}
		if k >= len(tokens) || tokens[k].text != "," {
			break
		}
		k++
	}
	return refs, k, len(refs) > 0
}

func extractFromClause(tokens []sqlToken, idx int, stopAtUsing bool) ([]tableRef, int) {
	refs, idx := parseFromItem(tokens, idx)
	for idx < len(tokens) {
		if isFromClauseTerminator(tokens, idx, stopAtUsing) {
			break
		}
		switch {
		case tokens[idx].text == ",":
			var more []tableRef
			more, idx = parseFromItem(tokens, idx+1)
			refs = append(refs, more...)
		case isWord(tokens, idx, "join"):
			var more []tableRef
			more, idx = parseFromItem(tokens, idx+1)
			refs = append(refs, more...)
		case tokens[idx].text == "(":
			if nested, closeIdx, ok := extractParenTableRefs(tokens, idx); ok {
				refs = append(refs, nested...)
				idx = closeIdx + 1
			} else {
				idx++
			}
		default:
			idx++
		}
	}
	return refs, idx
}

func isFromClauseTerminator(tokens []sqlToken, idx int, stopAtUsing bool) bool {
	tok := tokens[idx]
	if tok.kind != tokWord {
		return false
	}
	switch strings.ToLower(tok.text) {
	case "where", "group", "having", "window", "order", "limit", "offset",
		"fetch", "for", "union", "intersect", "except", "returning",
		"set", "values", sqlKwInto, "when":
		return true
	case sqlKwUsing:
		return stopAtUsing || idx+1 >= len(tokens) || tokens[idx+1].text != "("
	default:
		return false
	}
}

func parseFromItem(tokens []sqlToken, idx int) ([]tableRef, int) {
	for idx < len(tokens) && (isWord(tokens, idx, "only") || isWord(tokens, idx, "lateral")) {
		idx++
	}
	if idx >= len(tokens) {
		return nil, idx
	}
	if tokens[idx].text == "(" {
		if nested, closeIdx, ok := extractParenTableRefs(tokens, idx); ok {
			return nested, closeIdx + 1
		}
		return nil, idx + 1
	}
	ref, nextIdx, ok := readTableRef(tokens, idx)
	if !ok {
		return nil, idx
	}
	if nextIdx < len(tokens) && tokens[nextIdx].text == "(" {
		argRefs, closeIdx, parenOK := extractParenTableRefs(tokens, nextIdx)
		endIdx := nextIdx
		if parenOK {
			endIdx = closeIdx + 1
		}
		if ref.schema == "" && slices.Contains(pgSetReturningFuncs, ref.table) {
			return argRefs, endIdx
		}
		return append([]tableRef{ref}, argRefs...), endIdx
	}
	return []tableRef{ref}, nextIdx
}

// checkMirrorCrossSchemaReadOnly implements Open-Core Route A three-tier cross-schema access:
// a non-public (e.g. cloud) mirror domain may run pure read-only SELECT queries against explicitly
// qualified public.<same_prefix>* tables (zero hardcoded table whitelists), while forbidding writes,
// data-modifying CTEs, row locks, and wildcard projections.
func checkMirrorCrossSchemaReadOnly(
	domain string,
	stmt []sqlToken,
	ref tableRef,
	displayPath string,
	policy domainPolicy,
) (*Violation, bool) {
	if policy.Schema == schemaPublic || ref.schema != schemaPublic || !strings.HasPrefix(ref.table, policy.Prefix) {
		return nil, false
	}
	if !isPureReadOnlySelectStmt(stmt) {
		return &Violation{
			Check:   checkSchemaIsolation,
			File:    displayPath,
			Message: fmt.Sprintf("domain %q mirror reference to %q must be a pure read-only SELECT without DML or data-modifying CTEs", domain, ref.canonical()),
		}, true
	}
	if hasRowLockClause(stmt) {
		return &Violation{
			Check:   checkSchemaIsolation,
			File:    displayPath,
			Message: fmt.Sprintf("domain %q mirror read of %q must not use row locks (FOR UPDATE / FOR SHARE)", domain, ref.canonical()),
		}, true
	}
	if hasWildcardSelectProjection(stmt) {
		return &Violation{
			Check:   checkSchemaIsolation,
			File:    displayPath,
			Message: fmt.Sprintf("domain %q mirror read of %q must use explicit column projection (no SELECT * or alias.*)", domain, ref.canonical()),
		}, true
	}
	return nil, true
}

func isPureReadOnlySelectStmt(stmt []sqlToken) bool {
	starts := computeStmtStarts(stmt, true)
	hasSelectOrValues := false
	for idx := range starts {
		if isWord(stmt, idx, "select") || isWord(stmt, idx, "values") {
			hasSelectOrValues = true
		}
		if isDMLStartKeyword(stmt, idx) {
			return false
		}
	}
	if !hasSelectOrValues {
		return false
	}
	for i := range stmt {
		if (i == 0 || stmt[i-1].text == "(") && isDMLStartKeyword(stmt, i) {
			return false
		}
	}
	return true
}

func isDMLStartKeyword(stmt []sqlToken, idx int) bool {
	if idx < 0 || idx >= len(stmt) || stmt[idx].kind != tokWord {
		return false
	}
	switch strings.ToLower(stmt[idx].text) {
	case "insert", sqlKwUpdate, "delete", "merge", sqlKwTruncate, sqlKwLock:
		return true
	default:
		return false
	}
}

func hasRowLockClause(stmt []sqlToken) bool {
	for i := range stmt {
		if !isWord(stmt, i, "for") {
			continue
		}
		if isWord(stmt, i+1, sqlKwUpdate) || isWord(stmt, i+1, "share") {
			return true
		}
		if isWord(stmt, i+1, "key") && isWord(stmt, i+2, "share") {
			return true
		}
		if isWord(stmt, i+1, "no") && isWord(stmt, i+2, "key") && isWord(stmt, i+3, sqlKwUpdate) {
			return true
		}
	}
	return false
}

func hasWildcardSelectProjection(stmt []sqlToken) bool {
	for i := range stmt {
		if stmt[i].text != "*" || i == 0 {
			continue
		}
		if stmt[i-1].text == "." {
			return true
		}
		if isWord(stmt, i-1, "select") || isWord(stmt, i-1, "distinct") || stmt[i-1].text == "," {
			return true
		}
		if stmt[i-1].text == ")" && isDistinctOnCloseParen(stmt, i-1) {
			return true
		}
	}
	return false
}

func isDistinctOnCloseParen(stmt []sqlToken, closeIdx int) bool {
	depth := 0
	for j := closeIdx; j >= 0; j-- {
		switch stmt[j].text {
		case ")":
			depth++
		case "(":
			depth--
			if depth == 0 {
				return j >= 2 && isWord(stmt, j-1, "on") && isWord(stmt, j-2, "distinct")
			}
		}
	}
	return false
}
