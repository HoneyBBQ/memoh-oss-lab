// Package main implements the Memoh Cloud 2.0 SQL migration and cross-domain query boundary linter.
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	reLockTimeout      = regexp.MustCompile(`(?i)\block_timeout\b`)
	reStatementTimeout = regexp.MustCompile(`(?i)\bstatement_timeout\b`)
	reTeamIDUUID       = regexp.MustCompile(`(?i)"?team_id"?\s+uuid\b`)
	reGrantStmt        = regexp.MustCompile(`(?is)\bGRANT\s+([^;]+?)\s+ON\s+([^;]+?)\s+TO\b`)
	reForbiddenPrivs   = regexp.MustCompile(`(?i)\b(UPDATE|DELETE|TRUNCATE|ALL)\b`)
	reEnableRLS        = regexp.MustCompile(`(?i)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reDisableRLS       = regexp.MustCompile(`(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reForceRLS         = regexp.MustCompile(`(?i)\bFORCE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reNoForceRLS       = regexp.MustCompile(`(?i)\bNO\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reWildcardRowJSON  = regexp.MustCompile(`(?i)\b(?:to_jsonb|row_to_json)\s*\(\s*(?:old|new)(?:\s*\.\s*\*)?\s*\)`)
)

var domainTablePrefixes = map[string]string{
	"iam":           "iam_",
	"audit":         "audit_",
	"billing":       "bill_",
	"llm":           "llm_",
	"webhook":       "wh_",
	"notifications": "notif_",
	"analytics":     "analytics_",
}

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

// Violation represents a single SQL migration or query lint error.
type Violation struct {
	Check   string
	File    string
	Message string
}

func (v Violation) String() string {
	return fmt.Sprintf("[%s] %s: %s", v.Check, v.File, v.Message)
}

// AllowedTablePrefix returns the canonical SQL table prefix owned by domain.
func AllowedTablePrefix(domain string) string {
	if pfx, ok := domainTablePrefixes[domain]; ok {
		return pfx
	}
	return domain + "_"
}

// Lint runs all migration and domain query checks across migrationsDir and domainsDir.
func Lint(migrationsDir, domainsDir string) ([]Violation, error) {
	var all []Violation

	if migrationsDir != "" {
		migViolations, err := LintMigrations(migrationsDir)
		if err != nil {
			return nil, err
		}
		all = append(all, migViolations...)
	}

	if domainsDir != "" {
		domViolations, err := LintDomains(domainsDir)
		if err != nil {
			return nil, err
		}
		all = append(all, domViolations...)
	}

	return all, nil
}

type tenantTableState struct {
	createdFile string
	enableRLS   bool
	forceRLS    bool
}

// LintMigrations enforces Check 1 (timeouts, tenant FORCE RLS, immutable audit grants), Check 3, and Check 4 (cross-domain FK ban) on migrationsDir.
func LintMigrations(migrationsDir string) ([]Violation, error) {
	root, err := os.OpenRoot(migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("open migrations root %q: %w", migrationsDir, err)
	}
	defer func() { _ = root.Close() }()

	var relFiles []string
	err = fs.WalkDir(root.FS(), ".", func(relPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if relPath != "." && strings.HasPrefix(filepath.Base(relPath), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(relPath), ".sql") {
			relFiles = append(relFiles, filepath.ToSlash(relPath))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk migrations %q: %w", migrationsDir, err)
	}
	slices.Sort(relFiles)

	var violations []Violation
	rlsByGroup := make(map[string]map[string]*tenantTableState)
	var groupOrder []string

	for _, relPath := range relFiles {
		rawBytes, readErr := root.ReadFile(relPath)
		if readErr != nil {
			return nil, fmt.Errorf("read migration %q: %w", relPath, readErr)
		}
		displayPath := filepath.ToSlash(filepath.Join(migrationsDir, relPath))
		content := string(rawBytes)

		group := filepath.ToSlash(filepath.Dir(relPath))
		if rlsByGroup[group] == nil {
			rlsByGroup[group] = make(map[string]*tenantTableState)
			groupOrder = append(groupOrder, group)
		}

		upSection, hasUp := extractGooseUpSection(content)
		if !hasUp {
			violations = append(violations, Violation{
				Check:   "check1_migration_timeouts",
				File:    displayPath,
				Message: `missing "-- +goose Up" section`,
			})
		} else {
			upNoComments := stripSQLComments(upSection)
			if !reLockTimeout.MatchString(upNoComments) {
				violations = append(violations, Violation{
					Check:   "check1_migration_timeouts",
					File:    displayPath,
					Message: `missing lock_timeout in "-- +goose Up" section`,
				})
			}
			if !reStatementTimeout.MatchString(upNoComments) {
				violations = append(violations, Violation{
					Check:   "check1_migration_timeouts",
					File:    displayPath,
					Message: `missing statement_timeout in "-- +goose Up" section`,
				})
			}
			collectMigrationRLSState(upSection, displayPath, rlsByGroup[group])
			violations = append(violations, checkCrossDomainForeignKeys(upSection, displayPath)...)
		}

		violations = append(violations, checkAuditGrants(content, displayPath)...)
		violations = append(violations, checkWildcardRowSerialization(content, displayPath)...)
	}

	for _, group := range groupOrder {
		tables := rlsByGroup[group]
		names := make([]string, 0, len(tables))
		for name := range tables {
			names = append(names, name)
		}
		slices.Sort(names)

		for _, name := range names {
			st := tables[name]
			if !st.enableRLS || !st.forceRLS {
				violations = append(violations, Violation{
					Check: "check1_tenant_force_rls",
					File:  st.createdFile,
					Message: fmt.Sprintf(
						"tenant table %q (with team_id UUID) must have both ENABLE ROW LEVEL SECURITY and FORCE ROW LEVEL SECURITY (enable=%v, force=%v)",
						name, st.enableRLS, st.forceRLS,
					),
				})
			}
		}
	}

	return violations, nil
}

// LintDomains enforces Check 2 (cross-domain table boundaries) and Check 3 (wildcard row serialization) across domainsDir.
func LintDomains(domainsDir string) ([]Violation, error) {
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
		if !entry.IsDir() {
			continue
		}
		domain := entry.Name()
		if strings.HasPrefix(domain, ".") {
			continue
		}

		// Walk all queries/*.sql under domains/<domain>/** for Check 3, and domains/<domain>/internal/store/queries/*.sql for Check 2.
		err = fs.WalkDir(root.FS(), domain, func(relPath string, d fs.DirEntry, walkErr error) error {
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
			if !strings.HasSuffix(strings.ToLower(relPath), ".sql") {
				return nil
			}
			if !strings.Contains(relPath, "/queries/") {
				return nil
			}

			rawBytes, readErr := root.ReadFile(relPath)
			if readErr != nil {
				return readErr
			}
			displayPath := filepath.ToSlash(filepath.Join(domainsDir, relPath))
			sqlText := string(rawBytes)

			violations = append(violations, checkWildcardRowSerialization(sqlText, displayPath)...)

			if domain == "_template" {
				return nil
			}
			storePrefix := domain + "/internal/store/queries/"
			if strings.HasPrefix(relPath, storePrefix) {
				violations = append(violations, checkDomainQueryBoundaries(domain, sqlText, displayPath)...)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk domain %q: %w", domain, err)
		}
	}

	return violations, nil
}

func extractGooseUpSection(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	upStart := -1
	upEnd := len(lines)

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "--"); ok {
			directive := strings.ToLower(strings.TrimSpace(after))
			if directive == "+goose up" || strings.HasPrefix(directive, "+goose up ") {
				upStart = i + 1
				continue
			}
			if upStart >= 0 && (directive == "+goose down" || strings.HasPrefix(directive, "+goose down ")) {
				upEnd = i
				break
			}
		}
	}
	if upStart < 0 {
		return "", false
	}
	return strings.Join(lines[upStart:upEnd], "\n"), true
}

func collectMigrationRLSState(upSQL, displayPath string, tables map[string]*tenantTableState) {
	tokens := tokenizeSQL(upSQL, false)
	stmts := splitTokensOnSemicolon(tokens)

	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		if tableName, colBody, ok := parseCreateTableColumns(stmt); ok {
			if reTeamIDUUID.MatchString(colBody) && !isExemptFromTenantRLS(tableName) {
				if tables[tableName] == nil {
					tables[tableName] = &tenantTableState{createdFile: displayPath}
				}
			}
			continue
		}
		if tableName, tailText, ok := parseAlterTableTail(stmt); ok {
			st := tables[tableName]
			if st == nil {
				st = &tenantTableState{createdFile: displayPath}
				// Only materialize if this table is later or previously created with team_id UUID;
				// wait to report unless createdFile was from a tenant CREATE TABLE.
				st.createdFile = ""
			}
			if reDisableRLS.MatchString(tailText) {
				st.enableRLS = false
			} else if reEnableRLS.MatchString(tailText) {
				st.enableRLS = true
			}
			if reNoForceRLS.MatchString(tailText) {
				st.forceRLS = false
			} else if reForceRLS.MatchString(tailText) {
				st.forceRLS = true
			}
			if st.createdFile != "" {
				tables[tableName] = st
			}
		}
	}
}

func isExemptFromTenantRLS(tableName string) bool {
	base := tableName
	if _, after, ok := strings.Cut(tableName, "."); ok {
		base = after
	}
	return strings.HasPrefix(base, "sys_") ||
		base == "event_inbox" ||
		strings.HasPrefix(base, "event_inbox_") ||
		strings.HasPrefix(base, "river_")
}

func parseCreateTableColumns(stmt []sqlToken) (tableName, colBody string, ok bool) {
	i := 0
	if !isWord(stmt, i, "create") {
		return "", "", false
	}
	i++
	if isWord(stmt, i, "temp") || isWord(stmt, i, "temporary") {
		return "", "", false
	}
	if isWord(stmt, i, "unlogged") {
		i++
	}
	if !isWord(stmt, i, "table") {
		return "", "", false
	}
	i++
	if isWord(stmt, i, "if") && isWord(stmt, i+1, "not") && isWord(stmt, i+2, "exists") {
		i += 3
	}
	ref, nextIdx, hasRef := readTableRef(stmt, i)
	if !hasRef {
		return "", "", false
	}
	i = nextIdx
	if i >= len(stmt) || stmt[i].text != "(" {
		return "", "", false
	}
	endParen := findMatchingParen(stmt, i)
	if endParen <= i {
		return "", "", false
	}
	var sb strings.Builder
	for k := i + 1; k < endParen; k++ {
		if k > i+1 {
			sb.WriteByte(' ')
		}
		sb.WriteString(stmt[k].text)
	}
	return ref.canonical(), sb.String(), true
}

func parseAlterTableTail(stmt []sqlToken) (tableName, tail string, ok bool) {
	i := 0
	if !isWord(stmt, i, "alter") || !isWord(stmt, i+1, "table") {
		return "", "", false
	}
	i += 2
	if isWord(stmt, i, "if") && isWord(stmt, i+1, "exists") {
		i += 2
	}
	if isWord(stmt, i, "only") {
		i++
	}
	ref, nextIdx, hasRef := readTableRef(stmt, i)
	if !hasRef || nextIdx >= len(stmt) {
		return "", "", false
	}
	var sb strings.Builder
	for k := nextIdx; k < len(stmt); k++ {
		if k > nextIdx {
			sb.WriteByte(' ')
		}
		sb.WriteString(stmt[k].text)
	}
	return ref.canonical(), sb.String(), true
}

func checkAuditGrants(sqlText, displayPath string) []Violation {
	// Strip comments and single-quoted string literals, while flattening $$ markers into spaces so
	// GRANT statements inside DO $$ ... $$ blocks are inspected accurately.
	sanitized := sanitizeSQLKeepDollarBodies(sqlText)
	matches := reGrantStmt.FindAllStringSubmatch(sanitized, -1)

	var violations []Violation
	for _, m := range matches {
		privs := strings.TrimSpace(m[1])
		onClause := strings.TrimSpace(m[2])

		upperOn := strings.ToUpper(onClause)
		for _, nonTablePrefix := range []string{"SCHEMA ", "SEQUENCE ", "ALL SEQUENCES ", "FUNCTION ", "PROCEDURE ", "DATABASE ", "ROLE "} {
			if strings.HasPrefix(upperOn, nonTablePrefix) {
				onClause = ""
				break
			}
		}
		if onClause == "" {
			continue
		}
		if strings.HasPrefix(upperOn, "TABLE ") {
			onClause = strings.TrimSpace(onClause[len("TABLE "):])
		}

		for rawTarget := range strings.SplitSeq(onClause, ",") {
			target := normalizeIdentifierRef(rawTarget)
			base := target
			if _, after, hasDot := strings.Cut(target, "."); hasDot {
				base = after
			}
			if !strings.HasPrefix(base, "audit_") {
				continue
			}
			if badPriv := reForbiddenPrivs.FindString(privs); badPriv != "" {
				violations = append(violations, Violation{
					Check:   "check1_immutable_audit_grants",
					File:    displayPath,
					Message: fmt.Sprintf("GRANT on immutable audit table %q must not include %s (got privileges %q)", target, strings.ToUpper(badPriv), privs),
				})
			}
		}
	}
	return violations
}

func checkWildcardRowSerialization(sqlText, displayPath string) []Violation {
	sanitized := sanitizeSQLKeepDollarBodies(sqlText)
	found := reWildcardRowJSON.FindAllString(sanitized, -1)
	if len(found) == 0 {
		return nil
	}
	var violations []Violation
	for _, expr := range found {
		violations = append(violations, Violation{
			Check:   "check3_no_wildcard_row_json",
			File:    displayPath,
			Message: fmt.Sprintf("wildcard row serialization %q is forbidden; project explicit column lists in RETURNING", strings.TrimSpace(expr)),
		})
	}
	return violations
}

func checkCrossDomainForeignKeys(upSQL, displayPath string) []Violation {
	tokens := tokenizeSQL(upSQL, false)
	stmts := splitTokensOnSemicolon(tokens)

	var violations []Violation
	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		if srcRef, bodyTokens, ok := parseCreateTableTokenSlice(stmt); ok {
			violations = append(violations, findCrossDomainReferences(srcRef, bodyTokens, displayPath)...)
			continue
		}
		if srcRef, tailTokens, ok := parseAlterTableTokenSlice(stmt); ok {
			violations = append(violations, findCrossDomainReferences(srcRef, tailTokens, displayPath)...)
		}
	}
	return violations
}

func parseCreateTableTokenSlice(stmt []sqlToken) (srcRef tableRef, body []sqlToken, ok bool) {
	i := 0
	if !isWord(stmt, i, "create") {
		return tableRef{}, nil, false
	}
	i++
	if isWord(stmt, i, "temp") || isWord(stmt, i, "temporary") {
		return tableRef{}, nil, false
	}
	if isWord(stmt, i, "unlogged") {
		i++
	}
	if !isWord(stmt, i, "table") {
		return tableRef{}, nil, false
	}
	i++
	if isWord(stmt, i, "if") && isWord(stmt, i+1, "not") && isWord(stmt, i+2, "exists") {
		i += 3
	}
	ref, nextIdx, hasRef := readTableRef(stmt, i)
	if !hasRef {
		return tableRef{}, nil, false
	}
	i = nextIdx
	if i >= len(stmt) || stmt[i].text != "(" {
		return tableRef{}, nil, false
	}
	endParen := findMatchingParen(stmt, i)
	if endParen <= i {
		return tableRef{}, nil, false
	}
	return ref, stmt[i+1 : endParen], true
}

func parseAlterTableTokenSlice(stmt []sqlToken) (srcRef tableRef, tail []sqlToken, ok bool) {
	i := 0
	if !isWord(stmt, i, "alter") || !isWord(stmt, i+1, "table") {
		return tableRef{}, nil, false
	}
	i += 2
	if isWord(stmt, i, "if") && isWord(stmt, i+1, "exists") {
		i += 2
	}
	if isWord(stmt, i, "only") {
		i++
	}
	ref, nextIdx, hasRef := readTableRef(stmt, i)
	if !hasRef || nextIdx >= len(stmt) {
		return tableRef{}, nil, false
	}
	return ref, stmt[nextIdx:], true
}

func findCrossDomainReferences(srcRef tableRef, tokens []sqlToken, displayPath string) []Violation {
	srcSchema := normalizedSchema(srcRef.schema)
	srcPrefix := tableOwnerPrefix(srcRef.table)

	var violations []Violation
	for i := 0; i < len(tokens); i++ {
		if !isWord(tokens, i, "references") {
			continue
		}
		targetRef, nextIdx, hasTarget := readTableRef(tokens, i+1)
		if !hasTarget {
			continue
		}
		i = nextIdx - 1

		targetSchema := normalizedSchema(targetRef.schema)
		targetPrefix := tableOwnerPrefix(targetRef.table)
		if srcSchema == targetSchema && srcPrefix != "" && srcPrefix == targetPrefix {
			continue
		}
		violations = append(violations, Violation{
			Check: "check4_cross_domain_fk",
			File:  displayPath,
			Message: fmt.Sprintf(
				"cross-domain foreign key is forbidden: table %q (owner %q) must not reference %q (owner %q)",
				srcRef.canonical(), srcPrefix, targetRef.canonical(), targetPrefix,
			),
		})
	}
	return violations
}

func normalizedSchema(schema string) string {
	if schema == "" {
		return "public"
	}
	return strings.ToLower(schema)
}

func tableOwnerPrefix(tableName string) string {
	base := strings.ToLower(tableName)
	if _, after, ok := strings.Cut(base, "."); ok {
		base = after
	}
	if base == "event_inbox" {
		return "event_inbox"
	}
	if idx := strings.IndexByte(base, '_'); idx > 0 {
		return base[:idx+1]
	}
	return base
}

func checkDomainQueryBoundaries(domain, sqlText, displayPath string) []Violation {
	allowedPrefix := AllowedTablePrefix(domain)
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
			if isAllowedDomainTable(ref, domain, allowedPrefix) {
				continue
			}
			violations = append(violations, Violation{
				Check: "check2_cross_domain_table",
				File:  displayPath,
				Message: fmt.Sprintf(
					"domain %q query references table %q outside allowed prefix %q (or shared \"event_inbox\")",
					domain, ref.canonical(), allowedPrefix,
				),
			})
		}
	}
	return violations
}

func isAllowedDomainTable(ref tableRef, domain, allowedPrefix string) bool {
	if ref.schema != "" && ref.schema != "public" && ref.schema != domain {
		return false
	}
	if ref.table == "event_inbox" {
		return true
	}
	return strings.HasPrefix(ref.table, allowedPrefix)
}

type tableRef struct {
	schema string
	table  string
}

func (r tableRef) canonical() string {
	if r.schema != "" && r.schema != "public" {
		return r.schema + "." + r.table
	}
	return r.table
}

func collectCTENames(stmt []sqlToken) map[string]bool {
	ctes := make(map[string]bool)
	for i := range len(stmt) {
		if !isWord(stmt, i, "with") {
			continue
		}
		if i > 0 && stmt[i-1].text != "(" {
			// Skip e.g. "WITH CHECK (...)" or "WITH TIME ZONE".
			continue
		}
		j := i + 1
		if isWord(stmt, j, "recursive") {
			j++
		}
		for j < len(stmt) {
			if !stmt[j].isIdent() {
				break
			}
			cteName := strings.ToLower(stmt[j].text)
			j++

			// Optional CTE column list: WITH cte (col1, col2) AS (...)
			if j < len(stmt) && stmt[j].text == "(" {
				closeIdx := findMatchingParen(stmt, j)
				if closeIdx < 0 {
					break
				}
				j = closeIdx + 1
			}

			if !isWord(stmt, j, "as") {
				break
			}
			j++
			if isWord(stmt, j, "not") {
				j++
			}
			if isWord(stmt, j, "materialized") {
				j++
			}
			if j >= len(stmt) || stmt[j].text != "(" {
				break
			}
			closeIdx := findMatchingParen(stmt, j)
			if closeIdx < 0 {
				break
			}
			ctes[cteName] = true
			j = closeIdx + 1
			if j < len(stmt) && stmt[j].text == "," {
				j++
				continue
			}
			break
		}
	}
	return ctes
}

func extractTableRefsFromTokens(tokens []sqlToken, atStmtBoundary bool) []tableRef {
	var refs []tableRef

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// Recurse into parenthesized subqueries / CTE bodies, tagging scalar FROM functions like EXTRACT(EPOCH FROM ...).
		if tok.text == "(" {
			closeIdx := findMatchingParen(tokens, i)
			if closeIdx > i {
				prevFunc := ""
				if i > 0 && tokens[i-1].isIdent() {
					prevFunc = strings.ToLower(tokens[i-1].text)
				}
				if !slices.Contains(scalarFromFuncs, prevFunc) {
					refs = append(refs, extractTableRefsFromTokens(tokens[i+1:closeIdx], true)...)
				}
				i = closeIdx
				continue
			}
		}

		lower := strings.ToLower(tok.text)
		switch lower {
		case "from":
			// Ignore "IS [NOT] DISTINCT FROM".
			if i > 0 && strings.EqualFold(tokens[i-1].text, "distinct") {
				continue
			}
			ref, nextIdx, ok := parseFromOrJoinTarget(tokens, i+1)
			if ok {
				refs = append(refs, ref)
				i = nextIdx - 1
			}
		case "join":
			ref, nextIdx, ok := parseFromOrJoinTarget(tokens, i+1)
			if ok {
				refs = append(refs, ref)
				i = nextIdx - 1
			}
		case "into":
			if i > 0 && (isWord(tokens, i-1, "insert") || isWord(tokens, i-1, "merge")) {
				ref, nextIdx, ok := readTableRef(tokens, i+1)
				if ok {
					refs = append(refs, ref)
					i = nextIdx - 1
				}
			}
		case "update":
			// Only match DML "UPDATE [ONLY] <table>" at the start of a statement or CTE body,
			// never "ON CONFLICT DO UPDATE SET", "FOR [NO KEY] UPDATE", or "ON UPDATE CASCADE".
			isDMLStart := (i == 0 && atStmtBoundary) || (i > 0 && isWord(tokens, i-1, "explain"))
			if !isDMLStart {
				continue
			}
			j := i + 1
			if isWord(tokens, j, "only") {
				j++
			}
			ref, nextIdx, ok := readTableRef(tokens, j)
			if ok {
				refs = append(refs, ref)
				i = nextIdx - 1
			}
		}
	}

	return refs
}

func parseFromOrJoinTarget(tokens []sqlToken, idx int) (tableRef, int, bool) {
	if isWord(tokens, idx, "only") {
		idx++
	}
	if idx >= len(tokens) {
		return tableRef{}, idx, false
	}
	if isWord(tokens, idx, "lateral") || tokens[idx].text == "(" {
		return tableRef{}, idx, false
	}
	ref, nextIdx, ok := readTableRef(tokens, idx)
	if !ok {
		return tableRef{}, idx, false
	}
	// Ignore set-returning built-in functions like FROM unnest($1::uuid[]).
	if nextIdx < len(tokens) && tokens[nextIdx].text == "(" && ref.schema == "" && slices.Contains(pgSetReturningFuncs, ref.table) {
		return tableRef{}, nextIdx, false
	}
	return ref, nextIdx, true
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

type sqlTokenKind uint8

const (
	tokWord sqlTokenKind = iota
	tokQuotedIdent
	tokString
	tokPunct
)

type sqlToken struct {
	kind sqlTokenKind
	text string
}

func (t sqlToken) isIdent() bool {
	return t.kind == tokWord || t.kind == tokQuotedIdent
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
	i := 0

	for i < n {
		c := s[i]

		// Whitespace.
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}

		// Line comment: -- ...
		if c == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment: /* ... */ (supports nesting).
		if c == '/' && i+1 < n && s[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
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
			continue
		}

		// Single-quoted string literal: '...'
		if c == '\'' {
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
			out = append(out, sqlToken{kind: tokString, text: "''"})
			continue
		}

		// Double-quoted identifier: "..."
		if c == '"' {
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
			out = append(out, sqlToken{kind: tokQuotedIdent, text: sb.String()})
			continue
		}

		// Dollar-quoted tag ($...$) or positional parameter ($1).
		if c == '$' {
			if tag, ok := matchDollarTag(s[i:]); ok {
				if opaqueDollarStrings {
					endRel := strings.Index(s[i+len(tag):], tag)
					if endRel >= 0 {
						i += len(tag) + endRel + len(tag)
					} else {
						i = n
					}
					out = append(out, sqlToken{kind: tokString, text: "$$"})
					continue
				}
				i += len(tag)
				continue
			}
			// Positional parameter like $1
			j := i + 1
			for j < n && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			out = append(out, sqlToken{kind: tokPunct, text: s[i:j]})
			i = j
			continue
		}

		// Word / unquoted identifier.
		if isIdentStart(c) {
			j := i + 1
			for j < n && isIdentContinue(s[j]) {
				j++
			}
			out = append(out, sqlToken{kind: tokWord, text: s[i:j]})
			i = j
			continue
		}

		// Typecast ::
		if c == ':' && i+1 < n && s[i+1] == ':' {
			out = append(out, sqlToken{kind: tokPunct, text: "::"})
			i += 2
			continue
		}

		// Single-char punctuation.
		out = append(out, sqlToken{kind: tokPunct, text: s[i : i+1]})
		i++
	}

	return out
}

func stripSQLComments(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	n := len(s)
	i := 0
	for i < n {
		c := s[i]
		if c == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && s[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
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
			sb.WriteByte(' ')
			continue
		}
		if c == '\'' {
			sb.WriteByte(c)
			i++
			for i < n {
				sb.WriteByte(s[i])
				if s[i] == '\'' {
					i++
					if i < n && s[i] == '\'' {
						sb.WriteByte(s[i])
						i++
						continue
					}
					break
				}
				i++
			}
			continue
		}
		sb.WriteByte(c)
		i++
	}
	return sb.String()
}

func sanitizeSQLKeepDollarBodies(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	n := len(s)
	i := 0
	for i < n {
		c := s[i]
		if c == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && s[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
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
			sb.WriteByte(' ')
			continue
		}
		if c == '\'' {
			sb.WriteString("''")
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
			continue
		}
		if c == '$' {
			if tag, ok := matchDollarTag(s[i:]); ok {
				sb.WriteByte(' ')
				i += len(tag)
				continue
			}
		}
		sb.WriteByte(c)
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
	if !isIdentStart(s[1]) {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], true
		}
		if !isIdentContinue(s[i]) {
			return "", false
		}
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

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80 && unicode.IsLetter(rune(c))
}

func isIdentContinue(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}
