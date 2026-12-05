package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/felinics/memoh/v2/tools/internal/sqllex"
)

var (
	reLockTimeout      = regexp.MustCompile(`(?i)\block_timeout\b`)
	reStatementTimeout = regexp.MustCompile(`(?i)\bstatement_timeout\b`)
	reTeamIDUUID       = regexp.MustCompile(`(?i)"?\bteam_id\b"?\s+uuid\b`)
	reGrantStmt        = regexp.MustCompile(`(?is)\bGRANT\s+([^;]+?)\s+ON\s+([^;]+?)\s+TO\b`)
	reForbiddenPrivs   = regexp.MustCompile(`(?i)\b(UPDATE|DELETE|TRUNCATE|ALL)\b`)
	reEnableRLS        = regexp.MustCompile(`(?i)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reDisableRLS       = regexp.MustCompile(`(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reForceRLS         = regexp.MustCompile(`(?i)\bFORCE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reNoForceRLS       = regexp.MustCompile(`(?i)\bNO\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b`)
	reWildcardRowJSON  = regexp.MustCompile(`(?i)\b(?:to_jsonb|row_to_json)\s*\(\s*(?:old|new)(?:\s*\.\s*\*)?\s*\)`)
	reMigrationFile    = regexp.MustCompile(`^20[2-9]\d(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{6}_[a-z0-9_]+\.sql$`)

	forbiddenCloudCrossDomainPrefixes = []string{"iam_", "notif_", "wh_"}
	migrationLexOpts                  = sqllex.Options{DollarMode: sqllex.DollarQuoteUnwrap, RedactStringLiteral: true}
	queryLexOpts                      = sqllex.Options{DollarMode: sqllex.DollarQuoteOpaque, RedactStringLiteral: true}
)

type tenantTableState struct {
	createdFile string
	hasTeamID   bool
	enableRLS   bool
	forceRLS    bool
}

// LintMigrations enforces Check 1 (timeouts, tenant FORCE RLS, immutable audit grants), Check 3, Check 4 (cross-domain FK ban),
// and RLS InitPlan enforcement on migrationsDir.
func LintMigrations(migrationsDir string, cfg Config) ([]Violation, error) {
	root, err := os.OpenRoot(migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("open migrations root %q: %w", migrationsDir, err)
	}
	defer func() { _ = root.Close() }()

	relFiles, err := collectMigrationSQLFiles(root, migrationsDir)
	if err != nil {
		return nil, err
	}

	var violations []Violation
	rlsByGroup := make(map[string]map[string]*tenantTableState)
	var groupOrder []string

	for _, relPath := range relFiles {
		group := filepath.ToSlash(filepath.Dir(relPath))
		if rlsByGroup[group] == nil {
			rlsByGroup[group] = make(map[string]*tenantTableState)
			groupOrder = append(groupOrder, group)
		}
		fileViolations, lintErr := lintMigrationFile(root, migrationsDir, relPath, group, cfg, rlsByGroup[group])
		if lintErr != nil {
			return nil, lintErr
		}
		violations = append(violations, fileViolations...)
	}

	return append(violations, verifyTenantForceRLS(groupOrder, rlsByGroup)...), nil
}

func collectMigrationSQLFiles(root *os.Root, migrationsDir string) ([]string, error) {
	var relFiles []string
	err := fs.WalkDir(root.FS(), ".", func(relPath string, d fs.DirEntry, walkErr error) error {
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
	return relFiles, nil
}

func lintMigrationFile(
	root *os.Root,
	migrationsDir, relPath, group string,
	cfg Config,
	rlsTables map[string]*tenantTableState,
) ([]Violation, error) {
	rawBytes, readErr := root.ReadFile(relPath)
	if readErr != nil {
		return nil, fmt.Errorf("read migration %q: %w", relPath, readErr)
	}
	displayPath := filepath.ToSlash(filepath.Join(migrationsDir, relPath))
	content := string(rawBytes)
	baseName := filepath.Base(relPath)

	var violations []Violation
	if !reMigrationFile.MatchString(baseName) {
		violations = append(violations, Violation{
			Check:   "check1_migration_filename",
			File:    displayPath,
			Message: fmt.Sprintf("migration filename %q must match %s", baseName, reMigrationFile.String()),
		})
	}
	violations = append(violations, lintMigrationUpSection(content, displayPath, cfg.migrationSchema(group), rlsTables)...)
	violations = append(violations, checkAuditGrants(content, displayPath)...)
	violations = append(violations, checkWildcardRowSerialization(content, displayPath)...)
	violations = append(violations, checkKernelTableOwnership(content, baseName, displayPath)...)
	violations = append(violations, checkCrossDomainSQLReferences(content, displayPath, cfg.migrationSchema(group), cfg)...)
	return violations, nil
}

func lintMigrationUpSection(
	content, displayPath, expectedSchema string,
	rlsTables map[string]*tenantTableState,
) []Violation {
	upSection, hasUp := sqllex.ExtractGooseUpSection(content)
	if !hasUp {
		return []Violation{{
			Check:   checkMigrationTimeouts,
			File:    displayPath,
			Message: `missing "-- +goose Up" section`,
		}}
	}
	var violations []Violation
	upNoComments := sqllex.StripComments(upSection)
	if !reLockTimeout.MatchString(upNoComments) {
		violations = append(violations, Violation{
			Check:   checkMigrationTimeouts,
			File:    displayPath,
			Message: `missing lock_timeout in "-- +goose Up" section`,
		})
	}
	if !reStatementTimeout.MatchString(upNoComments) {
		violations = append(violations, Violation{
			Check:   checkMigrationTimeouts,
			File:    displayPath,
			Message: `missing statement_timeout in "-- +goose Up" section`,
		})
	}
	collectMigrationRLSState(upSection, displayPath, rlsTables)
	violations = append(violations, checkMigrationSchemaIsolation(upSection, displayPath, expectedSchema)...)
	violations = append(violations, checkCrossDomainForeignKeys(upSection, displayPath)...)
	violations = append(violations, checkConcurrentIndexIdempotency(content, upSection, displayPath)...)
	violations = append(violations, checkMigrationRLSInitPlan(upSection, displayPath)...)
	return violations
}

func verifyTenantForceRLS(groupOrder []string, rlsByGroup map[string]map[string]*tenantTableState) []Violation {
	var violations []Violation
	for _, group := range groupOrder {
		tables := rlsByGroup[group]
		names := make([]string, 0, len(tables))
		for name := range tables {
			names = append(names, name)
		}
		slices.Sort(names)

		for _, name := range names {
			st := tables[name]
			if !st.hasTeamID {
				continue
			}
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
	return violations
}

func hasGooseNoTransaction(content string) bool {
	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "--"); ok {
			directive := strings.ToLower(strings.TrimSpace(after))
			if directive == "+goose down" || strings.HasPrefix(directive, "+goose down ") {
				return false
			}
			if directive == "+goose no transaction" || strings.HasPrefix(directive, "+goose no transaction ") {
				return true
			}
		}
	}
	return false
}

func checkConcurrentIndexIdempotency(fullContent, upSQL, displayPath string) []Violation {
	noTx := hasGooseNoTransaction(fullContent)
	tokens := sqllex.Tokenize(upSQL, migrationLexOpts)
	stmts := sqllex.SplitTokensOnSemicolon(tokens)

	droppedConcurrently := make(map[string]bool)
	var violations []Violation

	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		if recordDroppedConcurrentIndexes(stmt, droppedConcurrently) {
			continue
		}
		if v, ok := checkCreateConcurrentIndexStmt(stmt, noTx, displayPath, droppedConcurrently); ok {
			violations = append(violations, v)
		}
	}

	return violations
}

func recordDroppedConcurrentIndexes(stmt []sqllex.Token, dropped map[string]bool) bool {
	if !sqllex.IsWord(stmt, 0, "drop") || !sqllex.IsWord(stmt, 1, "index") || !sqllex.IsWord(stmt, 2, "concurrently") ||
		!sqllex.IsWord(stmt, 3, "if") || !sqllex.IsWord(stmt, 4, "exists") {
		return false
	}
	for k := 5; k < len(stmt); {
		ref, nextIdx, ok := sqllex.ReadTableRef(stmt, k)
		if !ok {
			break
		}
		dropped[ref.Canonical()] = true
		dropped[ref.Table] = true
		if nextIdx >= len(stmt) || stmt[nextIdx].Text != "," {
			break
		}
		k = nextIdx + 1
	}
	return true
}

func checkCreateConcurrentIndexStmt(
	stmt []sqllex.Token,
	noTx bool,
	displayPath string,
	droppedConcurrently map[string]bool,
) (Violation, bool) {
	k := 0
	if !sqllex.IsWord(stmt, k, "create") {
		return Violation{}, false
	}
	k++
	uniquePrefix := ""
	if sqllex.IsWord(stmt, k, "unique") {
		uniquePrefix = "UNIQUE "
		k++
	}
	if !sqllex.IsWord(stmt, k, "index") || !sqllex.IsWord(stmt, k+1, "concurrently") {
		return Violation{}, false
	}
	k += 2
	hasIfNotExists := sqllex.IsWord(stmt, k, "if") && sqllex.IsWord(stmt, k+1, "not") && sqllex.IsWord(stmt, k+2, "exists")
	if hasIfNotExists {
		k += 3
	}
	idxRef, _, hasName := sqllex.ReadTableRef(stmt, k)
	idxLabel := "<unnamed>"
	if hasName {
		idxLabel = idxRef.Canonical()
	}
	if !noTx {
		return Violation{
			Check:   "check6_concurrent_index_idempotency",
			File:    displayPath,
			Message: fmt.Sprintf("CREATE %sINDEX CONCURRENTLY %q requires \"-- +goose NO TRANSACTION\"", uniquePrefix, idxLabel),
		}, true
	}
	if !hasIfNotExists && (!hasName || (!droppedConcurrently[idxRef.Canonical()] && !droppedConcurrently[idxRef.Table])) {
		return Violation{
			Check: "check6_concurrent_index_idempotency",
			File:  displayPath,
			Message: fmt.Sprintf(
				"CREATE %sINDEX CONCURRENTLY %q in \"-- +goose NO TRANSACTION\" migration must either use IF NOT EXISTS or be preceded by DROP INDEX CONCURRENTLY IF EXISTS",
				uniquePrefix, idxLabel,
			),
		}, true
	}
	return Violation{}, false
}

func collectMigrationRLSState(upSQL, displayPath string, tables map[string]*tenantTableState) {
	tokens := sqllex.Tokenize(upSQL, migrationLexOpts)
	stmts := sqllex.SplitTokensOnSemicolon(tokens)

	for _, stmt := range stmts {
		for _, sub := range topLevelSubStatements(stmt) {
			if tableName, colBody, ok := parseCreateTableColumns(sub); ok {
				if reTeamIDUUID.MatchString(colBody) && !isExemptFromTenantRLS(tableName) {
					markTenantTable(tables, tableName, displayPath)
				}
				continue
			}
			if ref, tailTokens, ok := parseAlterTableTokenSlice(sub); ok {
				tableName := ref.Canonical()
				if alterTableAddsTeamIDUUID(tailTokens) && !isExemptFromTenantRLS(tableName) {
					markTenantTable(tables, tableName, displayPath)
				}
				applyAlterTableRLSFlags(tables, tableName, joinTokenTexts(tailTokens))
			}
		}
	}
}

func markTenantTable(tables map[string]*tenantTableState, tableName, displayPath string) {
	st := tables[tableName]
	if st == nil {
		st = &tenantTableState{createdFile: displayPath}
		tables[tableName] = st
	}
	if st.createdFile == "" {
		st.createdFile = displayPath
	}
	st.hasTeamID = true
}

func alterTableAddsTeamIDUUID(tail []sqllex.Token) bool {
	for i := range tail {
		if !sqllex.IsWord(tail, i, "add") {
			continue
		}
		k := i + 1
		if sqllex.IsWord(tail, k, "column") {
			k++
		}
		if sqllex.IsWord(tail, k, "if") && sqllex.IsWord(tail, k+1, "not") && sqllex.IsWord(tail, k+2, "exists") {
			k += 3
		}
		if k+1 < len(tail) && tail[k].IsIdent() && strings.EqualFold(tail[k].Text, "team_id") && sqllex.IsWord(tail, k+1, "uuid") {
			return true
		}
	}
	return false
}

func joinTokenTexts(tokens []sqllex.Token) string {
	var sb strings.Builder
	for k, tok := range tokens {
		if k > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(tok.Text)
	}
	return sb.String()
}

func applyAlterTableRLSFlags(tables map[string]*tenantTableState, tableName, tailText string) {
	hasDisable := reDisableRLS.MatchString(tailText)
	hasEnable := reEnableRLS.MatchString(tailText)
	hasNoForce := reNoForceRLS.MatchString(tailText)
	hasForce := reForceRLS.MatchString(tailText)
	if !hasDisable && !hasEnable && !hasNoForce && !hasForce {
		return
	}
	st := tables[tableName]
	if st == nil {
		st = &tenantTableState{}
		tables[tableName] = st
	}
	if hasDisable {
		st.enableRLS = false
	} else if hasEnable {
		st.enableRLS = true
	}
	if hasNoForce {
		st.forceRLS = false
	} else if hasForce {
		st.forceRLS = true
	}
}

func topLevelSubStatements(stmt []sqllex.Token) [][]sqllex.Token {
	var subs [][]sqllex.Token
	depth := 0
	for i := range stmt {
		switch stmt[i].Text {
		case "(":
			depth++
			continue
		case ")":
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && isSQLStmtStart(stmt, i) {
			subs = append(subs, stmt[i:])
		}
	}
	return subs
}

func isExemptFromTenantRLS(tableName string) bool {
	base := tableName
	if _, after, ok := strings.Cut(tableName, "."); ok {
		base = after
	}
	return strings.HasPrefix(base, "sys_") ||
		strings.HasPrefix(base, "river_")
}

func parseCreateTableColumns(stmt []sqllex.Token) (string, string, bool) {
	i := 0
	if !sqllex.IsWord(stmt, i, "create") {
		return "", "", false
	}
	i++
	if sqllex.IsWord(stmt, i, "temp") || sqllex.IsWord(stmt, i, "temporary") {
		return "", "", false
	}
	if sqllex.IsWord(stmt, i, "unlogged") {
		i++
	}
	if !sqllex.IsWord(stmt, i, "table") {
		return "", "", false
	}
	i++
	if sqllex.IsWord(stmt, i, "if") && sqllex.IsWord(stmt, i+1, "not") && sqllex.IsWord(stmt, i+2, "exists") {
		i += 3
	}
	ref, nextIdx, hasRef := sqllex.ReadTableRef(stmt, i)
	if !hasRef {
		return "", "", false
	}
	i = nextIdx
	if i >= len(stmt) || stmt[i].Text != "(" {
		return "", "", false
	}
	endParen := sqllex.FindMatchingParen(stmt, i)
	if endParen <= i {
		return "", "", false
	}
	var sb strings.Builder
	for k := i + 1; k < endParen; k++ {
		if k > i+1 {
			sb.WriteByte(' ')
		}
		sb.WriteString(stmt[k].Text)
	}
	return ref.Canonical(), sb.String(), true
}

func checkAuditGrants(sqlText, displayPath string) []Violation {
	// Strip comments and single-quoted string literals, while flattening $$ markers into spaces so
	// GRANT statements inside DO $$ ... $$ blocks are inspected accurately.
	sanitized := sqllex.SanitizeKeepDollarBodies(sqlText)
	matches := reGrantStmt.FindAllStringSubmatch(sanitized, -1)

	violations := make([]Violation, 0, len(matches))
	for _, m := range matches {
		privs := strings.TrimSpace(m[1])
		onClause := strings.TrimSpace(m[2])
		violations = append(violations, checkSingleAuditGrant(privs, onClause, displayPath)...)
	}
	return violations
}

func checkSingleAuditGrant(privs, onClause, displayPath string) []Violation {
	if isAllTablesInSchemaClause(onClause) {
		if badPriv := reForbiddenPrivs.FindString(privs); badPriv != "" {
			return []Violation{{
				Check: "check1_immutable_audit_grants",
				File:  displayPath,
				Message: fmt.Sprintf(
					"GRANT %s ON ALL TABLES IN SCHEMA is forbidden (would grant mutation privileges on immutable audit_* and kernel sys_* tables; got privileges %q)",
					strings.ToUpper(badPriv), privs,
				),
			}}
		}
		return nil
	}
	upperOn := strings.ToUpper(onClause)
	for _, nonTablePrefix := range []string{"SCHEMA ", "SEQUENCE ", "ALL SEQUENCES ", "FUNCTION ", "PROCEDURE ", "DATABASE ", "ROLE "} {
		if strings.HasPrefix(upperOn, nonTablePrefix) {
			return nil
		}
	}
	if strings.HasPrefix(upperOn, "TABLE ") {
		onClause = strings.TrimSpace(onClause[len("TABLE "):])
	}
	var violations []Violation
	for rawTarget := range strings.SplitSeq(onClause, ",") {
		target := sqllex.NormalizeIdentifierRef(rawTarget)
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
	return violations
}

func isAllTablesInSchemaClause(onClause string) bool {
	fields := strings.Fields(strings.ToUpper(onClause))
	return len(fields) >= 4 && fields[0] == "ALL" && fields[1] == "TABLES" && fields[2] == "IN" && fields[3] == "SCHEMA"
}

func checkKernelTableOwnership(sqlText, migrationBaseName, displayPath string) []Violation {
	if strings.HasSuffix(migrationBaseName, "_sys_core.sql") {
		return nil
	}

	tokens := sqllex.Tokenize(sqllex.SanitizeKeepDollarBodies(sqlText), migrationLexOpts)
	stmts := sqllex.SplitTokensOnSemicolon(tokens)

	var violations []Violation
	for _, stmt := range stmts {
		for i := range stmt {
			if !isSQLStmtStart(stmt, i) {
				continue
			}
			violations = append(violations, checkKernelOwnershipAtToken(stmt, i, migrationBaseName, displayPath)...)
		}
	}
	return violations
}

func checkKernelOwnershipAtToken(stmt []sqllex.Token, i int, migrationBaseName, displayPath string) []Violation {
	switch {
	case sqllex.IsWord(stmt, i, "alter") && sqllex.IsWord(stmt, i+1, "table"):
		k := skipOptionalIfExistsOnly(stmt, i+2)
		if ref, _, ok := sqllex.ReadTableRef(stmt, k); ok && isForbiddenKernelTable(migrationBaseName, ref.Table) {
			return []Violation{{
				Check:   checkCodeKernelOwnership,
				File:    displayPath,
				Message: fmt.Sprintf("migration %q must not ALTER kernel table %q outside *_sys_core.sql", migrationBaseName, ref.Canonical()),
			}}
		}
	case sqllex.IsWord(stmt, i, "create") && sqllex.IsWord(stmt, i+1, "policy"):
		if v, ok := checkPolicyKernelOwnership(stmt, i+2, "CREATE POLICY", migrationBaseName, displayPath); ok {
			return []Violation{v}
		}
	case sqllex.IsWord(stmt, i, "drop") && sqllex.IsWord(stmt, i+1, "policy"):
		k := skipOptionalIfExistsOnly(stmt, i+2)
		if v, ok := checkPolicyKernelOwnership(stmt, k, "DROP POLICY", migrationBaseName, displayPath); ok {
			return []Violation{v}
		}
	case sqllex.IsWord(stmt, i, "grant") || sqllex.IsWord(stmt, i, "revoke"):
		return checkGrantRevokeKernelOwnership(stmt, i, migrationBaseName, displayPath)
	}
	return nil
}

func skipOptionalIfExistsOnly(stmt []sqllex.Token, k int) int {
	if sqllex.IsWord(stmt, k, "if") && sqllex.IsWord(stmt, k+1, "exists") {
		k += 2
	}
	if sqllex.IsWord(stmt, k, "only") {
		k++
	}
	return k
}

func checkPolicyKernelOwnership(
	stmt []sqllex.Token,
	k int,
	action, migrationBaseName, displayPath string,
) (Violation, bool) {
	if k >= len(stmt) || !stmt[k].IsIdent() || !sqllex.IsWord(stmt, k+1, "on") {
		return Violation{}, false
	}
	ref, _, ok := sqllex.ReadTableRef(stmt, k+2)
	if !ok || !isForbiddenKernelTable(migrationBaseName, ref.Table) {
		return Violation{}, false
	}
	return Violation{
		Check:   checkCodeKernelOwnership,
		File:    displayPath,
		Message: fmt.Sprintf("migration %q must not %s on kernel table %q outside *_sys_core.sql", migrationBaseName, action, ref.Canonical()),
	}, true
}

func checkGrantRevokeKernelOwnership(stmt []sqllex.Token, i int, migrationBaseName, displayPath string) []Violation {
	op := strings.ToUpper(stmt[i].Text)
	var violations []Violation
	if op == "GRANT" {
		if badPriv, ok := findGrantAllTablesMutationPriv(stmt, i); ok {
			violations = append(violations, Violation{
				Check: checkCodeKernelOwnership,
				File:  displayPath,
				Message: fmt.Sprintf(
					"migration %q must not GRANT %s ON ALL TABLES IN SCHEMA outside *_sys_core.sql (would mutate kernel sys_* tables)",
					migrationBaseName, badPriv,
				),
			})
		}
	}
	for _, ref := range extractGrantOrRevokeTargets(stmt, i) {
		if isForbiddenKernelTable(migrationBaseName, ref.Table) {
			violations = append(violations, Violation{
				Check:   checkCodeKernelOwnership,
				File:    displayPath,
				Message: fmt.Sprintf("migration %q must not %s privileges on kernel table %q outside *_sys_core.sql", migrationBaseName, op, ref.Canonical()),
			})
		}
	}
	return violations
}

func findGrantAllTablesMutationPriv(stmt []sqllex.Token, startIdx int) (string, bool) {
	k := startIdx + 1
	badPriv := ""
	for k < len(stmt) {
		if stmt[k].Text == "(" {
			endParen := sqllex.FindMatchingParen(stmt, k)
			if endParen < 0 {
				return "", false
			}
			k = endParen + 1
			continue
		}
		if sqllex.IsWord(stmt, k, "on") {
			k++
			break
		}
		if sqllex.IsWord(stmt, k, "to") || sqllex.IsWord(stmt, k, "from") {
			return "", false
		}
		if badPriv == "" && isForbiddenMutationPrivWord(stmt[k]) {
			badPriv = strings.ToUpper(stmt[k].Text)
		}
		k++
	}
	if badPriv == "" {
		return "", false
	}
	if sqllex.IsWord(stmt, k, "all") && sqllex.IsWord(stmt, k+1, "tables") && sqllex.IsWord(stmt, k+2, "in") && sqllex.IsWord(stmt, k+3, "schema") {
		return badPriv, true
	}
	return "", false
}

func isForbiddenMutationPrivWord(tok sqllex.Token) bool {
	if tok.Kind != sqllex.KindWord {
		return false
	}
	switch strings.ToLower(tok.Text) {
	case sqlKwUpdate, "delete", sqlKwTruncate, "all":
		return true
	default:
		return false
	}
}

func isSQLStmtStart(stmt []sqllex.Token, idx int) bool {
	if idx == 0 {
		return true
	}
	prev := stmt[idx-1]
	if prev.Kind != sqllex.KindWord {
		return false
	}
	switch strings.ToLower(prev.Text) {
	case "begin", "then", "else", "loop":
		return true
	default:
		return false
	}
}

func isForbiddenKernelTable(migrationBaseName, table string) bool {
	if strings.HasSuffix(migrationBaseName, "_sys_core.sql") {
		return false
	}
	return strings.HasPrefix(table, "sys_")
}

func extractGrantOrRevokeTargets(stmt []sqllex.Token, startIdx int) []sqllex.TableRef {
	k, ok := findGrantTargetListStart(stmt, startIdx)
	if !ok {
		return nil
	}
	var refs []sqllex.TableRef
	for k < len(stmt) {
		ref, nextIdx, hasRef := sqllex.ReadTableRef(stmt, k)
		if !hasRef {
			break
		}
		refs = append(refs, ref)
		if nextIdx >= len(stmt) || stmt[nextIdx].Text != "," {
			break
		}
		k = nextIdx + 1
	}
	return refs
}

func findGrantTargetListStart(stmt []sqllex.Token, startIdx int) (int, bool) {
	k := startIdx + 1
	for k < len(stmt) {
		if stmt[k].Text == "(" {
			endParen := sqllex.FindMatchingParen(stmt, k)
			if endParen < 0 {
				return 0, false
			}
			k = endParen + 1
			continue
		}
		if sqllex.IsWord(stmt, k, "on") {
			k++
			break
		}
		if sqllex.IsWord(stmt, k, "to") || sqllex.IsWord(stmt, k, "from") {
			return 0, false
		}
		k++
	}
	if k >= len(stmt) {
		return 0, false
	}
	for _, nonTable := range []string{"schema", "sequence", "all", "function", "procedure", "database", "role", "domain", "type", "foreign", "tablespace", "large"} {
		if sqllex.IsWord(stmt, k, nonTable) {
			return 0, false
		}
	}
	if sqllex.IsWord(stmt, k, "table") {
		k++
	}
	return k, true
}

func checkCrossDomainSQLReferences(sqlText, displayPath, expectedSchema string, cfg Config) []Violation {
	if expectedSchema != "cloud" {
		return nil
	}

	prefixes := cloudForbiddenPrefixes(cfg)
	tokens := sqllex.Tokenize(sqlText, migrationLexOpts)
	var violations []Violation
	for i := 0; i < len(tokens); i++ {
		if i > 0 && tokens[i-1].Text == "." {
			continue
		}
		ref, nextIdx, ok := sqllex.ReadTableRef(tokens, i)
		if !ok {
			continue
		}
		if !hasForbiddenCloudCrossDomainPrefix(ref.Table, prefixes) {
			i = nextIdx - 1
			continue
		}
		if ref.Schema == schemaPublic || (ref.Schema == "" && isCrossDomainSQLTableContext(tokens, i)) {
			violations = append(violations, Violation{
				Check:   "check8_cross_domain_sql_reference",
				File:    displayPath,
				Message: fmt.Sprintf("cloud migration must not reference OSS table %q", ref.Canonical()),
			})
		}
		i = nextIdx - 1
	}
	return violations
}

func cloudForbiddenPrefixes(cfg Config) []string {
	prefixes := slices.Clone(forbiddenCloudCrossDomainPrefixes)
	for name, policy := range cfg.Domains {
		if normalizedSchema(policy.Schema) != schemaPublic {
			continue
		}
		prefix := policy.Prefix
		if prefix == "" {
			prefix = name + "_"
		}
		prefix = strings.ToLower(prefix)
		if !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes
}

func hasForbiddenCloudCrossDomainPrefix(table string, prefixes []string) bool {
	lower := strings.ToLower(table)
	for _, prefix := range prefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isCrossDomainSQLTableContext(tokens []sqllex.Token, idx int) bool {
	if idx <= 0 {
		return false
	}
	prev := tokens[idx-1]
	if sqllex.IsWord(tokens, idx-1, "only") {
		if idx < 2 {
			return false
		}
		idx--
		prev = tokens[idx-1]
	}
	if prev.Kind != sqllex.KindWord {
		return false
	}
	switch strings.ToLower(prev.Text) {
	case "from":
		return idx < 2 || !sqllex.IsWord(tokens, idx-2, "distinct")
	case "join", sqlKwUpdate, "references", "table", sqlKwTruncate, sqlKwLock, sqlKwUsing, "on":
		return true
	case sqlKwInto:
		return idx >= 2 && (sqllex.IsWord(tokens, idx-2, "insert") || sqllex.IsWord(tokens, idx-2, "merge"))
	default:
		return false
	}
}
