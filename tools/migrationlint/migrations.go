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
