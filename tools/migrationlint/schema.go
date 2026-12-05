package main

import (
	"fmt"
	"strings"

	"github.com/felinics/memoh/v2/tools/internal/sqllex"
)

func checkMigrationSchemaIsolation(upSQL, displayPath, expectedSchema string) []Violation {
	tokens := sqllex.Tokenize(upSQL, migrationLexOpts)
	stmts := sqllex.SplitTokensOnSemicolon(tokens)

	var violations []Violation
	for _, stmt := range stmts {
		for _, sub := range topLevelSubStatements(stmt) {
			violations = append(violations, checkSchemaIsolatedSubStmt(sub, displayPath, expectedSchema)...)
		}
	}
	return violations
}

func checkSchemaIsolatedSubStmt(stmt []sqllex.Token, displayPath, expectedSchema string) []Violation {
	if schemaName, ok := parseCreateSchemaName(stmt); ok {
		if schemaName != expectedSchema {
			return []Violation{{
				Check:   checkSchemaIsolation,
				File:    displayPath,
				Message: fmt.Sprintf("migration must not create schema %q; expected %q", schemaName, expectedSchema),
			}}
		}
		return nil
	}
	if srcRef, _, ok := parseCreateTableTokenSlice(stmt); ok {
		return checkSchemaTarget(srcRef, "table", displayPath, expectedSchema)
	}
	if viewRef, ok := parseCreateViewRef(stmt); ok {
		return checkSchemaTarget(viewRef, "view", displayPath, expectedSchema)
	}
	if fnRef, ok := parseCreateFunctionRef(stmt); ok {
		return checkSchemaTarget(fnRef, "function", displayPath, expectedSchema)
	}
	if alterRef, _, ok := parseAlterTableTokenSlice(stmt); ok {
		return checkSchemaTarget(alterRef, "ALTER TABLE target", displayPath, expectedSchema)
	}
	return nil
}

func checkSchemaTarget(ref sqllex.TableRef, kind, displayPath, expectedSchema string) []Violation {
	if ref.NormSchema() == expectedSchema {
		return nil
	}
	return []Violation{{
		Check:   checkSchemaIsolation,
		File:    displayPath,
		Message: fmt.Sprintf("migration %s %q must be in schema %q", kind, ref.Canonical(), expectedSchema),
	}}
}

func parseCreateViewRef(stmt []sqllex.Token) (sqllex.TableRef, bool) {
	i := 0
	if !sqllex.IsWord(stmt, i, "create") {
		return sqllex.TableRef{}, false
	}
	i++
	if sqllex.IsWord(stmt, i, "or") && sqllex.IsWord(stmt, i+1, "replace") {
		i += 2
	}
	if sqllex.IsWord(stmt, i, "temp") || sqllex.IsWord(stmt, i, "temporary") {
		return sqllex.TableRef{}, false
	}
	if sqllex.IsWord(stmt, i, "recursive") || sqllex.IsWord(stmt, i, "materialized") {
		i++
	}
	if !sqllex.IsWord(stmt, i, "view") {
		return sqllex.TableRef{}, false
	}
	i++
	if sqllex.IsWord(stmt, i, "if") && sqllex.IsWord(stmt, i+1, "not") && sqllex.IsWord(stmt, i+2, "exists") {
		i += 3
	}
	ref, _, ok := sqllex.ReadTableRef(stmt, i)
	return ref, ok
}

func parseCreateFunctionRef(stmt []sqllex.Token) (sqllex.TableRef, bool) {
	i := 0
	if !sqllex.IsWord(stmt, i, "create") {
		return sqllex.TableRef{}, false
	}
	i++
	if sqllex.IsWord(stmt, i, "or") && sqllex.IsWord(stmt, i+1, "replace") {
		i += 2
	}
	if !sqllex.IsWord(stmt, i, "function") && !sqllex.IsWord(stmt, i, "procedure") {
		return sqllex.TableRef{}, false
	}
	ref, _, ok := sqllex.ReadTableRef(stmt, i+1)
	return ref, ok
}

func parseCreateSchemaName(stmt []sqllex.Token) (string, bool) {
	i := 0
	if !sqllex.IsWord(stmt, i, "create") || !sqllex.IsWord(stmt, i+1, "schema") {
		return "", false
	}
	i += 2
	if sqllex.IsWord(stmt, i, "if") && sqllex.IsWord(stmt, i+1, "not") && sqllex.IsWord(stmt, i+2, "exists") {
		i += 3
	}
	if i >= len(stmt) || !stmt[i].IsIdent() {
		return "", false
	}
	return strings.ToLower(stmt[i].Text), true
}

func checkCrossDomainForeignKeys(upSQL, displayPath string) []Violation {
	tokens := sqllex.Tokenize(upSQL, migrationLexOpts)
	stmts := sqllex.SplitTokensOnSemicolon(tokens)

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

func parseCreateTableTokenSlice(stmt []sqllex.Token) (sqllex.TableRef, []sqllex.Token, bool) {
	i := 0
	if !sqllex.IsWord(stmt, i, "create") {
		return sqllex.TableRef{}, nil, false
	}
	i++
	if sqllex.IsWord(stmt, i, "temp") || sqllex.IsWord(stmt, i, "temporary") {
		return sqllex.TableRef{}, nil, false
	}
	if sqllex.IsWord(stmt, i, "unlogged") {
		i++
	}
	if !sqllex.IsWord(stmt, i, "table") {
		return sqllex.TableRef{}, nil, false
	}
	i++
	if sqllex.IsWord(stmt, i, "if") && sqllex.IsWord(stmt, i+1, "not") && sqllex.IsWord(stmt, i+2, "exists") {
		i += 3
	}
	ref, nextIdx, hasRef := sqllex.ReadTableRef(stmt, i)
	if !hasRef {
		return sqllex.TableRef{}, nil, false
	}
	i = nextIdx
	if i >= len(stmt) || stmt[i].Text != "(" {
		return sqllex.TableRef{}, nil, false
	}
	endParen := sqllex.FindMatchingParen(stmt, i)
	if endParen <= i {
		return sqllex.TableRef{}, nil, false
	}
	return ref, stmt[i+1 : endParen], true
}

func parseAlterTableTokenSlice(stmt []sqllex.Token) (sqllex.TableRef, []sqllex.Token, bool) {
	i := 0
	if !sqllex.IsWord(stmt, i, "alter") || !sqllex.IsWord(stmt, i+1, "table") {
		return sqllex.TableRef{}, nil, false
	}
	i += 2
	if sqllex.IsWord(stmt, i, "if") && sqllex.IsWord(stmt, i+1, "exists") {
		i += 2
	}
	if sqllex.IsWord(stmt, i, "only") {
		i++
	}
	ref, nextIdx, hasRef := sqllex.ReadTableRef(stmt, i)
	if !hasRef || nextIdx >= len(stmt) {
		return sqllex.TableRef{}, nil, false
	}
	return ref, stmt[nextIdx:], true
}

func findCrossDomainReferences(srcRef sqllex.TableRef, tokens []sqllex.Token, displayPath string) []Violation {
	srcSchema := srcRef.NormSchema()
	srcPrefix := tableOwnerPrefix(srcRef.Table)

	var violations []Violation
	for i := 0; i < len(tokens); i++ {
		if !sqllex.IsWord(tokens, i, "references") {
			continue
		}
		targetRef, nextIdx, hasTarget := sqllex.ReadTableRef(tokens, i+1)
		if !hasTarget {
			continue
		}
		i = nextIdx - 1

		targetSchema := targetRef.NormSchema()
		targetPrefix := tableOwnerPrefix(targetRef.Table)
		if srcSchema == targetSchema && srcPrefix != "" && srcPrefix == targetPrefix {
			continue
		}
		violations = append(violations, Violation{
			Check: "check4_cross_domain_fk",
			File:  displayPath,
			Message: fmt.Sprintf(
				"cross-domain foreign key is forbidden: table %q (owner %q) must not reference %q (owner %q)",
				srcRef.Canonical(), srcPrefix, targetRef.Canonical(), targetPrefix,
			),
		})
	}
	return violations
}

func normalizedSchema(schema string) string {
	if schema == "" {
		return schemaPublic
	}
	return strings.ToLower(schema)
}

func tableOwnerPrefix(tableName string) string {
	base := strings.ToLower(tableName)
	if _, after, ok := strings.Cut(base, "."); ok {
		base = after
	}
	if base == tableSysEventInbox {
		return tableSysEventInbox
	}
	if idx := strings.IndexByte(base, '_'); idx > 0 {
		return base[:idx+1]
	}
	return base
}
