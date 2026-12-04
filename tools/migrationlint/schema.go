package main

import (
	"fmt"
	"strings"
)

func checkMigrationSchemaIsolation(upSQL, displayPath, expectedSchema string) []Violation {
	tokens := tokenizeSQL(upSQL, false)
	stmts := splitTokensOnSemicolon(tokens)

	var violations []Violation
	for _, stmt := range stmts {
		for _, sub := range topLevelSubStatements(stmt) {
			violations = append(violations, checkSchemaIsolatedSubStmt(sub, displayPath, expectedSchema)...)
		}
	}
	return violations
}

func checkSchemaIsolatedSubStmt(stmt []sqlToken, displayPath, expectedSchema string) []Violation {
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

func checkSchemaTarget(ref tableRef, kind, displayPath, expectedSchema string) []Violation {
	if normalizedSchema(ref.schema) == expectedSchema {
		return nil
	}
	return []Violation{{
		Check:   checkSchemaIsolation,
		File:    displayPath,
		Message: fmt.Sprintf("migration %s %q must be in schema %q", kind, ref.canonical(), expectedSchema),
	}}
}

func parseCreateViewRef(stmt []sqlToken) (tableRef, bool) {
	i := 0
	if !isWord(stmt, i, "create") {
		return tableRef{}, false
	}
	i++
	if isWord(stmt, i, "or") && isWord(stmt, i+1, "replace") {
		i += 2
	}
	if isWord(stmt, i, "temp") || isWord(stmt, i, "temporary") {
		return tableRef{}, false
	}
	if isWord(stmt, i, "recursive") || isWord(stmt, i, "materialized") {
		i++
	}
	if !isWord(stmt, i, "view") {
		return tableRef{}, false
	}
	i++
	if isWord(stmt, i, "if") && isWord(stmt, i+1, "not") && isWord(stmt, i+2, "exists") {
		i += 3
	}
	ref, _, ok := readTableRef(stmt, i)
	return ref, ok
}

func parseCreateFunctionRef(stmt []sqlToken) (tableRef, bool) {
	i := 0
	if !isWord(stmt, i, "create") {
		return tableRef{}, false
	}
	i++
	if isWord(stmt, i, "or") && isWord(stmt, i+1, "replace") {
		i += 2
	}
	if !isWord(stmt, i, "function") && !isWord(stmt, i, "procedure") {
		return tableRef{}, false
	}
	ref, _, ok := readTableRef(stmt, i+1)
	return ref, ok
}

func parseCreateSchemaName(stmt []sqlToken) (string, bool) {
	i := 0
	if !isWord(stmt, i, "create") || !isWord(stmt, i+1, "schema") {
		return "", false
	}
	i += 2
	if isWord(stmt, i, "if") && isWord(stmt, i+1, "not") && isWord(stmt, i+2, "exists") {
		i += 3
	}
	if i >= len(stmt) || !stmt[i].isIdent() {
		return "", false
	}
	return strings.ToLower(stmt[i].text), true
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

func parseCreateTableTokenSlice(stmt []sqlToken) (tableRef, []sqlToken, bool) {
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

func parseAlterTableTokenSlice(stmt []sqlToken) (tableRef, []sqlToken, bool) {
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
