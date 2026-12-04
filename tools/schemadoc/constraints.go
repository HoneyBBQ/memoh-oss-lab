package main

import (
	"fmt"
	"strings"
)

const (
	ConstraintPrimaryKey ConstraintKind = "PRIMARY KEY"
	ConstraintUnique     ConstraintKind = "UNIQUE"
	ConstraintForeignKey ConstraintKind = "FOREIGN KEY"
	ConstraintCheck      ConstraintKind = "CHECK"
	ConstraintExclude    ConstraintKind = "EXCLUDE"
)

// ConstraintKind enumerates supported SQL table/column constraint types.
type ConstraintKind string

// ConstraintSchema describes a PRIMARY KEY, UNIQUE, FOREIGN KEY, CHECK, or EXCLUDE constraint.
type ConstraintSchema struct {
	Name       string
	Kind       ConstraintKind
	Columns    []string
	RefSchema  string
	RefTable   string
	RefColumns []string
	OnDelete   string
	OnUpdate   string
	CheckExpr  string
}

func isTableConstraintStart(tokens []sqlToken) bool {
	if len(tokens) == 0 {
		return false
	}
	idx := 0
	if isWord(tokens, 0, "constraint") && len(tokens) >= 3 && tokens[1].isIdent() {
		idx = 2
	}
	return isKeyConstraintStart(tokens, idx) ||
		(isWord(tokens, idx, kwCheck) && len(tokens) > idx+1 && tokens[idx+1].text == "(") ||
		isWord(tokens, idx, "exclude")
}

func isKeyConstraintStart(tokens []sqlToken, idx int) bool {
	if isWord(tokens, idx, "primary") || isWord(tokens, idx, "foreign") {
		return isWord(tokens, idx+1, "key")
	}
	return isWord(tokens, idx, "unique") && len(tokens) > idx+1 && (tokens[idx+1].text == "(" || isWord(tokens, idx+1, "nulls"))
}

func parseReferencesClause(
	tbl *TableSchema,
	srcCols []string,
	explicitName string,
	tokens []sqlToken,
	idx int,
) (*ConstraintSchema, int) {
	if !isWord(tokens, idx, "references") {
		return nil, idx
	}
	targetRef, nextIdx, ok := readTableRef(tokens, idx+1)
	if !ok {
		return nil, idx + 1
	}
	idx = nextIdx

	var refCols []string
	if idx < len(tokens) && tokens[idx].text == "(" {
		if closeIdx := findMatchingParen(tokens, idx); closeIdx > idx {
			refCols = parseIdentList(tokens[idx+1 : closeIdx])
			idx = closeIdx + 1
		}
	}

	onDelete, onUpdate, nextIdx := parseReferenceModifiers(tokens, idx)
	idx = nextIdx

	name := explicitName
	if name == "" {
		name = nextAutoConstraintName(tbl, fmt.Sprintf("%s_%s_fkey", tbl.Name, strings.Join(srcCols, "_")))
	}
	return &ConstraintSchema{
		Name:       name,
		Kind:       ConstraintForeignKey,
		Columns:    srcCols,
		RefSchema:  targetRef.normSchema(),
		RefTable:   targetRef.table,
		RefColumns: refCols,
		OnDelete:   onDelete,
		OnUpdate:   onUpdate,
	}, idx
}

func parseReferenceModifiers(tokens []sqlToken, idx int) (string, string, int) {
	var onDelete, onUpdate string
	for idx < len(tokens) {
		switch {
		case isWord(tokens, idx, "on") && isWord(tokens, idx+1, "delete"):
			onDelete, idx = parseReferentialAction(tokens, idx+2)
		case isWord(tokens, idx, "on") && isWord(tokens, idx+1, "update"):
			onUpdate, idx = parseReferentialAction(tokens, idx+2)
		case isWord(tokens, idx, "match"):
			idx += 2
		case isWord(tokens, idx, "not") && isWord(tokens, idx+1, "deferrable"):
			idx += 2
		case isWord(tokens, idx, "deferrable"):
			idx++
		case isWord(tokens, idx, "initially") && (isWord(tokens, idx+1, "deferred") || isWord(tokens, idx+1, "immediate")):
			idx += 2
		default:
			return onDelete, onUpdate, idx
		}
	}
	return onDelete, onUpdate, idx
}

func parseReferentialAction(tokens []sqlToken, idx int) (string, int) {
	if isWord(tokens, idx, "no") && isWord(tokens, idx+1, "action") {
		return "NO ACTION", idx + 2
	}
	if isWord(tokens, idx, "set") && (isWord(tokens, idx+1, "null") || isWord(tokens, idx+1, "default")) {
		act := "SET " + strings.ToUpper(tokens[idx+1].text)
		idx += 2
		if idx < len(tokens) && tokens[idx].text == "(" {
			if closeIdx := findMatchingParen(tokens, idx); closeIdx > idx {
				act += " (" + strings.Join(parseIdentList(tokens[idx+1:closeIdx]), ", ") + ")"
				idx = closeIdx + 1
			}
		}
		return act, idx
	}
	if isWord(tokens, idx, "cascade") || isWord(tokens, idx, "restrict") {
		return strings.ToUpper(tokens[idx].text), idx + 1
	}
	return "", idx
}

func parseTableConstraint(tbl *TableSchema, tokens []sqlToken, forcedName string) *ConstraintSchema {
	idx := 0
	name := forcedName
	if isWord(tokens, idx, "constraint") && idx+1 < len(tokens) && tokens[idx+1].isIdent() {
		name = strings.ToLower(tokens[idx+1].text)
		idx += 2
	}

	switch {
	case isWord(tokens, idx, "primary") && isWord(tokens, idx+1, "key"):
		return parseKeyTableConstraint(tbl, name, tokens[idx+2:], ConstraintPrimaryKey, "_pkey")
	case isWord(tokens, idx, "unique"):
		return parseUniqueTableConstraint(tbl, name, tokens[idx+1:])
	case isWord(tokens, idx, "foreign") && isWord(tokens, idx+1, "key"):
		return parseForeignKeyTableConstraint(tbl, name, tokens[idx+2:])
	case isWord(tokens, idx, kwCheck) && idx+1 < len(tokens) && tokens[idx+1].text == "(":
		return parseCheckTableConstraint(tbl, name, tokens[idx+1:])
	case isWord(tokens, idx, "exclude"):
		if name == "" {
			name = nextAutoConstraintName(tbl, tbl.Name+"_excl")
		}
		return &ConstraintSchema{
			Name:      name,
			Kind:      ConstraintExclude,
			CheckExpr: formatTokens(tokens[idx+1:]),
		}
	}
	return nil
}

func parseKeyTableConstraint(tbl *TableSchema, name string, rest []sqlToken, kind ConstraintKind, defaultSuffix string) *ConstraintSchema {
	if len(rest) == 0 || rest[0].text != "(" {
		return nil
	}
	closeIdx := findMatchingParen(rest, 0)
	if closeIdx < 0 {
		return nil
	}
	cols := parseIdentList(rest[1:closeIdx])
	if name == "" {
		name = tbl.Name + defaultSuffix
	}
	return &ConstraintSchema{Name: name, Kind: kind, Columns: cols}
}

func parseUniqueTableConstraint(tbl *TableSchema, name string, rest []sqlToken) *ConstraintSchema {
	idx := 0
	if isWord(rest, idx, "nulls") {
		idx++
		if isWord(rest, idx, "not") {
			idx++
		}
		if isWord(rest, idx, "distinct") {
			idx++
		}
	}
	if idx >= len(rest) || rest[idx].text != "(" {
		return nil
	}
	closeIdx := findMatchingParen(rest, idx)
	if closeIdx < 0 {
		return nil
	}
	cols := parseIdentList(rest[idx+1 : closeIdx])
	if name == "" {
		name = nextAutoConstraintName(tbl, fmt.Sprintf("%s_%s_key", tbl.Name, strings.Join(cols, "_")))
	}
	return &ConstraintSchema{Name: name, Kind: ConstraintUnique, Columns: cols}
}

func parseForeignKeyTableConstraint(tbl *TableSchema, name string, rest []sqlToken) *ConstraintSchema {
	if len(rest) == 0 || rest[0].text != "(" {
		return nil
	}
	closeIdx := findMatchingParen(rest, 0)
	if closeIdx < 0 {
		return nil
	}
	cols := parseIdentList(rest[1:closeIdx])
	fk, _ := parseReferencesClause(tbl, cols, name, rest, closeIdx+1)
	return fk
}

func parseCheckTableConstraint(tbl *TableSchema, name string, rest []sqlToken) *ConstraintSchema {
	closeIdx := findMatchingParen(rest, 0)
	if closeIdx < 0 {
		return nil
	}
	if name == "" {
		name = nextAutoConstraintName(tbl, tbl.Name+"_check")
	}
	return &ConstraintSchema{
		Name:      name,
		Kind:      ConstraintCheck,
		CheckExpr: formatTokens(rest[1:closeIdx]),
	}
}
