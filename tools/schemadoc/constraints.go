package main

import (
	"fmt"
	"strings"

	"github.com/felinics/memoh/v2/tools/internal/sqllex"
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

func isTableConstraintStart(tokens []sqllex.Token) bool {
	if len(tokens) == 0 {
		return false
	}
	idx := 0
	if sqllex.IsWord(tokens, 0, "constraint") && len(tokens) >= 3 && tokens[1].IsIdent() {
		idx = 2
	}
	return isKeyConstraintStart(tokens, idx) ||
		(sqllex.IsWord(tokens, idx, kwCheck) && len(tokens) > idx+1 && tokens[idx+1].Text == "(") ||
		sqllex.IsWord(tokens, idx, "exclude")
}

func isKeyConstraintStart(tokens []sqllex.Token, idx int) bool {
	if sqllex.IsWord(tokens, idx, "primary") || sqllex.IsWord(tokens, idx, "foreign") {
		return sqllex.IsWord(tokens, idx+1, "key")
	}
	return sqllex.IsWord(tokens, idx, "unique") && len(tokens) > idx+1 && (tokens[idx+1].Text == "(" || sqllex.IsWord(tokens, idx+1, "nulls"))
}

func parseReferencesClause(
	tbl *TableSchema,
	srcCols []string,
	explicitName string,
	tokens []sqllex.Token,
	idx int,
) (*ConstraintSchema, int) {
	if !sqllex.IsWord(tokens, idx, "references") {
		return nil, idx
	}
	targetRef, nextIdx, ok := sqllex.ReadTableRef(tokens, idx+1)
	if !ok {
		return nil, idx + 1
	}
	idx = nextIdx

	var refCols []string
	if idx < len(tokens) && tokens[idx].Text == "(" {
		if closeIdx := sqllex.FindMatchingParen(tokens, idx); closeIdx > idx {
			refCols = sqllex.ParseIdentList(tokens[idx+1 : closeIdx])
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
		RefSchema:  targetRef.NormSchema(),
		RefTable:   targetRef.Table,
		RefColumns: refCols,
		OnDelete:   onDelete,
		OnUpdate:   onUpdate,
	}, idx
}

func parseReferenceModifiers(tokens []sqllex.Token, idx int) (string, string, int) {
	var onDelete, onUpdate string
	for idx < len(tokens) {
		switch {
		case sqllex.IsWord(tokens, idx, "on") && sqllex.IsWord(tokens, idx+1, "delete"):
			onDelete, idx = parseReferentialAction(tokens, idx+2)
		case sqllex.IsWord(tokens, idx, "on") && sqllex.IsWord(tokens, idx+1, "update"):
			onUpdate, idx = parseReferentialAction(tokens, idx+2)
		case sqllex.IsWord(tokens, idx, "match"):
			idx += 2
		case sqllex.IsWord(tokens, idx, "not") && sqllex.IsWord(tokens, idx+1, "deferrable"):
			idx += 2
		case sqllex.IsWord(tokens, idx, "deferrable"):
			idx++
		case sqllex.IsWord(tokens, idx, "initially") && (sqllex.IsWord(tokens, idx+1, "deferred") || sqllex.IsWord(tokens, idx+1, "immediate")):
			idx += 2
		default:
			return onDelete, onUpdate, idx
		}
	}
	return onDelete, onUpdate, idx
}

func parseReferentialAction(tokens []sqllex.Token, idx int) (string, int) {
	if sqllex.IsWord(tokens, idx, "no") && sqllex.IsWord(tokens, idx+1, "action") {
		return "NO ACTION", idx + 2
	}
	if sqllex.IsWord(tokens, idx, "set") && (sqllex.IsWord(tokens, idx+1, "null") || sqllex.IsWord(tokens, idx+1, "default")) {
		act := "SET " + strings.ToUpper(tokens[idx+1].Text)
		idx += 2
		if idx < len(tokens) && tokens[idx].Text == "(" {
			if closeIdx := sqllex.FindMatchingParen(tokens, idx); closeIdx > idx {
				act += " (" + strings.Join(sqllex.ParseIdentList(tokens[idx+1:closeIdx]), ", ") + ")"
				idx = closeIdx + 1
			}
		}
		return act, idx
	}
	if sqllex.IsWord(tokens, idx, "cascade") || sqllex.IsWord(tokens, idx, "restrict") {
		return strings.ToUpper(tokens[idx].Text), idx + 1
	}
	return "", idx
}

func parseTableConstraint(tbl *TableSchema, tokens []sqllex.Token, forcedName string) *ConstraintSchema {
	idx := 0
	name := forcedName
	if sqllex.IsWord(tokens, idx, "constraint") && idx+1 < len(tokens) && tokens[idx+1].IsIdent() {
		name = strings.ToLower(tokens[idx+1].Text)
		idx += 2
	}

	switch {
	case sqllex.IsWord(tokens, idx, "primary") && sqllex.IsWord(tokens, idx+1, "key"):
		return parseKeyTableConstraint(tbl, name, tokens[idx+2:], ConstraintPrimaryKey, "_pkey")
	case sqllex.IsWord(tokens, idx, "unique"):
		return parseUniqueTableConstraint(tbl, name, tokens[idx+1:])
	case sqllex.IsWord(tokens, idx, "foreign") && sqllex.IsWord(tokens, idx+1, "key"):
		return parseForeignKeyTableConstraint(tbl, name, tokens[idx+2:])
	case sqllex.IsWord(tokens, idx, kwCheck) && idx+1 < len(tokens) && tokens[idx+1].Text == "(":
		return parseCheckTableConstraint(tbl, name, tokens[idx+1:])
	case sqllex.IsWord(tokens, idx, "exclude"):
		if name == "" {
			name = nextAutoConstraintName(tbl, tbl.Name+"_excl")
		}
		return &ConstraintSchema{
			Name:      name,
			Kind:      ConstraintExclude,
			CheckExpr: sqllex.FormatTokens(tokens[idx+1:]),
		}
	}
	return nil
}

func parseKeyTableConstraint(tbl *TableSchema, name string, rest []sqllex.Token, kind ConstraintKind, defaultSuffix string) *ConstraintSchema {
	if len(rest) == 0 || rest[0].Text != "(" {
		return nil
	}
	closeIdx := sqllex.FindMatchingParen(rest, 0)
	if closeIdx < 0 {
		return nil
	}
	cols := sqllex.ParseIdentList(rest[1:closeIdx])
	if name == "" {
		name = tbl.Name + defaultSuffix
	}
	return &ConstraintSchema{Name: name, Kind: kind, Columns: cols}
}

func parseUniqueTableConstraint(tbl *TableSchema, name string, rest []sqllex.Token) *ConstraintSchema {
	idx := 0
	if sqllex.IsWord(rest, idx, "nulls") {
		idx++
		if sqllex.IsWord(rest, idx, "not") {
			idx++
		}
		if sqllex.IsWord(rest, idx, "distinct") {
			idx++
		}
	}
	if idx >= len(rest) || rest[idx].Text != "(" {
		return nil
	}
	closeIdx := sqllex.FindMatchingParen(rest, idx)
	if closeIdx < 0 {
		return nil
	}
	cols := sqllex.ParseIdentList(rest[idx+1 : closeIdx])
	if name == "" {
		name = nextAutoConstraintName(tbl, fmt.Sprintf("%s_%s_key", tbl.Name, strings.Join(cols, "_")))
	}
	return &ConstraintSchema{Name: name, Kind: ConstraintUnique, Columns: cols}
}

func parseForeignKeyTableConstraint(tbl *TableSchema, name string, rest []sqllex.Token) *ConstraintSchema {
	if len(rest) == 0 || rest[0].Text != "(" {
		return nil
	}
	closeIdx := sqllex.FindMatchingParen(rest, 0)
	if closeIdx < 0 {
		return nil
	}
	cols := sqllex.ParseIdentList(rest[1:closeIdx])
	fk, _ := parseReferencesClause(tbl, cols, name, rest, closeIdx+1)
	return fk
}

func parseCheckTableConstraint(tbl *TableSchema, name string, rest []sqllex.Token) *ConstraintSchema {
	closeIdx := sqllex.FindMatchingParen(rest, 0)
	if closeIdx < 0 {
		return nil
	}
	if name == "" {
		name = nextAutoConstraintName(tbl, tbl.Name+"_check")
	}
	return &ConstraintSchema{
		Name:      name,
		Kind:      ConstraintCheck,
		CheckExpr: sqllex.FormatTokens(rest[1:closeIdx]),
	}
}
