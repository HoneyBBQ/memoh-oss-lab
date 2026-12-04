package main

import (
	"fmt"
	"strings"
)

// ColumnSchema describes a single table column.
type ColumnSchema struct {
	Name    string
	Type    string
	NotNull bool
	Default string
}

func parseColumnDefinition(tbl *TableSchema, tokens []sqlToken) (*ColumnSchema, []*ConstraintSchema) {
	if len(tokens) < 2 || !tokens[0].isIdent() {
		return nil, nil
	}
	colName := strings.ToLower(tokens[0].text)
	colType, idx := parseDataType(tokens, 1, false)
	if colType == "" {
		return nil, nil
	}

	col := &ColumnSchema{
		Name: colName,
		Type: colType,
	}
	var constraints []*ConstraintSchema

	for idx < len(tokens) {
		explicitName := ""
		if isWord(tokens, idx, "constraint") && idx+1 < len(tokens) && tokens[idx+1].isIdent() {
			explicitName = strings.ToLower(tokens[idx+1].text)
			idx += 2
			if idx >= len(tokens) {
				break
			}
		}
		nextIdx, colConstraints := applyColumnConstraintClause(tbl, col, explicitName, tokens, idx)
		constraints = append(constraints, colConstraints...)
		idx = nextIdx
	}

	return col, constraints
}

func applyColumnConstraintClause(
	tbl *TableSchema,
	col *ColumnSchema,
	explicitName string,
	tokens []sqlToken,
	idx int,
) (int, []*ConstraintSchema) {
	if handled, nextIdx := applyColumnNullabilityOrCollate(col, tokens, idx); handled {
		return nextIdx, nil
	}
	switch {
	case isWord(tokens, idx, "primary") && isWord(tokens, idx+1, "key"):
		col.NotNull = true
		name := explicitName
		if name == "" {
			name = tbl.Name + "_pkey"
		}
		return idx + 2, []*ConstraintSchema{{Name: name, Kind: ConstraintPrimaryKey, Columns: []string{col.Name}}}
	case isWord(tokens, idx, "unique"):
		return parseColumnUniqueClause(tbl, col.Name, explicitName, tokens, idx+1)
	case isWord(tokens, idx, "default"):
		exprEnd := scanDefaultExprEnd(tokens, idx+1)
		col.Default = formatTokens(tokens[idx+1 : exprEnd])
		return exprEnd, nil
	case isWord(tokens, idx, kwCheck) && idx+1 < len(tokens) && tokens[idx+1].text == "(":
		return parseColumnCheckClause(tbl, col.Name, explicitName, tokens, idx)
	case isWord(tokens, idx, "references"):
		fk, nextIdx := parseReferencesClause(tbl, []string{col.Name}, explicitName, tokens, idx)
		if fk == nil {
			return nextIdx, nil
		}
		return nextIdx, []*ConstraintSchema{fk}
	case isWord(tokens, idx, "generated"):
		return parseColumnGeneratedClause(col, tokens, idx+1), nil
	default:
		return idx + 1, nil
	}
}

func applyColumnNullabilityOrCollate(col *ColumnSchema, tokens []sqlToken, idx int) (bool, int) {
	switch {
	case isWord(tokens, idx, "not") && isWord(tokens, idx+1, "null"):
		col.NotNull = true
		return true, idx + 2
	case isWord(tokens, idx, "null"):
		col.NotNull = false
		return true, idx + 1
	case isWord(tokens, idx, "collate"):
		return true, idx + 2
	default:
		return false, idx
	}
}

func parseColumnUniqueClause(
	tbl *TableSchema,
	colName, explicitName string,
	tokens []sqlToken,
	idx int,
) (int, []*ConstraintSchema) {
	if isWord(tokens, idx, "nulls") {
		idx++
		if isWord(tokens, idx, "not") {
			idx++
		}
		if isWord(tokens, idx, "distinct") {
			idx++
		}
	}
	name := explicitName
	if name == "" {
		name = nextAutoConstraintName(tbl, fmt.Sprintf("%s_%s_key", tbl.Name, colName))
	}
	return idx, []*ConstraintSchema{{Name: name, Kind: ConstraintUnique, Columns: []string{colName}}}
}

func parseColumnCheckClause(
	tbl *TableSchema,
	colName, explicitName string,
	tokens []sqlToken,
	idx int,
) (int, []*ConstraintSchema) {
	closeIdx := findMatchingParen(tokens, idx+1)
	if closeIdx < 0 {
		return len(tokens), nil
	}
	name := explicitName
	if name == "" {
		name = nextAutoConstraintName(tbl, fmt.Sprintf("%s_%s_check", tbl.Name, colName))
	}
	cs := &ConstraintSchema{
		Name:      name,
		Kind:      ConstraintCheck,
		Columns:   []string{colName},
		CheckExpr: formatTokens(tokens[idx+2 : closeIdx]),
	}
	return closeIdx + 1, []*ConstraintSchema{cs}
}

func parseColumnGeneratedClause(col *ColumnSchema, tokens []sqlToken, idx int) int {
	if isWord(tokens, idx, "always") {
		idx++
	} else if isWord(tokens, idx, "by") && isWord(tokens, idx+1, "default") {
		idx += 2
	}
	if !isWord(tokens, idx, "as") {
		return idx
	}
	idx++
	if isWord(tokens, idx, "identity") {
		idx++
		if idx < len(tokens) && tokens[idx].text == "(" {
			if closeIdx := findMatchingParen(tokens, idx); closeIdx > idx {
				idx = closeIdx + 1
			}
		}
		if col.Default == "" {
			col.Default = "IDENTITY"
		}
		return idx
	}
	if idx < len(tokens) && tokens[idx].text == "(" {
		if closeIdx := findMatchingParen(tokens, idx); closeIdx > idx {
			col.Default = "GENERATED (" + formatTokens(tokens[idx+1:closeIdx]) + ")"
			idx = closeIdx + 1
			if isWord(tokens, idx, "stored") {
				idx++
			}
		}
	}
	return idx
}

func parseDataType(tokens []sqlToken, start int, stopOnUsing bool) (string, int) {
	i := start
	base, nextIdx, ok := parseBaseDataType(tokens, i, stopOnUsing)
	if !ok {
		return "", start
	}
	i = nextIdx

	// Optional array brackets: [] or [N]
	var suffix strings.Builder
	for i+1 < len(tokens) && tokens[i].text == "[" {
		j := i + 1
		for j < len(tokens) && tokens[j].text != "]" {
			j++
		}
		if j >= len(tokens) {
			break
		}
		suffix.WriteString("[]")
		i = j + 1
	}

	return base + suffix.String(), i
}

func parseBaseDataType(tokens []sqlToken, i int, stopOnUsing bool) (string, int, bool) {
	switch {
	case isWord(tokens, i, "double") && isWord(tokens, i+1, "precision"):
		return "DOUBLE PRECISION", i + 2, true
	case isWord(tokens, i, "character") && isWord(tokens, i+1, "varying"):
		return "VARCHAR", i + 2, true
	case isWord(tokens, i, "bit") && isWord(tokens, i+1, "varying"):
		return "VARBIT", i + 2, true
	case isWord(tokens, i, "timestamp") || isWord(tokens, i, "time"):
		return parseTemporalDataType(tokens, i), parseTemporalDataTypeEnd(tokens, i), true
	default:
		return parseNamedDataType(tokens, i, stopOnUsing)
	}
}

func parseNamedDataType(tokens []sqlToken, i int, stopOnUsing bool) (string, int, bool) {
	if i >= len(tokens) || !tokens[i].isIdent() || isColumnModifierKeyword(tokens, i, stopOnUsing) {
		return "", i, false
	}
	typeName := strings.ToUpper(tokens[i].text)
	i++
	if i+1 < len(tokens) && tokens[i].text == "." && tokens[i+1].isIdent() {
		typeName = strings.ToLower(typeName) + "." + strings.ToUpper(tokens[i+1].text)
		i += 2
	}
	if i < len(tokens) && tokens[i].text == "(" {
		if closeIdx := findMatchingParen(tokens, i); closeIdx > i {
			typeName += "(" + formatTokens(tokens[i+1:closeIdx]) + ")"
			i = closeIdx + 1
		}
	}
	return typeName, i, true
}

func parseTemporalDataType(tokens []sqlToken, i int) string {
	base := strings.ToUpper(tokens[i].text)
	i++
	if i < len(tokens) && tokens[i].text == "(" {
		if closeIdx := findMatchingParen(tokens, i); closeIdx > i {
			base += "(" + formatTokens(tokens[i+1:closeIdx]) + ")"
			i = closeIdx + 1
		}
	}
	if isWord(tokens, i, "with") && isWord(tokens, i+1, "time") && isWord(tokens, i+2, "zone") {
		if strings.HasPrefix(base, "TIMESTAMP") && !strings.Contains(base, "(") {
			return "TIMESTAMPTZ"
		}
		return base + " WITH TIME ZONE"
	}
	return base
}

func parseTemporalDataTypeEnd(tokens []sqlToken, i int) int {
	i++
	if i < len(tokens) && tokens[i].text == "(" {
		if closeIdx := findMatchingParen(tokens, i); closeIdx > i {
			i = closeIdx + 1
		}
	}
	if (isWord(tokens, i, "with") || isWord(tokens, i, "without")) &&
		isWord(tokens, i+1, "time") && isWord(tokens, i+2, "zone") {
		i += 3
	}
	return i
}

func isColumnModifierKeyword(tokens []sqlToken, idx int, stopOnUsing bool) bool {
	if idx >= len(tokens) || tokens[idx].kind != tokWord {
		return false
	}
	if isWord(tokens, idx, "not") && isWord(tokens, idx+1, "null") {
		return true
	}
	switch strings.ToLower(tokens[idx].text) {
	case "null", "primary", "unique", "default", kwCheck, "references", "constraint", "generated", "collate":
		return true
	case "using":
		return stopOnUsing
	}
	return false
}

func scanDefaultExprEnd(tokens []sqlToken, start int) int {
	if start >= len(tokens) {
		return start
	}
	// Special case: DEFAULT NULL
	if isWord(tokens, start, "null") {
		return start + 1
	}
	depth := 0
	for i := start; i < len(tokens); i++ {
		switch tokens[i].text {
		case "(", "[":
			depth++
			continue
		case ")", "]":
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && isColumnModifierKeyword(tokens, i, false) {
			return i
		}
	}
	return len(tokens)
}
