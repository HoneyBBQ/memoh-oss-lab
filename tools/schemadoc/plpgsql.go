package main

import (
	"errors"
	"strings"
)

// Interpret the subset of PL/pgSQL that migrations use to apply grants and policies.
func (c *SchemaCatalog) applyDoBlock(stmt []sqlToken, sourceName string) error {
	var body string
	for _, tok := range stmt {
		if tok.kind == tokDollarString || tok.kind == tokString {
			body = tok.text
			break
		}
	}
	if body == "" {
		return nil
	}

	toks := tokenizeSQL(body)
	beginIdx := -1
	for i := range toks {
		if isWord(toks, i, "begin") {
			beginIdx = i + 1
			break
		}
	}
	if beginIdx < 0 {
		return nil
	}

	endIdx := len(toks)
	for i := len(toks) - 1; i >= beginIdx; i-- {
		if isWord(toks, i, "end") {
			endIdx = i
			break
		}
	}
	if endIdx <= beginIdx {
		return nil
	}

	env := make(map[string]string)
	_, err := c.execPLpgSQLBlock(toks[beginIdx:endIdx], 0, env, true, sourceName)
	return err
}

// execPLpgSQLBlock walks PL/pgSQL statements inside DO blocks until block terminators (END IF, ELSIF, ELSE, END LOOP).
func (c *SchemaCatalog) execPLpgSQLBlock(
	toks []sqlToken,
	pos int,
	env map[string]string,
	active bool,
	sourceName string,
) (int, error) {
	n := len(toks)
	for pos < n {
		if toks[pos].text == ";" {
			pos++
			continue
		}
		if isPLpgSQLBlockTerminator(toks, pos) {
			return pos, nil
		}
		if handled, nextPos, err := c.dispatchPLpgSQLControlStmt(toks, pos, env, active, sourceName); handled {
			if err != nil {
				return nextPos, err
			}
			pos = nextPos
			continue
		}
		semiIdx := findSemicolonOrEnd(toks, pos)
		stmt := toks[pos:semiIdx]
		if active && len(stmt) > 0 {
			if err := c.execPLpgSQLStatement(stmt, env, sourceName); err != nil {
				return semiIdx, err
			}
		}
		pos = semiIdx + 1
	}
	return pos, nil
}

func isPLpgSQLBlockTerminator(toks []sqlToken, pos int) bool {
	if isWord(toks, pos, "elsif") || isWord(toks, pos, "else") {
		return true
	}
	return isWord(toks, pos, "end") && (isWord(toks, pos+1, "if") || isWord(toks, pos+1, "loop"))
}

func (c *SchemaCatalog) dispatchPLpgSQLControlStmt(
	toks []sqlToken,
	pos int,
	env map[string]string,
	active bool,
	sourceName string,
) (bool, int, error) {
	n := len(toks)
	switch {
	case isWord(toks, pos, "if"):
		nextPos, err := c.execPLpgSQLIf(toks, pos, env, active, sourceName)
		return true, nextPos, err
	case isWord(toks, pos, "for") && pos+2 < n && toks[pos+1].isIdent() && isWord(toks, pos+2, "in"):
		nextPos, err := c.execPLpgSQLForLoop(toks, pos, env, active, sourceName)
		return true, nextPos, err
	case isWord(toks, pos, "foreach") && pos+2 < n && toks[pos+1].isIdent() && isWord(toks, pos+2, "in"):
		nextPos, err := c.execPLpgSQLForeachLoop(toks, pos, env, active, sourceName)
		return true, nextPos, err
	default:
		return false, pos, nil
	}
}

func findSemicolonOrEnd(toks []sqlToken, pos int) int {
	for pos < len(toks) && toks[pos].text != ";" {
		pos++
	}
	return pos
}

func (c *SchemaCatalog) execPLpgSQLIf(
	toks []sqlToken,
	pos int,
	env map[string]string,
	parentActive bool,
	sourceName string,
) (int, error) {
	n := len(toks)
	branchTaken := false

	for pos < n && (isWord(toks, pos, "if") || isWord(toks, pos, "elsif")) {
		pos++ // consume IF or ELSIF
		thenIdx := findTopLevelWord(toks, pos, "then")
		if thenIdx < 0 {
			return n, errors.New("unterminated IF condition in DO block")
		}
		cond := evalPLpgSQLCondition(toks[pos:thenIdx], env)
		runBranch := parentActive && !branchTaken && cond
		if cond {
			branchTaken = true
		}
		nextPos, err := c.execPLpgSQLBlock(toks, thenIdx+1, env, runBranch, sourceName)
		if err != nil {
			return nextPos, err
		}
		pos = nextPos
	}

	if isWord(toks, pos, "else") {
		runElse := parentActive && !branchTaken
		nextPos, err := c.execPLpgSQLBlock(toks, pos+1, env, runElse, sourceName)
		if err != nil {
			return nextPos, err
		}
		pos = nextPos
	}

	if isWord(toks, pos, "end") && isWord(toks, pos+1, "if") {
		return consumeOptionalSemicolon(toks, pos+2), nil
	}
	return pos, nil
}

func consumeOptionalSemicolon(toks []sqlToken, pos int) int {
	if pos < len(toks) && toks[pos].text == ";" {
		return pos + 1
	}
	return pos
}

func (c *SchemaCatalog) execPLpgSQLForLoop(
	toks []sqlToken,
	pos int,
	env map[string]string,
	parentActive bool,
	sourceName string,
) (int, error) {
	varName := strings.ToLower(toks[pos+1].text)
	loopIdx := findTopLevelWord(toks, pos+3, "loop")
	if loopIdx < 0 {
		return len(toks), errors.New("unterminated FOR ... LOOP in DO block")
	}

	values := extractStringLiteralsInClause(toks[pos+3 : loopIdx])
	bodyStart := loopIdx + 1

	if !parentActive || len(values) == 0 {
		endPos, err := c.execPLpgSQLBlock(toks, bodyStart, env, false, sourceName)
		if err != nil {
			return endPos, err
		}
		return consumeEndLoop(toks, endPos), nil
	}

	var endPos int
	prevVal, hadPrev := env[varName]
	for _, val := range values {
		env[varName] = val
		var err error
		endPos, err = c.execPLpgSQLBlock(toks, bodyStart, env, true, sourceName)
		if err != nil {
			return endPos, err
		}
	}
	if hadPrev {
		env[varName] = prevVal
	} else {
		delete(env, varName)
	}
	return consumeEndLoop(toks, endPos), nil
}

func (c *SchemaCatalog) execPLpgSQLForeachLoop(
	toks []sqlToken,
	pos int,
	env map[string]string,
	parentActive bool,
	sourceName string,
) (int, error) {
	varName := strings.ToLower(toks[pos+1].text)
	loopIdx := findTopLevelWord(toks, pos+3, "loop")
	if loopIdx < 0 {
		return len(toks), errors.New("unterminated FOREACH ... LOOP in DO block")
	}

	var values []string
	for _, tok := range toks[pos+3 : loopIdx] {
		if tok.kind == tokString {
			values = append(values, tok.text)
		}
	}
	bodyStart := loopIdx + 1

	if !parentActive || len(values) == 0 {
		endPos, err := c.execPLpgSQLBlock(toks, bodyStart, env, false, sourceName)
		if err != nil {
			return endPos, err
		}
		return consumeEndLoop(toks, endPos), nil
	}

	var endPos int
	prevVal, hadPrev := env[varName]
	for _, val := range values {
		env[varName] = val
		var err error
		endPos, err = c.execPLpgSQLBlock(toks, bodyStart, env, true, sourceName)
		if err != nil {
			return endPos, err
		}
	}
	if hadPrev {
		env[varName] = prevVal
	} else {
		delete(env, varName)
	}
	return consumeEndLoop(toks, endPos), nil
}

func consumeEndLoop(toks []sqlToken, pos int) int {
	if isWord(toks, pos, "end") && isWord(toks, pos+1, "loop") {
		pos += 2
		if pos < len(toks) && toks[pos].text == ";" {
			pos++
		}
	}
	return pos
}

func (c *SchemaCatalog) execPLpgSQLStatement(stmt []sqlToken, env map[string]string, sourceName string) error {
	if isWord(stmt, 0, "execute") {
		dynamicSQL := evalPLpgSQLExecute(stmt[1:], env)
		if dynamicSQL != "" {
			return c.applySQLBlock(dynamicSQL, sourceName)
		}
		return nil
	}
	return c.applyStatement(stmt, sourceName)
}

func evalPLpgSQLExecute(expr []sqlToken, env map[string]string) string {
	if len(expr) == 0 {
		return ""
	}
	// EXECUTE 'GRANT ...'
	if expr[0].kind == tokString {
		return expr[0].text
	}
	// EXECUTE format('...', arg1, arg2, ...)
	if isWord(expr, 0, "format") && len(expr) >= 2 && expr[1].text == "(" {
		closeIdx := findMatchingParen(expr, 1)
		if closeIdx < 0 {
			return ""
		}
		args := splitTopLevelComma(expr[2:closeIdx])
		if len(args) == 0 || len(args[0]) == 0 || args[0][0].kind != tokString {
			return ""
		}
		fmtStr := args[0][0].text
		resolvedArgs := make([]string, 0, len(args)-1)
		for _, rawArg := range args[1:] {
			resolvedArgs = append(resolvedArgs, evalSimpleScalar(rawArg, env))
		}
		return expandPGFormat(fmtStr, resolvedArgs)
	}
	return ""
}

func evalSimpleScalar(tokens []sqlToken, env map[string]string) string {
	if len(tokens) == 0 {
		return ""
	}
	if tokens[0].kind == tokString {
		return tokens[0].text
	}
	if tokens[0].isIdent() {
		if val, ok := env[strings.ToLower(tokens[0].text)]; ok {
			return val
		}
		return tokens[0].text
	}
	return formatTokens(tokens)
}

func expandPGFormat(fmtStr string, args []string) string {
	var sb strings.Builder
	argIdx := 0
	for i := 0; i < len(fmtStr); i++ {
		if fmtStr[i] != '%' || i+1 >= len(fmtStr) {
			sb.WriteByte(fmtStr[i])
			continue
		}
		spec := fmtStr[i+1]
		i++
		switch spec {
		case '%':
			sb.WriteByte('%')
		case 'I', 's':
			if argIdx < len(args) {
				sb.WriteString(args[argIdx])
				argIdx++
			}
		case 'L':
			if argIdx < len(args) {
				sb.WriteByte('\'')
				sb.WriteString(strings.ReplaceAll(args[argIdx], "'", "''"))
				sb.WriteByte('\'')
				argIdx++
			}
		default:
			sb.WriteByte('%')
			sb.WriteByte(spec)
		}
	}
	return sb.String()
}

func evalPLpgSQLCondition(cond []sqlToken, env map[string]string) bool {
	if len(cond) == 0 || !cond[0].isIdent() {
		return true
	}
	lhs, ok := env[strings.ToLower(cond[0].text)]
	if !ok {
		return true
	}
	if len(cond) == 3 {
		rhs := evalSimpleScalar(cond[2:3], env)
		switch cond[1].text {
		case "=":
			return lhs == rhs
		case "<>", "!=":
			return lhs != rhs
		}
	}
	if matched, handled := evalPLpgSQLInCondition(cond, lhs, env); handled {
		return matched
	}
	// Role-existence guards like EXISTS (SELECT 1 FROM pg_roles ...) always evaluate true for documentation.
	return true
}

func evalPLpgSQLInCondition(cond []sqlToken, lhs string, env map[string]string) (bool, bool) {
	negate := false
	inIdx := 1
	if isWord(cond, 1, "not") && isWord(cond, 2, "in") {
		negate = true
		inIdx = 2
	}
	if !isWord(cond, inIdx, "in") || inIdx+1 >= len(cond) || cond[inIdx+1].text != "(" {
		return false, false
	}
	closeIdx := findMatchingParen(cond, inIdx+1)
	if closeIdx <= inIdx+1 {
		return false, false
	}
	matched := false
	for _, item := range splitTopLevelComma(cond[inIdx+2 : closeIdx]) {
		if evalSimpleScalar(item, env) == lhs {
			matched = true
			break
		}
	}
	if negate {
		return !matched, true
	}
	return matched, true
}

func extractStringLiteralsInClause(toks []sqlToken) []string {
	for i := range toks {
		if isWord(toks, i, "in") && i+1 < len(toks) && toks[i+1].text == "(" {
			if closeIdx := findMatchingParen(toks, i+1); closeIdx > i+1 {
				var vals []string
				for _, t := range toks[i+2 : closeIdx] {
					if t.kind == tokString {
						vals = append(vals, t.text)
					}
				}
				return vals
			}
		}
	}
	return nil
}

func findTopLevelWord(toks []sqlToken, start int, wantLower string) int {
	depth := 0
	for i := start; i < len(toks); i++ {
		switch toks[i].text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && isWord(toks, i, wantLower) {
				return i
			}
		}
	}
	return -1
}
