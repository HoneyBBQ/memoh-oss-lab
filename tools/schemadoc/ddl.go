package main

import (
	"slices"
	"strings"
)

// IndexSchema describes a CREATE [UNIQUE] INDEX statement on a table.
type IndexSchema struct {
	Name        string
	Unique      bool
	Method      string
	Expressions []string
	Include     []string
	Where       string
}

// TriggerSchema describes a CREATE [CONSTRAINT] TRIGGER on a table.
type TriggerSchema struct {
	Name         string
	IsConstraint bool
	Timing       string
	Events       []string
	Deferrable   string
	ForEach      string
	When         string
	Function     string
}

// PolicySchema describes a PostgreSQL RLS policy on a table.
type PolicySchema struct {
	Name       string
	Permissive string
	Command    string
	Roles      []string
	UsingExpr  string
	CheckExpr  string
}

func (c *SchemaCatalog) applyCreate(stmt []sqlToken) error {
	i := 1
	if isWord(stmt, i, "or") && isWord(stmt, i+1, "replace") {
		i += 2
	}

	if isWord(stmt, i, "unlogged") && isWord(stmt, i+1, "table") {
		c.applyCreateTable(stmt, i+2)
		return nil
	}
	if isWord(stmt, i, "table") {
		c.applyCreateTable(stmt, i+1)
		return nil
	}

	if isWord(stmt, i, "unique") && isWord(stmt, i+1, "index") {
		c.applyCreateIndex(stmt, i+2, true)
		return nil
	}
	if isWord(stmt, i, "index") {
		c.applyCreateIndex(stmt, i+1, false)
		return nil
	}

	if isWord(stmt, i, "constraint") && isWord(stmt, i+1, "trigger") {
		c.applyCreateTrigger(stmt, i+2, true)
		return nil
	}
	if isWord(stmt, i, "trigger") {
		c.applyCreateTrigger(stmt, i+1, false)
		return nil
	}

	if isWord(stmt, i, "policy") {
		c.applyCreatePolicy(stmt, i+1)
		return nil
	}

	return nil
}

func (c *SchemaCatalog) applyCreateIndex(stmt []sqlToken, idx int, unique bool) {
	idxName, ref, method, parenIdx, ok := parseCreateIndexHeader(stmt, idx)
	if !ok {
		return
	}
	closeIdx := findMatchingParen(stmt, parenIdx)
	if closeIdx < 0 {
		return
	}
	exprItems := splitTopLevelComma(stmt[parenIdx+1 : closeIdx])
	exprs := make([]string, 0, len(exprItems))
	for _, item := range exprItems {
		if len(item) > 0 {
			exprs = append(exprs, formatTokens(item))
		}
	}
	includeCols, whereExpr := parseCreateIndexTail(stmt, closeIdx+1)
	upsertIndex(c.ensureTable(ref), &IndexSchema{
		Name:        idxName,
		Unique:      unique,
		Method:      method,
		Expressions: exprs,
		Include:     includeCols,
		Where:       whereExpr,
	})
}

func parseCreateIndexHeader(stmt []sqlToken, idx int) (string, tableRef, string, int, bool) {
	if isWord(stmt, idx, "concurrently") {
		idx++
	}
	if isWord(stmt, idx, "if") && isWord(stmt, idx+1, "not") && isWord(stmt, idx+2, "exists") {
		idx += 3
	}
	if idx >= len(stmt) || !stmt[idx].isIdent() || !isWord(stmt, idx+1, "on") {
		return "", tableRef{}, "", 0, false
	}
	idxName := strings.ToLower(stmt[idx].text)
	idx += 2
	if isWord(stmt, idx, "only") {
		idx++
	}
	ref, nextIdx, ok := readTableRef(stmt, idx)
	if !ok {
		return "", tableRef{}, "", 0, false
	}
	idx = nextIdx
	method := "btree"
	if isWord(stmt, idx, "using") && idx+1 < len(stmt) && stmt[idx+1].isIdent() {
		method = strings.ToLower(stmt[idx+1].text)
		idx += 2
	}
	if idx >= len(stmt) || stmt[idx].text != "(" {
		return "", tableRef{}, "", 0, false
	}
	return idxName, ref, method, idx, true
}

func parseCreateIndexTail(stmt []sqlToken, idx int) ([]string, string) {
	var includeCols []string
	if isWord(stmt, idx, "include") && idx+1 < len(stmt) && stmt[idx+1].text == "(" {
		if incClose := findMatchingParen(stmt, idx+1); incClose > idx+1 {
			includeCols = parseIdentList(stmt[idx+2 : incClose])
			idx = incClose + 1
		}
	}
	for idx < len(stmt) {
		if isWord(stmt, idx, "where") {
			return includeCols, formatTokens(stmt[idx+1:])
		}
		idx++
	}
	return includeCols, ""
}

func upsertIndex(tbl *TableSchema, entry *IndexSchema) {
	for i, existing := range tbl.Indexes {
		if existing.Name == entry.Name {
			tbl.Indexes[i] = entry
			return
		}
	}
	tbl.Indexes = append(tbl.Indexes, entry)
}

func (c *SchemaCatalog) applyCreateTrigger(stmt []sqlToken, idx int, isConstraint bool) {
	if idx >= len(stmt) || !stmt[idx].isIdent() {
		return
	}
	trgName := strings.ToLower(stmt[idx].text)
	idx++

	timing, idx := parseTriggerTiming(stmt, idx)
	events, idx := parseTriggerEvents(stmt, idx)
	if !isWord(stmt, idx, "on") {
		return
	}
	ref, nextIdx, ok := readTableRef(stmt, idx+1)
	if !ok {
		return
	}

	deferrable, forEach, whenExpr, fnCall := parseTriggerOptions(stmt, nextIdx)
	upsertTrigger(c.ensureTable(ref), &TriggerSchema{
		Name:         trgName,
		IsConstraint: isConstraint,
		Timing:       timing,
		Events:       events,
		Deferrable:   deferrable,
		ForEach:      forEach,
		When:         whenExpr,
		Function:     fnCall,
	})
}

func parseTriggerTiming(stmt []sqlToken, idx int) (string, int) {
	switch {
	case isWord(stmt, idx, "before") || isWord(stmt, idx, "after"):
		return strings.ToUpper(stmt[idx].text), idx + 1
	case isWord(stmt, idx, "instead") && isWord(stmt, idx+1, "of"):
		return "INSTEAD OF", idx + 2
	default:
		return "", idx
	}
}

func parseTriggerEvents(stmt []sqlToken, idx int) ([]string, int) {
	var events []string
	for idx < len(stmt) && !isWord(stmt, idx, "on") {
		if isWord(stmt, idx, "or") {
			idx++
			continue
		}
		if isWord(stmt, idx, "update") && isWord(stmt, idx+1, "of") {
			idx += 2
			var cols []string
			for idx < len(stmt) && !isWord(stmt, idx, "or") && !isWord(stmt, idx, "on") {
				if stmt[idx].isIdent() {
					cols = append(cols, strings.ToLower(stmt[idx].text))
				}
				idx++
			}
			events = append(events, "UPDATE OF "+strings.Join(cols, ", "))
			continue
		}
		if stmt[idx].isIdent() {
			events = append(events, strings.ToUpper(stmt[idx].text))
		}
		idx++
	}
	return events, idx
}

func parseTriggerOptions(stmt []sqlToken, idx int) (string, string, string, string) {
	var deferParts []string
	forEach := "FOR EACH STATEMENT"
	var whenExpr, fnCall string
	for idx < len(stmt) {
		if part, nextIdx, ok := parseTriggerDeferrable(stmt, idx); ok {
			deferParts = append(deferParts, part)
			idx = nextIdx
			continue
		}
		switch {
		case isWord(stmt, idx, "from"):
			idx = skipOptionalTableRef(stmt, idx+1)
		case isWord(stmt, idx, "for"):
			forEach, idx = parseTriggerForEach(stmt, idx+1, forEach)
		case isWord(stmt, idx, "when") && idx+1 < len(stmt) && stmt[idx+1].text == "(":
			whenExpr, idx = parseParenBodyOrAdvance(stmt, idx)
		case isWord(stmt, idx, "execute") && (isWord(stmt, idx+1, "function") || isWord(stmt, idx+1, "procedure")):
			fnCall = formatTokens(stmt[idx+2:])
			idx = len(stmt)
		default:
			idx++
		}
	}
	return strings.Join(deferParts, " "), forEach, whenExpr, fnCall
}

func skipOptionalTableRef(stmt []sqlToken, idx int) int {
	if _, afterRef, hasRef := readTableRef(stmt, idx); hasRef {
		return afterRef
	}
	return idx + 1
}

func parseTriggerDeferrable(stmt []sqlToken, idx int) (string, int, bool) {
	switch {
	case isWord(stmt, idx, "not") && isWord(stmt, idx+1, "deferrable"):
		return "NOT DEFERRABLE", idx + 2, true
	case isWord(stmt, idx, "deferrable"):
		return "DEFERRABLE", idx + 1, true
	case isWord(stmt, idx, "initially") && (isWord(stmt, idx+1, "deferred") || isWord(stmt, idx+1, "immediate")):
		return "INITIALLY " + strings.ToUpper(stmt[idx+1].text), idx + 2, true
	default:
		return "", idx, false
	}
}

func parseTriggerForEach(stmt []sqlToken, idx int, fallback string) (string, int) {
	if isWord(stmt, idx, "each") {
		idx++
	}
	if isWord(stmt, idx, "row") || isWord(stmt, idx, "statement") {
		return "FOR EACH " + strings.ToUpper(stmt[idx].text), idx + 1
	}
	return fallback, idx
}

func parseParenBodyOrAdvance(stmt []sqlToken, idx int) (string, int) {
	if closeIdx := findMatchingParen(stmt, idx+1); closeIdx > idx+1 {
		return formatTokens(stmt[idx+2 : closeIdx]), closeIdx + 1
	}
	return "", idx + 1
}

func upsertTrigger(tbl *TableSchema, entry *TriggerSchema) {
	for i, existing := range tbl.Triggers {
		if existing.Name == entry.Name {
			tbl.Triggers[i] = entry
			return
		}
	}
	tbl.Triggers = append(tbl.Triggers, entry)
}

func (c *SchemaCatalog) applyCreatePolicy(stmt []sqlToken, idx int) {
	if idx >= len(stmt) || !stmt[idx].isIdent() {
		return
	}
	polName := strings.ToLower(stmt[idx].text)
	idx++
	if !isWord(stmt, idx, "on") {
		return
	}
	idx++
	ref, nextIdx, ok := readTableRef(stmt, idx)
	if !ok {
		return
	}
	idx = nextIdx

	entry := parsePolicyDefinition(polName, stmt[idx:])
	upsertPolicy(c.ensureTable(ref), entry)
}

func parsePolicyDefinition(polName string, tokens []sqlToken) *PolicySchema {
	policy := &PolicySchema{
		Name:       polName,
		Permissive: "PERMISSIVE",
		Command:    privAll,
	}
	for idx := 0; idx < len(tokens); {
		idx = applyPolicyTokenClause(policy, tokens, idx)
	}
	if len(policy.Roles) == 0 {
		policy.Roles = []string{"PUBLIC"}
	} else {
		slices.Sort(policy.Roles)
	}
	return policy
}

func applyPolicyTokenClause(policy *PolicySchema, tokens []sqlToken, idx int) int {
	switch {
	case isWord(tokens, idx, "as") && isPolicyPermissiveness(tokens, idx+1):
		policy.Permissive = strings.ToUpper(tokens[idx+1].text)
		return idx + 2
	case isWord(tokens, idx, "for") && idx+1 < len(tokens) && tokens[idx+1].isIdent():
		policy.Command = strings.ToUpper(tokens[idx+1].text)
		return idx + 2
	case isWord(tokens, idx, "to"):
		var nextIdx int
		policy.Roles, nextIdx = parsePolicyRoles(tokens, idx+1)
		return nextIdx
	case isWord(tokens, idx, "using") && hasParenAfter(tokens, idx):
		var nextIdx int
		policy.UsingExpr, nextIdx = parseParenBodyOrAdvance(tokens, idx)
		return nextIdx
	case isWord(tokens, idx, "with") && isWord(tokens, idx+1, kwCheck) && hasParenAfter(tokens, idx+1):
		var nextIdx int
		policy.CheckExpr, nextIdx = parseParenBodyOrAdvance(tokens, idx+1)
		return nextIdx
	default:
		return idx + 1
	}
}

func isPolicyPermissiveness(tokens []sqlToken, idx int) bool {
	return isWord(tokens, idx, "permissive") || isWord(tokens, idx, "restrictive")
}

func hasParenAfter(tokens []sqlToken, idx int) bool {
	return idx+1 < len(tokens) && tokens[idx+1].text == "("
}

func parsePolicyRoles(tokens []sqlToken, idx int) ([]string, int) {
	var roles []string
	for idx < len(tokens) {
		if isWord(tokens, idx, "using") || (isWord(tokens, idx, "with") && isWord(tokens, idx+1, kwCheck)) {
			break
		}
		if tokens[idx].isIdent() {
			roles = append(roles, strings.ToLower(tokens[idx].text))
		}
		idx++
	}
	return roles, idx
}

func upsertPolicy(tbl *TableSchema, entry *PolicySchema) {
	for i, existing := range tbl.Policies {
		if existing.Name == entry.Name {
			tbl.Policies[i] = entry
			return
		}
	}
	tbl.Policies = append(tbl.Policies, entry)
}

func (c *SchemaCatalog) applyDrop(stmt []sqlToken) {
	i := 1
	switch {
	case isWord(stmt, i, "table"):
		c.applyDropTables(stmt[i+1:])
	case isWord(stmt, i, "index"):
		c.applyDropIndex(stmt[i+1:])
	case isWord(stmt, i, "policy"):
		c.applyDropTableChild(stmt[i+1:], func(tbl *TableSchema, name string) {
			tbl.Policies = slices.DeleteFunc(tbl.Policies, func(p *PolicySchema) bool { return p.Name == name })
		})
	case isWord(stmt, i, "trigger"):
		c.applyDropTableChild(stmt[i+1:], func(tbl *TableSchema, name string) {
			tbl.Triggers = slices.DeleteFunc(tbl.Triggers, func(t *TriggerSchema) bool { return t.Name == name })
		})
	}
}

func (c *SchemaCatalog) applyDropTables(tokens []sqlToken) {
	i := 0
	if isWord(tokens, i, "if") && isWord(tokens, i+1, "exists") {
		i += 2
	}
	for i < len(tokens) {
		if isWord(tokens, i, "cascade") || isWord(tokens, i, "restrict") {
			break
		}
		if tokens[i].text == "," {
			i++
			continue
		}
		ref, nextIdx, ok := readTableRef(tokens, i)
		if !ok {
			break
		}
		key := ref.qualifiedKey()
		if dropped := c.Tables[key]; dropped != nil && dropped.PartitionParentID != "" {
			if parent := c.Tables[dropped.PartitionParentID]; parent != nil {
				parent.Partitions = slices.DeleteFunc(parent.Partitions, func(p PartitionChild) bool {
					return p.Schema == dropped.Schema && p.Name == dropped.Name
				})
			}
		}
		delete(c.Tables, key)
		c.tableOrder = slices.DeleteFunc(c.tableOrder, func(k string) bool { return k == key })
		i = nextIdx
	}
}

func (c *SchemaCatalog) applyDropIndex(tokens []sqlToken) {
	i := 0
	if isWord(tokens, i, "concurrently") {
		i++
	}
	if isWord(tokens, i, "if") && isWord(tokens, i+1, "exists") {
		i += 2
	}
	ref, _, ok := readTableRef(tokens, i)
	if !ok {
		return
	}
	for _, tbl := range c.Tables {
		if ref.schema != "" && tbl.Schema != ref.normSchema() {
			continue
		}
		tbl.Indexes = slices.DeleteFunc(tbl.Indexes, func(ix *IndexSchema) bool {
			return ix.Name == ref.table
		})
	}
}

func (c *SchemaCatalog) applyDropTableChild(tokens []sqlToken, removeFn func(tbl *TableSchema, name string)) {
	i := 0
	if isWord(tokens, i, "if") && isWord(tokens, i+1, "exists") {
		i += 2
	}
	if i >= len(tokens) || !tokens[i].isIdent() {
		return
	}
	name := strings.ToLower(tokens[i].text)
	if !isWord(tokens, i+1, "on") {
		return
	}
	ref, _, ok := readTableRef(tokens, i+2)
	if !ok {
		return
	}
	if tbl := c.Tables[ref.qualifiedKey()]; tbl != nil {
		removeFn(tbl, name)
	}
}
