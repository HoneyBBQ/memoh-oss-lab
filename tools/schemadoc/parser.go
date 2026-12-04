package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// SchemaCatalog holds the resolved PostgreSQL schema state accumulated from Goose Up migrations.
type SchemaCatalog struct {
	Tables     map[string]*TableSchema
	tableOrder []string
}

// NewSchemaCatalog creates an empty SchemaCatalog.
func NewSchemaCatalog() *SchemaCatalog {
	return &SchemaCatalog{
		Tables: make(map[string]*TableSchema),
	}
}

// SortedTables returns non-partition-child tables matching pred in deterministic alphabetical order by table name.
func (c *SchemaCatalog) SortedTables(pred func(*TableSchema) bool) []*TableSchema {
	var out []*TableSchema
	for _, key := range c.tableOrder {
		tbl := c.Tables[key]
		if tbl == nil || tbl.IsPartitionChild {
			continue
		}
		if pred == nil || pred(tbl) {
			out = append(out, tbl)
		}
	}
	slices.SortFunc(out, func(a, b *TableSchema) int {
		if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Schema, b.Schema)
	})
	return out
}

// LoadMigrationsDir walks migrationsDir in sorted lexical order and applies every "-- +goose Up" section to catalog.
func (c *SchemaCatalog) LoadMigrationsDir(migrationsDir string) error {
	root, err := os.OpenRoot(migrationsDir)
	if err != nil {
		return fmt.Errorf("open migrations dir %q: %w", migrationsDir, err)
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
		return fmt.Errorf("walk migrations %q: %w", migrationsDir, err)
	}
	slices.Sort(relFiles)

	for _, relPath := range relFiles {
		raw, readErr := root.ReadFile(relPath)
		if readErr != nil {
			return fmt.Errorf("read migration %q: %w", relPath, readErr)
		}
		displayPath := filepath.ToSlash(filepath.Join(migrationsDir, relPath))
		if applyErr := c.ApplyMigrationSQL(string(raw), displayPath); applyErr != nil {
			return applyErr
		}
	}
	return nil
}

// ApplyMigrationSQL extracts the "-- +goose Up" section (or full SQL if no goose directive is present) and applies its DDL.
func (c *SchemaCatalog) ApplyMigrationSQL(content, sourceName string) error {
	upSQL, hasUp := extractGooseUpSection(content)
	if !hasUp {
		upSQL = content
	}
	return c.applySQLBlock(upSQL, sourceName)
}

func (c *SchemaCatalog) applySQLBlock(sqlText, sourceName string) error {
	tokens := tokenizeSQL(sqlText)
	stmts := splitTokensOnSemicolon(tokens)
	for _, stmt := range stmts {
		if len(stmt) == 0 {
			continue
		}
		if err := c.applyStatement(stmt, sourceName); err != nil {
			return err
		}
	}
	return nil
}

func (c *SchemaCatalog) applyStatement(stmt []sqlToken, sourceName string) error {
	switch {
	case isWord(stmt, 0, "do"):
		return c.applyDoBlock(stmt, sourceName)
	case isWord(stmt, 0, "create"):
		return c.applyCreate(stmt)
	case isWord(stmt, 0, "alter") && isWord(stmt, 1, "table"):
		c.applyAlterTable(stmt)
	case isWord(stmt, 0, "drop"):
		c.applyDrop(stmt)
	case isWord(stmt, 0, "grant"):
		c.applyGrantOrRevoke(stmt, false)
	case isWord(stmt, 0, "revoke"):
		c.applyGrantOrRevoke(stmt, true)
	}
	return nil
}

func (c *SchemaCatalog) ensureTable(ref tableRef) *TableSchema {
	key := ref.qualifiedKey()
	if tbl := c.Tables[key]; tbl != nil {
		return tbl
	}
	tbl := &TableSchema{
		Schema: ref.normSchema(),
		Name:   ref.table,
		Grants: make(map[string]*RoleGrant),
	}
	c.Tables[key] = tbl
	c.tableOrder = append(c.tableOrder, key)
	return tbl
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
