package main

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
)

const (
	schemaPublic             = "public"
	tableSysEventInbox       = "sys_event_inbox"
	checkSchemaIsolation     = "check5_schema_isolation"
	checkMigrationTimeouts   = "check1_migration_timeouts"
	checkCodeKernelOwnership = "check7_kernel_table_ownership"

	sqlKwUsing    = "using"
	sqlKwInto     = "into"
	sqlKwInsert   = "insert"
	sqlKwUpdate   = "update"
	sqlKwDelete   = "delete"
	sqlKwMerge    = "merge"
	sqlKwFrom     = "from"
	sqlKwWith     = "with"
	sqlKwSelect   = "select"
	sqlKwTruncate = "truncate"
	sqlKwLock     = "lock"
)

// Config overrides schema and table ownership for an independently linted tree.
type Config struct {
	MigrationSchemas map[string]string       `json:"migrationSchemas"`
	Domains          map[string]domainPolicy `json:"domains"`
}

type domainPolicy struct {
	Schema string `json:"schema"`
	Prefix string `json:"prefix"`
}

func loadConfig(filename string) (Config, error) {
	cfg := Config{Domains: map[string]domainPolicy{
		"notifications": {Prefix: "notif_"},
		"webhook":       {Prefix: "wh_"},
	}}
	if filename == "" {
		return cfg, nil
	}
	root, err := os.OpenRoot(filepath.Dir(filename))
	if err != nil {
		return Config{}, err
	}
	defer func() { _ = root.Close() }()

	file, err := root.Open(filepath.Base(filename))
	if err != nil {
		return Config{}, err
	}
	defer func() { _ = file.Close() }()
	if err := json.UnmarshalRead(file, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return Config{}, fmt.Errorf("decode %q: %w", filename, err)
	}
	return cfg, nil
}

func (c Config) migrationSchema(group string) string {
	if schema := c.MigrationSchemas[group]; schema != "" {
		return schema
	}
	return schemaPublic
}

func (c Config) domain(name string) domainPolicy {
	policy := c.Domains[name]
	if policy.Schema == "" {
		policy.Schema = schemaPublic
	}
	if policy.Prefix == "" {
		policy.Prefix = name + "_"
	}
	return policy
}
