package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/felinics/memoh/v2/internal/bootstrap"
)

func TestOSSConfigSchemaExportZeroEEFieldsAndDeterministic(t *testing.T) {
	t.Parallel()

	doc, err := BuildSchemaDocument("Test OSS AllInOneConfig", reflect.TypeFor[bootstrap.AllInOneConfig]())
	if err != nil {
		t.Fatalf("BuildSchemaDocument failed: %v", err)
	}

	if doc.Schema != draft202012URI {
		t.Fatalf("$schema = %q, want %q", doc.Schema, draft202012URI)
	}
	if _, hasDB := doc.Properties["db"]; !hasDB {
		t.Fatal("expected single primary db property on OSS AllInOneConfig")
	}
	if _, hasMigrator := doc.Properties["migrator"]; !hasMigrator {
		t.Fatal("expected single migrator property on OSS AllInOneConfig")
	}
	if _, hasBilling := doc.Properties["billing"]; hasBilling {
		t.Fatal("OSS config schema must not contain EE billing property")
	}

	dirA := t.TempDir()
	dirB := t.TempDir()
	if err := exportConfigSchemas(dirA); err != nil {
		t.Fatalf("exportConfigSchemas(dirA): %v", err)
	}
	if err := exportConfigSchemas(dirB); err != nil {
		t.Fatalf("exportConfigSchemas(dirB): %v", err)
	}

	relFiles := []string{
		"config.schema.json",
		filepath.Join("schemas", "oss.schema.json"),
		filepath.Join("schemas", "api.schema.json"),
		filepath.Join("schemas", "worker.schema.json"),
		filepath.Join("schemas", "llm-relay.schema.json"),
		filepath.Join("schemas", "sandbox-gateway.schema.json"),
		filepath.Join("schemas", "tunnel-gateway.schema.json"),
		filepath.Join("schemas", "local-allinone.schema.json"),
	}
	for _, rel := range relFiles {
		bytesA, err := os.ReadFile(filepath.Join(dirA, rel))
		if err != nil {
			t.Fatalf("read A %s: %v", rel, err)
		}
		bytesB, err := os.ReadFile(filepath.Join(dirB, rel))
		if err != nil {
			t.Fatalf("read B %s: %v", rel, err)
		}
		if !bytes.Equal(bytesA, bytesB) {
			t.Fatalf("non-deterministic output in %s", rel)
		}
		if strings.Contains(strings.ToLower(string(bytesA)), "billing") {
			t.Fatalf("OSS schema %s leaked EE billing field:\n%s", rel, string(bytesA))
		}
	}
}
