package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
)

func TestOSSConfigSchemaExportPropertiesAndDeterministic(t *testing.T) {
	t.Parallel()

	doc, err := config.BuildJSONSchemaDocument("Test AllInOneConfig", reflect.TypeFor[bootstrap.AllInOneConfig]())
	if err != nil {
		t.Fatalf("BuildJSONSchemaDocument failed: %v", err)
	}

	if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected $schema: %q", doc.Schema)
	}
	wantTopLevelKeys := []string{
		"admin_db",
		"admin_http",
		"admin_rw_db",
		"cell_id",
		"db",
		"diagnostics",
		"edge",
		"env",
		"i18n",
		"iam",
		"internal_rpc",
		"migrator",
		"notifications",
		"public_http",
		"redis",
		"storage",
		"telemetry",
		"worker",
		"worker_db",
	}
	gotTopLevelKeys := slices.Sorted(maps.Keys(doc.Properties))
	if !slices.Equal(gotTopLevelKeys, wantTopLevelKeys) {
		t.Fatalf("AllInOneConfig top-level properties = %v, want %v", gotTopLevelKeys, wantTopLevelKeys)
	}

	iam := doc.Defs["IamConfig"].Properties
	if pepper := iam["otp_pepper"]; pepper == nil || pepper.Type != "string" || !pepper.WriteOnly {
		t.Fatalf("expected a write-only secret for IAM OTP pepper, got %+v", pepper)
	}
	if mode := iam["admission_mode"]; mode == nil || !slices.Equal(mode.Enum, []string{"OPEN", "WAITLIST", "INVITE_ONLY"}) {
		t.Fatalf("expected the IAM admission mode enum, got %+v", mode)
	}
	email := doc.Defs["NotificationsConfig"].Properties["provider"]
	if email == nil || email.WriteOnly || email.Type != "string" {
		t.Fatalf("expected a non-secret open-set email provider string, got %+v", email)
	}
	tlsPolicy := doc.Defs["NotificationsSMTPConfig"].Properties["tls_policy"]
	if tlsPolicy == nil || !slices.Equal(tlsPolicy.Enum, []string{"none", "opportunistic", "mandatory"}) {
		t.Fatalf("expected SMTP tls_policy enum, got %+v", tlsPolicy)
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
		filepath.Join("schemas", "api.schema.json"),
		filepath.Join("schemas", "worker.schema.json"),
		filepath.Join("schemas", "allinone.schema.json"),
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
		if !bytes.Contains(bytesA, []byte(`"writeOnly": true`)) {
			t.Fatalf("exported schema %s is missing the writeOnly annotation", rel)
		}
	}
}
