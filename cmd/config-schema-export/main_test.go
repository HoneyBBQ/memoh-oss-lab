package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
)

func TestOSSConfigSchemaExportZeroEEFieldsAndDeterministic(t *testing.T) {
	t.Parallel()

	doc, err := config.BuildJSONSchemaDocument("Test OSS AllInOneConfig", reflect.TypeFor[bootstrap.AllInOneConfig]())
	if err != nil {
		t.Fatalf("BuildSchemaDocument failed: %v", err)
	}

	if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected $schema: %q", doc.Schema)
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
	if _, hasAdminRW := doc.Properties["admin_rw_db"]; !hasAdminRW {
		t.Fatal("expected admin_rw_db property on OSS AllInOneConfig")
	}
	if _, hasWorkerDB := doc.Properties["worker_db"]; !hasWorkerDB {
		t.Fatal("expected worker_db property on OSS AllInOneConfig")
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
		if strings.Contains(strings.ToLower(string(bytesA)), "billing") {
			t.Fatalf("OSS schema %s leaked EE billing field:\n%s", rel, string(bytesA))
		}
	}
}
