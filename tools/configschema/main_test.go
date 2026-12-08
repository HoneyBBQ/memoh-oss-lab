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
		"security",
		"storage",
		"telemetry",
		"worker",
		"worker_db",
	}
	gotTopLevelKeys := slices.Sorted(maps.Keys(doc.Properties))
	if !slices.Equal(gotTopLevelKeys, wantTopLevelKeys) {
		t.Fatalf("AllInOneConfig top-level properties = %v, want %v", gotTopLevelKeys, wantTopLevelKeys)
	}

	secProps := doc.Defs["SecurityConfig"].Properties
	if secKey := secProps["secret_key"]; secKey == nil || secKey.Type != "string" || !secKey.WriteOnly {
		t.Fatalf("expected write-only security.secret_key, got %+v", secKey)
	}
	if transport := secProps["transport_mode"]; transport == nil || !slices.Equal(transport.Enum, []string{"strict_tls", "private_network"}) {
		t.Fatalf("expected security.transport_mode enum, got %+v", transport)
	}
	if adminProps := doc.Defs["AdminServerConfig"].Properties; adminProps["enabled"] == nil || adminProps["enabled"].Type != "boolean" || adminProps["addr"] == nil {
		t.Fatalf("expected AdminServerConfig enabled+addr properties, got %+v", adminProps)
	}
	if rpcProps := doc.Defs["RpckitServerConfig"].Properties; rpcProps["enabled"] == nil || rpcProps["enabled"].Type != "boolean" {
		t.Fatalf("expected RpckitServerConfig enabled property, got %+v", rpcProps)
	}

	iam := doc.Defs["IamConfig"].Properties
	if pepper := iam["otp_pepper"]; pepper == nil || pepper.Type != "string" || !pepper.WriteOnly {
		t.Fatalf("expected a write-only secret for IAM OTP pepper, got %+v", pepper)
	}
	if mode := iam["admission_mode"]; mode == nil || !slices.Equal(mode.Enum, []string{"OPEN", "WAITLIST", "INVITE_ONLY"}) {
		t.Fatalf("expected the IAM admission mode enum, got %+v", mode)
	}
	if tenancy := doc.Defs["IamTenancyConfig"].Properties["mode"]; tenancy == nil || !slices.Equal(tenancy.Enum, []string{"single_tenant", "multi_tenant"}) {
		t.Fatalf("expected IAM tenancy.mode enum, got %+v", tenancy)
	}
	if localPW := doc.Defs["IamLocalPasswordConfig"].Properties["enabled"]; localPW == nil || localPW.Type != "boolean" {
		t.Fatalf("expected IAM local_password.enabled boolean, got %+v", localPW)
	}
	if oidcProps := doc.Defs["IamCustomerOIDCConfig"].Properties; oidcProps["display_name"] != nil {
		t.Fatalf("unwired iam.oauth.oidc.display_name must not appear in OSS config schema, got %+v", oidcProps["display_name"])
	}
	notifProps := doc.Defs["NotificationsConfig"].Properties
	wantNotifKeys := []string{
		"app_name",
		"default_page_size",
		"locale_override_dir",
		"max_page_size",
		"templates_override_dir",
	}
	if gotNotifKeys := slices.Sorted(maps.Keys(notifProps)); !slices.Equal(gotNotifKeys, wantNotifKeys) {
		t.Fatalf("NotificationsConfig properties = %v, want %v", gotNotifKeys, wantNotifKeys)
	}
	if appName := notifProps["app_name"]; appName == nil || appName.WriteOnly || appName.Type != "string" {
		t.Fatalf("expected non-secret notifications app_name string, got %+v", appName)
	}
	if _, hasSMTP := doc.Defs["NotificationsSMTPConfig"]; hasSMTP {
		t.Fatal("pure OSS config schema must not define NotificationsSMTPConfig")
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
