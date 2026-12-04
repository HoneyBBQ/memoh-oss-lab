package main

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/kernel/buildinfo"
	"github.com/felinics/memoh/v2/kernel/config"
)

func TestOSSConfigAndOfflineAssembly(t *testing.T) {
	t.Parallel()

	ossYAML := filepath.Join("..", "..", "deploy", "dev", "configs", "oss.yaml")
	cfg, err := config.Load(defaultOSSConfig(), []string{ossYAML}, "")
	if err != nil {
		t.Fatalf("load oss.yaml failed: %v", err)
	}
	if cfg.Telemetry.ServiceName != "memoh-oss" {
		t.Fatalf("service_name = %q, want memoh-oss", cfg.Telemetry.ServiceName)
	}
	if cfg.Telemetry.LogFormat != "text" {
		t.Fatalf("log_format = %q, want text", cfg.Telemetry.LogFormat)
	}
	if !cfg.Diagnostics.PprofEnabled || cfg.Diagnostics.PprofAddr != "127.0.0.1:6060" {
		t.Fatalf("unexpected diagnostics config in oss.yaml: %+v", cfg.Diagnostics)
	}
	if !cfg.PublicHTTP.GRPCReflectionEnabled || !cfg.AdminHTTP.GRPCReflectionEnabled || !cfg.InternalRPC.HTTP.GRPCReflectionEnabled {
		t.Fatal("expected grpc_reflection_enabled=true on public, admin, and internal listeners in oss.yaml")
	}
	if !slices.Contains(cfg.Edge.TrustedOrigins, "http://127.0.0.1:3000") || !slices.Contains(cfg.Edge.TrustedOrigins, "http://localhost:3000") {
		t.Fatalf("expected localhost and 127.0.0.1 trusted origins in oss.yaml, got %v", cfg.Edge.TrustedOrigins)
	}
	if cfg.AdminRWDB.DSN.IsEmpty() {
		t.Fatal("expected non-empty admin_rw_db.dsn in oss.yaml")
	}
	if cfg.WorkerDB.DSN.IsEmpty() {
		t.Fatal("expected non-empty worker_db.dsn in oss.yaml")
	}

	asm, err := bootstrap.AssembleWithExtension(cfg.ToAPIConfig(), bootstrap.InfraDeps{}, bootstrap.Extension{})
	if err != nil {
		t.Fatalf("AssembleWithExtension failed: %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })
	if err := asm.PublicRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("PublicRegistrar.ValidateAllAnnotated failed: %v", err)
	}
	if err := asm.AdminRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("AdminRegistrar.ValidateAllAnnotated failed: %v", err)
	}
	if err := asm.InternalRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("InternalRegistrar.ValidateAllAnnotated failed: %v", err)
	}
	if asm.IAM == nil || asm.Notifications == nil || asm.Site == nil {
		t.Fatal("expected non-nil IAM, Notifications, and Site modules on OSS assembly")
	}
}

func TestVersionFlagOutputAndTelemetryDefault(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := printVersion(&out); err != nil {
		t.Fatalf("printVersion: %v", err)
	}
	want := buildinfo.Current().String() + "\n"
	if out.String() != want {
		t.Fatalf("version output = %q, want %q", out.String(), want)
	}

	cfg := defaultOSSConfig()
	applyBuildInfoDefaults(&cfg)
	if strings.TrimSpace(cfg.Telemetry.SentryRelease) != buildinfo.ServiceVersion() {
		t.Fatalf("default Telemetry.SentryRelease = %q, want %q", cfg.Telemetry.SentryRelease, buildinfo.ServiceVersion())
	}

	cfg.Telemetry.SentryRelease = "v9.9.9"
	applyBuildInfoDefaults(&cfg)
	if cfg.Telemetry.SentryRelease != "v9.9.9" {
		t.Fatalf("explicit Telemetry.SentryRelease overwritten: got %q", cfg.Telemetry.SentryRelease)
	}
}
