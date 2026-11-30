package main

import (
	"path/filepath"
	"testing"
	"uuid"

	"github.com/felinics/memoh/v2/internal/bootstrap"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/quota"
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

	asm := bootstrap.AssembleWithExtension(cfg.ToAPIConfig(), bootstrap.InfraDeps{}, bootstrap.Extension{
		QuotaGuard: quota.UnlimitedGuard(),
		UsageMeter: quota.NoopMeter(),
	})
	if err := asm.PublicRegistrar.ValidateAllAnnotated(); err != nil {
		t.Fatalf("PublicRegistrar.ValidateAllAnnotated failed: %v", err)
	}
	if err := asm.QuotaGuard.CheckAllowance(t.Context(), quota.AllowanceInput{
		SubjectID: uuid.NewV7(),
		Resource:  "team.create",
		Quantity:  100,
	}); err != nil {
		t.Fatalf("expected UnlimitedGuard in OSS assembly, got error: %v", err)
	}
}
