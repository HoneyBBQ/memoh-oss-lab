package bootstrap

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/kernel/config"
)

type lifecycleTestModule struct {
	name  string
	order *[]string
}

func (m lifecycleTestModule) Close() error {
	*m.order = append(*m.order, m.name)
	return nil
}

func TestAPIConfigValidateRequiresInternalRPCSharedSecretAndRejectsDevDefaultInNonDev(t *testing.T) {
	t.Parallel()

	ossYAML := filepath.Join("..", "deploy", "dev", "configs", "oss.yaml")
	allCfg, err := config.Load(DefaultAllInOneConfig(), []string{ossYAML}, "")
	if err != nil {
		t.Fatalf("load oss.yaml into DefaultAllInOneConfig: %v", err)
	}
	devCfg := allCfg.ToAPIConfig()
	if devCfg.InternalRPC.SharedSecret.ExposeSecret() != DevInternalRPCSharedSecret {
		t.Fatal("expected oss.yaml dev config to carry the deterministic dev shared secret")
	}

	// DefaultAPIConfig must fail closed when Env and InternalRPC.SharedSecret are omitted.
	defaultCfg := DefaultAPIConfig()
	if defaultCfg.Env != "" || defaultCfg.IsDevEnv() {
		t.Fatalf("expected DefaultAPIConfig to default to empty non-dev Env, got %q", defaultCfg.Env)
	}
	if !defaultCfg.InternalRPC.SharedSecret.IsEmpty() {
		t.Fatal("expected DefaultAPIConfig to default to an empty fail-closed InternalRPC.SharedSecret")
	}
	if defaultCfg.CellID != "" {
		t.Fatalf("expected DefaultAPIConfig.CellID to default to empty (optional for standalone OSS), got %q", defaultCfg.CellID)
	}
	if err := defaultCfg.Validate(); err == nil {
		t.Fatal("expected DefaultAPIConfig with omitted Env to fail validation")
	}

	// Empty SharedSecret MUST fail validation in every environment.
	emptyCfg := devCfg
	emptyCfg.InternalRPC.SharedSecret = config.Secret{}
	if err := emptyCfg.Validate(); !errors.Is(err, errInternalRPCSecretRequired) {
		t.Fatalf("expected empty InternalRPC.SharedSecret to fail validation, got %v", err)
	}

	// Dev default SharedSecret MUST be rejected across all non-dev lowercase env names (including open-set envs).
	for _, env := range []string{"staging", "prod", "production", "uat", "qa", "canary", "sandbox", "ci"} {
		nonDev := devCfg
		nonDev.Env = env
		nonDev.PublicHTTP.GRPCReflectionEnabled = false
		nonDev.Edge.AllowLocalPlainHTTP = false
		nonDev.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=require")
		nonDev.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:prod-admin-secret@db.memoh.example:5432/memoh?sslmode=require")
		nonDev.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:prod-admin-rw-secret@db.memoh.example:5432/memoh?sslmode=require")
		nonDev.Redis.Addrs = []string{"redis.memoh.example:6379"}
		nonDev.Redis.TLSEnabled = true
		nonDev.IAM.PublicBaseURL = "https://api.memoh.example"
		nonDev.IAM.AdminBaseURL = "https://admin-api.memoh.example"
		nonDev.IAM.FrontendBaseURL = "https://app.memoh.example"
		nonDev.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"
		nonDev.IAM.WebAuthn.RPID = "app.memoh.example"
		nonDev.IAM.WebAuthn.RPOrigins = []string{"https://app.memoh.example"}
		nonDev.IAM.OTPPepper = config.NewSecret("nondev-otp-pepper-minimum-16-chars")
		nonDev.IAM.TOTPEncryptionKey = config.NewSecret("nondev-totp-key-minimum-32-chars")
		nonDev.Notifications.PublicBaseURL = "https://api.memoh.example"
		nonDev.Notifications.FrontendBaseURL = "https://app.memoh.example"
		nonDev.Notifications.SuppressionPepper = config.NewSecret("nondev-suppression-pepper-32chars")
		nonDev.Notifications.UnsubscribeSecret = config.NewSecret("nondev-unsubscribe-secret-32char")
		nonDev.Notifications.JobPayloadEncryptionKey = config.NewSecret("nondev-job-payload-enc-key-32char")
		nonDev.Notifications.SMTP.Host = "smtp.memoh.example"
		nonDev.Notifications.SMTP.Port = 587
		nonDev.Notifications.SMTP.TLSPolicy = notifications.SMTPTLSMandatory
		if rejection, ok := errors.AsType[defaultInternalRPCSecretError](nonDev.Validate()); !ok || rejection.env != env {
			t.Fatalf("expected a dev-secret rejection for env=%q, got %+v (classified=%v)", env, rejection, ok)
		}
		nonDev.InternalRPC.SharedSecret = config.NewSecret("rotated-internal-workload-secret-2026")
		if err := nonDev.Validate(); err != nil {
			t.Fatalf("expected env=%s with non-default SharedSecret to pass Validate(), got %v", env, err)
		}
	}
}

func TestIsDevEnvWhitelistAndOpenEnvRegex(t *testing.T) {
	t.Parallel()

	for _, env := range []string{"dev", "development", "local", "test", " LOCAL "} {
		if !IsDevEnv(env) {
			t.Errorf("expected IsDevEnv(%q) = true", env)
		}
	}
	for _, env := range []string{"", "prod", "production", "staging", "uat", "qa", "canary", "sandbox", "ci", "dev-2"} {
		if IsDevEnv(env) {
			t.Errorf("expected IsDevEnv(%q) = false", env)
		}
	}
	for _, invalid := range []string{"", "PROD", "a", "1prod", "prod env", "prod.us"} {
		if err := validateEnvAndCell(invalid, ""); err == nil {
			t.Errorf("expected invalid env %q to fail validateEnvAndCell", invalid)
		}
	}
	if err := validateEnvAndCell("production", ""); err != nil {
		t.Fatalf("expected empty CellID to be allowed, got %v", err)
	}
	if err := validateEnvAndCell("production", "bad cell"); err == nil {
		t.Fatal("expected whitespace CellID to fail validateEnvAndCell")
	}
}

func TestAssemblyLifecycleMethodsHandleNilAndContainerClose(t *testing.T) {
	t.Parallel()

	var nilAsm *Assembly
	if err := nilAsm.RunMetrics(t.Context()); err != nil {
		t.Fatalf("nil Assembly.RunMetrics failed: %v", err)
	}
	if err := nilAsm.RunBackground(t.Context()); err != nil {
		t.Fatalf("nil Assembly.RunBackground failed: %v", err)
	}
	if err := nilAsm.Close(); err != nil {
		t.Fatalf("nil Assembly.Close failed: %v", err)
	}

	var closeOrder []string
	asm, err := AssembleWithExtension(DefaultAPIConfig(), InfraDeps{}, Extension{
		Modules: []any{
			lifecycleTestModule{name: "first", order: &closeOrder},
			lifecycleTestModule{name: "second", order: &closeOrder},
		},
	})
	if err != nil {
		t.Fatalf("AssembleWithExtension: %v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if err := asm.RunMetrics(ctx); err != nil {
			t.Fatalf("asm.RunMetrics: %v", err)
		}
	})
	if err := asm.Close(); err != nil {
		t.Fatalf("asm.Close: %v", err)
	}
	if got := strings.Join(closeOrder, ","); got != "second,first" {
		t.Fatalf("expected LIFO Close order second,first, got %q", got)
	}
}

func TestNonDevConfigRejectsWeakPostgresSSLModeAndWeakSMTPTLSPolicy(t *testing.T) {
	t.Parallel()

	ossYAML := filepath.Join("..", "deploy", "dev", "configs", "oss.yaml")
	allCfg, err := config.Load(DefaultAllInOneConfig(), []string{ossYAML}, "")
	if err != nil {
		t.Fatalf("load oss.yaml: %v", err)
	}

	makeHardenedNonDev := func() AllInOneConfig {
		cfg := allCfg
		cfg.Env = "production"
		cfg.PublicHTTP.GRPCReflectionEnabled = false
		cfg.Edge.AllowLocalPlainHTTP = false
		cfg.InternalRPC.SharedSecret = config.NewSecret("rotated-internal-workload-secret-2026")
		cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:prod-admin-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:prod-admin-rw-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.WorkerDB.DSN = config.NewSecret("postgres://role_worker:prod-worker-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.Redis.Addrs = []string{"redis.memoh.example:6379"}
		cfg.Redis.TLSEnabled = true
		cfg.IAM.PublicBaseURL = "https://api.memoh.example"
		cfg.IAM.AdminBaseURL = "https://admin-api.memoh.example"
		cfg.IAM.FrontendBaseURL = "https://app.memoh.example"
		cfg.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"
		cfg.IAM.WebAuthn.RPID = "app.memoh.example"
		cfg.IAM.WebAuthn.RPOrigins = []string{"https://app.memoh.example"}
		cfg.IAM.OTPPepper = config.NewSecret("nondev-otp-pepper-minimum-16-chars")
		cfg.IAM.TOTPEncryptionKey = config.NewSecret("nondev-totp-key-minimum-32-chars")
		cfg.Notifications.PublicBaseURL = "https://api.memoh.example"
		cfg.Notifications.FrontendBaseURL = "https://app.memoh.example"
		cfg.Notifications.SuppressionPepper = config.NewSecret("nondev-suppression-pepper-32chars")
		cfg.Notifications.UnsubscribeSecret = config.NewSecret("nondev-unsubscribe-secret-32char")
		cfg.Notifications.JobPayloadEncryptionKey = config.NewSecret("nondev-job-payload-enc-key-32char")
		cfg.Notifications.SMTP.Host = "smtp.memoh.example"
		cfg.Notifications.SMTP.Port = 587
		cfg.Notifications.SMTP.TLSPolicy = notifications.SMTPTLSMandatory
		return cfg
	}

	if err := makeHardenedNonDev().Validate(); err != nil {
		t.Fatalf("baseline hardened non-dev config failed Validate(): %v", err)
	}

	// Reject empty/omitted, disable, allow, prefer, and unknown sslmode values in non-dev.
	weakDSNs := []struct {
		name string
		dsn  string
	}{
		{name: "missing_sslmode", dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh"},
		{name: "empty_sslmode", dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode="},
		{name: "disable", dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=disable"},
		{name: "allow", dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=allow"},
		{name: "prefer", dsn: "postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=prefer"},
		{name: "kv_prefer", dsn: "host=db.memoh.example user=role_app_tenant password=prod-tenant-secret dbname=memoh sslmode=prefer"},
		{name: "kv_missing", dsn: "host=db.memoh.example user=role_app_tenant password=prod-tenant-secret dbname=memoh"},
	}
	for _, tc := range weakDSNs {
		cfg := makeHardenedNonDev()
		cfg.DB.DSN = config.NewSecret(tc.dsn)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must require TLS") {
			t.Fatalf("DB sslmode %s: expected TLS requirement error, got %v", tc.name, err)
		}
	}

	// Accept require, verify-ca, and verify-full in non-dev.
	for _, mode := range []string{"require", "verify-ca", "verify-full"} {
		cfg := makeHardenedNonDev()
		cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=" + mode)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("DB sslmode=%s unexpectedly rejected in non-dev: %v", mode, err)
		}
	}

	// Reject SMTP tls_policy=none and tls_policy=opportunistic in non-dev.
	for _, policy := range []string{notifications.SMTPTLSNone, notifications.SMTPTLSOpportunistic} {
		cfg := makeHardenedNonDev()
		cfg.Notifications.SMTP.TLSPolicy = policy
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "smtp.tls_policy") {
			t.Fatalf("SMTP tls_policy=%q: expected non-dev rejection, got %v", policy, err)
		}
	}
}

func TestDiagnosticsAndReflectionFailClosedValidation(t *testing.T) {
	t.Parallel()

	// All default configs must fail closed with pprof and gRPC reflection disabled,
	// and share one environment-scoped Redis key_prefix across API and worker processes.
	defAPI := DefaultAPIConfig()
	defWorker := DefaultWorkerProcessConfig()
	defAll := DefaultAllInOneConfig()
	if defAPI.Redis.KeyPrefix != "memoh:" || defWorker.Redis.KeyPrefix != "memoh:" || defAll.Redis.KeyPrefix != "memoh:" {
		t.Fatalf("expected shared default Redis KeyPrefix \"memoh:\" across api/worker/allinone, got api=%q worker=%q all=%q",
			defAPI.Redis.KeyPrefix, defWorker.Redis.KeyPrefix, defAll.Redis.KeyPrefix)
	}
	if defAPI.Diagnostics.PprofEnabled || defWorker.Diagnostics.PprofEnabled || defAll.Diagnostics.PprofEnabled {
		t.Fatal("expected Diagnostics.PprofEnabled to default to false across all config types")
	}
	if defAPI.PublicHTTP.GRPCReflectionEnabled || defAPI.AdminHTTP.GRPCReflectionEnabled || defAPI.InternalRPC.HTTP.GRPCReflectionEnabled {
		t.Fatal("expected GRPCReflectionEnabled to default to false on all listeners")
	}

	ossYAML := filepath.Join("..", "deploy", "dev", "configs", "oss.yaml")
	allCfg, err := config.Load(DefaultAllInOneConfig(), []string{ossYAML}, "")
	if err != nil {
		t.Fatalf("load oss.yaml: %v", err)
	}

	makeHardenedNonDev := func() AllInOneConfig {
		cfg := allCfg
		cfg.Env = "production"
		cfg.PublicHTTP.GRPCReflectionEnabled = false
		cfg.AdminHTTP.GRPCReflectionEnabled = false
		cfg.InternalRPC.HTTP.GRPCReflectionEnabled = false
		cfg.Diagnostics.PprofEnabled = false
		cfg.Edge.AllowLocalPlainHTTP = false
		cfg.InternalRPC.SharedSecret = config.NewSecret("rotated-internal-workload-secret-2026")
		cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:prod-admin-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:prod-admin-rw-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.WorkerDB.DSN = config.NewSecret("postgres://role_worker:prod-worker-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
		cfg.Redis.Addrs = []string{"redis.memoh.example:6379"}
		cfg.Redis.TLSEnabled = true
		cfg.IAM.PublicBaseURL = "https://api.memoh.example"
		cfg.IAM.AdminBaseURL = "https://admin-api.memoh.example"
		cfg.IAM.FrontendBaseURL = "https://app.memoh.example"
		cfg.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"
		cfg.IAM.WebAuthn.RPID = "app.memoh.example"
		cfg.IAM.WebAuthn.RPOrigins = []string{"https://app.memoh.example"}
		cfg.IAM.OTPPepper = config.NewSecret("nondev-otp-pepper-minimum-16-chars")
		cfg.IAM.TOTPEncryptionKey = config.NewSecret("nondev-totp-key-minimum-32-chars")
		cfg.Notifications.PublicBaseURL = "https://api.memoh.example"
		cfg.Notifications.FrontendBaseURL = "https://app.memoh.example"
		cfg.Notifications.SuppressionPepper = config.NewSecret("nondev-suppression-pepper-32chars")
		cfg.Notifications.UnsubscribeSecret = config.NewSecret("nondev-unsubscribe-secret-32char")
		cfg.Notifications.JobPayloadEncryptionKey = config.NewSecret("nondev-job-payload-enc-key-32char")
		cfg.Notifications.SMTP.Host = "smtp.memoh.example"
		cfg.Notifications.SMTP.Port = 587
		cfg.Notifications.SMTP.TLSPolicy = notifications.SMTPTLSMandatory
		return cfg
	}

	// Non-dev rejects wildcard/non-loopback pprof_addr and accepts explicit loopback 127.0.0.1:6060.
	for _, badAddr := range []string{"0.0.0.0:6060", ":6060"} {
		cfg := makeHardenedNonDev()
		cfg.Diagnostics.PprofEnabled = true
		cfg.Diagnostics.PprofAddr = badAddr
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "pprof_addr") {
			t.Fatalf("AllInOneConfig non-dev pprof_addr=%q: expected loopback rejection, got %v", badAddr, err)
		}
		w := DefaultWorkerProcessConfig()
		w.Env = "production"
		w.Diagnostics = cfg.Diagnostics
		w.DB = cfg.WorkerDB
		w.Redis = cfg.Redis
		w.IAM = cfg.IAM
		w.Notifications = cfg.Notifications
		if err := w.Validate(); err == nil || !strings.Contains(err.Error(), "pprof_addr") {
			t.Fatalf("WorkerProcessConfig non-dev pprof_addr=%q: expected loopback rejection, got %v", badAddr, err)
		}
	}

	loopbackPprof := makeHardenedNonDev()
	loopbackPprof.Diagnostics.PprofEnabled = true
	loopbackPprof.Diagnostics.PprofAddr = "127.0.0.1:6060"
	if err := loopbackPprof.Validate(); err != nil {
		t.Fatalf("non-dev loopback pprof_addr unexpectedly rejected: %v", err)
	}

	// Non-dev rejects public_http.grpc_reflection_enabled=true, while allowing internal_rpc.http.grpc_reflection_enabled=true.
	pubReflect := makeHardenedNonDev()
	pubReflect.PublicHTTP.GRPCReflectionEnabled = true
	if err := pubReflect.Validate(); !errors.Is(err, errPublicReflectionNonDev) {
		t.Fatalf("non-dev public reflection: got %v, want %v", err, errPublicReflectionNonDev)
	}

	intReflect := makeHardenedNonDev()
	intReflect.InternalRPC.HTTP.GRPCReflectionEnabled = true
	if err := intReflect.Validate(); err != nil {
		t.Fatalf("non-dev internal reflection unexpectedly rejected: %v", err)
	}

	// Invalid notifications.brand fails validation on APIConfig and AllInOneConfig.
	badBrand := makeHardenedNonDev()
	badBrand.Notifications.Brand.LogoURL = "javascript:alert(1)"
	if err := badBrand.Validate(); err == nil {
		t.Fatal("expected invalid notifications.brand.logo_url to fail Validate()")
	}
}
