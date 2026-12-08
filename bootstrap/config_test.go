package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/telemetry"
)

type lifecycleTestModule struct {
	name  string
	order *[]string
}

func (m lifecycleTestModule) Close() error {
	*m.order = append(*m.order, m.name)
	return nil
}

func loadHardenedNonDevAllInOneConfig(t *testing.T) AllInOneConfig {
	t.Helper()

	cfg := DefaultAllInOneConfig()
	cfg.Env = "production"
	cfg.Security.TransportMode = TransportModeStrictTLS
	cfg.AdminHTTP.Enabled = true
	cfg.InternalRPC.Enabled = true
	cfg.InternalRPC.SharedSecret = config.NewSecret("rotated-internal-workload-secret-2026")
	cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
	cfg.AdminDB.DSN = config.NewSecret("postgres://role_admin_ro:prod-admin-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
	cfg.AdminRWDB.DSN = config.NewSecret("postgres://role_admin_rw:prod-admin-rw-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
	cfg.WorkerDB.DSN = config.NewSecret("postgres://role_worker:prod-worker-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
	cfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:prod-migrator-secret@db.memoh.example:5432/memoh?sslmode=verify-full")
	cfg.Redis.Addrs = []string{"redis.memoh.example:6379"}
	cfg.Redis.TLSEnabled = true
	cfg.IAM.Tenancy.Mode = iampub.TenancyModeMulti
	cfg.IAM.AdmissionMode = iampub.AdmissionOpen
	cfg.IAM.PublicBaseURL = "https://api.memoh.example"
	cfg.IAM.AdminBaseURL = "https://admin-api.memoh.example"
	cfg.IAM.FrontendBaseURL = "https://app.memoh.example"
	cfg.IAM.AdminFrontendBaseURL = "https://admin.memoh.example"
	cfg.IAM.WebAuthn.RPID = "app.memoh.example"
	cfg.IAM.WebAuthn.RPDisplayName = "Memoh"
	cfg.IAM.WebAuthn.RPOrigins = []string{"https://app.memoh.example"}
	cfg.IAM.OTPPepper = config.NewSecret("nondev-otp-pepper-minimum-16-chars")
	cfg.IAM.TOTPEncryptionKey = config.NewSecret("nondev-totp-key-minimum-32-chars")
	return cfg
}

func TestAPIConfigValidateRequiresInternalRPCSharedSecretWhenEnabledAndRejectsDevDefaultInNonDev(t *testing.T) {
	t.Parallel()

	// DefaultAPIConfig must fail closed on empty Env, keep admin_http/internal_rpc disabled, and omit Redis addrs.
	defaultCfg := DefaultAPIConfig()
	if defaultCfg.Env != "" || defaultCfg.IsDevEnv() {
		t.Fatalf("expected DefaultAPIConfig to default to empty non-dev Env, got %q", defaultCfg.Env)
	}
	if defaultCfg.AdminHTTP.Enabled || defaultCfg.InternalRPC.Enabled {
		t.Fatalf("expected admin_http and internal_rpc disabled by default, got admin=%v internal=%v",
			defaultCfg.AdminHTTP.Enabled, defaultCfg.InternalRPC.Enabled)
	}
	if defaultCfg.Redis.Enabled() {
		t.Fatalf("expected DefaultAPIConfig.Redis to default to zero-Redis (empty addrs), got %v", defaultCfg.Redis.Addrs)
	}
	if defaultCfg.Security.EffectiveTransportMode() != TransportModeStrictTLS {
		t.Fatalf("expected DefaultAPIConfig transport_mode=strict_tls, got %q", defaultCfg.Security.EffectiveTransportMode())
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

	// When internal_rpc.enabled=false, omitted shared_secret is allowed.
	disabledRPC := loadHardenedNonDevAllInOneConfig(t).ToAPIConfig()
	disabledRPC.InternalRPC.Enabled = false
	disabledRPC.InternalRPC.SharedSecret = config.Secret{}
	if err := disabledRPC.Validate(); err != nil {
		t.Fatalf("expected disabled internal_rpc without shared_secret to pass Validate(), got %v", err)
	}

	// Empty SharedSecret MUST fail validation when internal_rpc.enabled=true in every environment.
	emptyCfg := loadHardenedNonDevAllInOneConfig(t).ToAPIConfig()
	emptyCfg.Env = "local"
	emptyCfg.InternalRPC.Enabled = true
	emptyCfg.InternalRPC.SharedSecret = config.Secret{}
	if err := emptyCfg.Validate(); !errors.Is(err, errInternalRPCSecretRequired) {
		t.Fatalf("expected empty InternalRPC.SharedSecret to fail validation when enabled, got %v", err)
	}

	// Dev default SharedSecret MUST be rejected across all non-dev lowercase env names when internal_rpc.enabled=true.
	for _, env := range []string{"staging", "prod", "production", "uat", "qa", "canary", "sandbox", "ci"} {
		nonDev := loadHardenedNonDevAllInOneConfig(t).ToAPIConfig()
		nonDev.Env = env
		nonDev.InternalRPC.SharedSecret = config.NewSecret(DevInternalRPCSharedSecret)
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

func TestSecurityConfigHKDFDerivationPrecedenceAndTransportMode(t *testing.T) {
	t.Parallel()

	const master = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	// 1. Minimal novice production self-hosting config: private_network + single master key + single DB DSN + zero Redis.
	novice := DefaultAllInOneConfig()
	novice.Env = "production"
	novice.Security.SecretKey = config.NewSecret(master)
	novice.Security.TransportMode = TransportModePrivateNetwork
	novice.DB.DSN = config.NewSecret("postgres://memoh:StrongSelfHostPass#2026@postgres:5432/memoh?sslmode=disable")
	novice.IAM.PublicBaseURL = "http://192.168.1.50:18080"
	novice.IAM.FrontendBaseURL = "http://192.168.1.50:3000"
	if err := novice.Validate(); err != nil {
		t.Fatalf("expected minimal novice private_network production config to pass Validate(), got: %v", err)
	}
	if novice.EffectiveMigratorConfig().DSN.ExposeSecret() != novice.DB.DSN.ExposeSecret() {
		t.Fatal("expected omitted migrator.dsn to fall back to db.dsn")
	}

	// Verify HKDF derivation produces distinct domain-separated keys and never reuses master bytes.
	resolved, err := novice.ResolveSecurityDefaults()
	if err != nil {
		t.Fatalf("ResolveSecurityDefaults: %v", err)
	}
	totpKey := resolved.IAM.TOTPEncryptionKey.ExposeSecret()
	otpPepper := resolved.IAM.OTPPepper.ExposeSecret()
	if len(totpKey) < 32 || len(otpPepper) < 32 {
		t.Fatalf("expected >=32 char derived sub-keys, got totp=%d otp=%d", len(totpKey), len(otpPepper))
	}
	if totpKey == otpPepper || totpKey == master || otpPepper == master {
		t.Fatal("derived sub-keys must be domain-separated and distinct from master secret")
	}

	// Explicit individual sub-keys always take precedence (preserving zero-downtime key rotation).
	explicit := novice
	explicit.IAM.TOTPEncryptionKey = config.NewSecret("explicit-totp-rotation-key-minimum-32-chars")
	explicit.IAM.OTPPepper = config.NewSecret("explicit-otp-pepper-minimum-16-chars")
	resolvedExplicit, err := explicit.ResolveSecurityDefaults()
	if err != nil {
		t.Fatalf("ResolveSecurityDefaults(explicit): %v", err)
	}
	if resolvedExplicit.IAM.TOTPEncryptionKey.ExposeSecret() != "explicit-totp-rotation-key-minimum-32-chars" {
		t.Fatal("explicit totp_encryption_key was overwritten by derived key")
	}
	if resolvedExplicit.IAM.OTPPepper.ExposeSecret() != "explicit-otp-pepper-minimum-16-chars" {
		t.Fatal("explicit otp_pepper was overwritten by derived key")
	}

	// Verify API & Worker assembly emit structured HKDF derivation key names without leaking any secret material.
	var logBuf bytes.Buffer
	logger := telemetry.NewLogger(&logBuf, slog.LevelInfo)
	asm, asmErr := Assemble(novice.ToAPIConfig(), InfraDeps{Logger: logger})
	if asmErr != nil {
		t.Fatalf("Assemble(novice) failed: %v", asmErr)
	}
	t.Cleanup(func() { _ = asm.Close() })

	workerCfg := novice.ToWorkerProcessConfig()
	workerAsm, workerErr := AssembleWorkers(InfraDeps{
		Logger:   logger,
		Security: &workerCfg.Security,
		IAM:      &workerCfg.IAM,
	})
	if workerErr != nil {
		t.Fatalf("AssembleWorkers(novice) failed: %v", workerErr)
	}
	t.Cleanup(func() { _ = workerAsm.Close() })

	logged := logBuf.String()
	for _, want := range []string{
		"bootstrap_security_subkeys_derived",
		"hkdf_sha256",
		"iam.totp_encryption_key",
		"iam.otp_pepper",
		"bootstrap_rate_limiter_fallback",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected startup log to contain %q, got: %s", want, logged)
		}
	}
	for _, forbidden := range []string{master, totpKey, otpPepper} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("startup log leaked secret material: %s", logged)
		}
	}

	// 2. Weak secrets and public gRPC reflection MUST STILL BE REJECTED in private_network outside dev!
	weakSecret := novice
	weakSecret.Security.SecretKey = config.NewSecret("dev-only-weak-master-secret-key-32chars!")
	if err := weakSecret.Validate(); err == nil || !strings.Contains(err.Error(), "security.secret_key") {
		t.Fatalf("expected private_network prod to reject weak security.secret_key, got %v", err)
	}

	shortSecret := novice
	shortSecret.Security.SecretKey = config.NewSecret("too-short-secret-key")
	if err := shortSecret.Validate(); err == nil || !strings.Contains(err.Error(), "at least 32 characters") {
		t.Fatalf("expected short security.secret_key rejection, got %v", err)
	}

	weakDBPass := novice
	weakDBPass.DB.DSN = config.NewSecret("postgres://memoh:changeme@postgres:5432/memoh?sslmode=disable")
	if err := weakDBPass.Validate(); err == nil || !strings.Contains(err.Error(), "db.dsn") {
		t.Fatalf("expected private_network prod to reject weak db password, got %v", err)
	}

	pubReflect := novice
	pubReflect.PublicHTTP.GRPCReflectionEnabled = true
	if err := pubReflect.Validate(); !errors.Is(err, errPublicReflectionNonDev) {
		t.Fatalf("expected private_network prod to reject public gRPC reflection, got %v", err)
	}

	invalidMode := novice
	invalidMode.Security.TransportMode = "relaxed"
	if err := invalidMode.Validate(); err == nil || !strings.Contains(err.Error(), "security.transport_mode") {
		t.Fatalf("expected invalid transport_mode rejection, got %v", err)
	}

	// 3. Switching to strict_tls rejects plain HTTP URLs and sslmode=disable.
	strictCfg := novice
	strictCfg.Security.TransportMode = TransportModeStrictTLS
	if err := strictCfg.Validate(); err == nil || !strings.Contains(err.Error(), "must require TLS") {
		t.Fatalf("expected strict_tls to reject sslmode=disable and plain HTTP URLs, got %v", err)
	}
}

func TestWaitlistRequiresAdminHTTPEnabledFailFast(t *testing.T) {
	t.Parallel()

	cfg := DefaultAPIConfig()
	cfg.Env = "local"
	cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:app_tenant_dev@127.0.0.1:15432/memoh?sslmode=disable")
	cfg.AdminHTTP.Enabled = false
	cfg.IAM.AdmissionMode = iampub.AdmissionWaitlist
	if err := cfg.Validate(); !errors.Is(err, errWaitlistRequiresAdminHTTP) {
		t.Fatalf("Validate() = %v, want %v", err, errWaitlistRequiresAdminHTTP)
	}
	if _, err := Assemble(cfg, InfraDeps{}); !errors.Is(err, errWaitlistRequiresAdminHTTP) {
		t.Fatalf("Assemble() = %v, want %v", err, errWaitlistRequiresAdminHTTP)
	}

	// Enabling admin_http resolves the invariant.
	cfg.AdminHTTP.Enabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected WAITLIST with admin_http.enabled=true to pass Validate(), got %v", err)
	}
	asm, err := Assemble(cfg, InfraDeps{})
	if err != nil {
		t.Fatalf("expected WAITLIST with admin_http.enabled=true to pass Assemble(), got %v", err)
	}
	t.Cleanup(func() { _ = asm.Close() })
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

func TestNonDevConfigRejectsWeakPostgresSSLMode(t *testing.T) {
	t.Parallel()

	baseCfg := loadHardenedNonDevAllInOneConfig(t)
	makeHardenedNonDev := func() AllInOneConfig { return baseCfg }

	if err := makeHardenedNonDev().Validate(); err != nil {
		t.Fatalf("baseline hardened non-dev config failed Validate(): %v", err)
	}

	// Reject empty/omitted, disable, allow, prefer, and unknown sslmode values in non-dev strict_tls.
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

	// Accept require, verify-ca, and verify-full in non-dev strict_tls.
	for _, mode := range []string{"require", "verify-ca", "verify-full"} {
		cfg := makeHardenedNonDev()
		cfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:prod-tenant-secret@db.memoh.example:5432/memoh?sslmode=" + mode)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("DB sslmode=%s unexpectedly rejected in non-dev: %v", mode, err)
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

	baseCfg := loadHardenedNonDevAllInOneConfig(t)
	makeHardenedNonDev := func() AllInOneConfig { return baseCfg }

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

	// Invalid notifications.app_name fails validation on APIConfig and AllInOneConfig.
	badAppName := makeHardenedNonDev()
	badAppName.Notifications.AppName = "Memoh\r\nBad"
	if err := badAppName.Validate(); err == nil {
		t.Fatal("expected CRLF notifications.app_name to fail Validate()")
	}
}

func TestNonDevConfigRejectsWeakDevSecretsAndDBPasswords(t *testing.T) {
	t.Parallel()

	baseCfg := loadHardenedNonDevAllInOneConfig(t)
	makeHardenedNonDev := func() AllInOneConfig { return baseCfg }

	if err := makeHardenedNonDev().Validate(); err != nil {
		t.Fatalf("baseline hardened non-dev config failed Validate(): %v", err)
	}

	for _, weak := range []string{"changeme", "password", "secret", "dummy"} {
		rpcCfg := makeHardenedNonDev()
		rpcCfg.InternalRPC.SharedSecret = config.NewSecret(weak)
		if rejection, ok := errors.AsType[defaultInternalRPCSecretError](rpcCfg.Validate()); !ok || rejection.env != "production" {
			t.Fatalf("InternalRPC.SharedSecret=%q: expected defaultInternalRPCSecretError, got %v", weak, rpcCfg.Validate())
		}

		dbURICfg := makeHardenedNonDev()
		dbURICfg.DB.DSN = config.NewSecret("postgres://role_app_tenant:" + weak + "@db.memoh.example:5432/memoh?sslmode=verify-full")
		if err := dbURICfg.Validate(); err == nil || !strings.Contains(err.Error(), "db.dsn") {
			t.Fatalf("DB.DSN URI password=%q: expected db.dsn password rejection, got %v", weak, err)
		}

		dbKVCfg := makeHardenedNonDev()
		dbKVCfg.DB.DSN = config.NewSecret("host=db.memoh.example user=role_app_tenant password=" + weak + " dbname=memoh sslmode=verify-full")
		if err := dbKVCfg.Validate(); err == nil || !strings.Contains(err.Error(), "db.dsn") {
			t.Fatalf("DB.DSN KV password=%q: expected db.dsn password rejection, got %v", weak, err)
		}

		migCfg := makeHardenedNonDev()
		migCfg.Migrator.DSN = config.NewSecret("postgres://role_migrator:" + weak + "@db.memoh.example:5432/memoh?sslmode=verify-full")
		if err := migCfg.Validate(); err == nil || !strings.Contains(err.Error(), "migrator.dsn") {
			t.Fatalf("Migrator.DSN password=%q: expected migrator.dsn password rejection, got %v", weak, err)
		}
	}
}
