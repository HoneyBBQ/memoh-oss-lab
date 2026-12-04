package notifications_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/config"
)

func devTestConfig() notifications.Config {
	cfg := notifications.DefaultConfig()
	cfg.SuppressionPepper = config.NewSecret("dev-notifications-suppression-pepper")
	cfg.UnsubscribeSecret = config.NewSecret("dev-notifications-unsubscribe-secret")
	cfg.SMTP.TLSPolicy = notifications.SMTPTLSNone
	return cfg
}

func TestDefaultConfigAndValidate(t *testing.T) {
	t.Parallel()

	def := notifications.DefaultConfig()
	if def.DeliveryRetention != 90*24*time.Hour {
		t.Fatalf("DefaultConfig().DeliveryRetention = %v, want 90d", def.DeliveryRetention)
	}
	if def.FrontendBaseURL == "" || def.PublicBaseURL == "" {
		t.Fatalf("expected non-empty FrontendBaseURL and PublicBaseURL, got %q / %q", def.FrontendBaseURL, def.PublicBaseURL)
	}
	// DEV-03: DefaultConfig ships empty secrets (no hardcoded dev secrets).
	if !def.SuppressionPepper.IsEmpty() || !def.UnsubscribeSecret.IsEmpty() || !def.JobPayloadEncryptionKey.IsEmpty() {
		t.Fatal("DEV-03: expected DefaultConfig() secrets to be empty")
	}
	// DEV-10: DefaultConfig ships fail-safe mandatory SMTP TLS with Go default hybrid PQC curves.
	if def.SMTP.TLSPolicy != notifications.SMTPTLSMandatory || def.SMTP.AllowTLS12 {
		t.Fatalf("DEV-10: unexpected SMTP TLS defaults: %+v", def.SMTP)
	}
	if err := def.Validate(); err == nil {
		t.Fatal("expected bare DefaultConfig().Validate() to reject empty secrets")
	}

	cfg := devTestConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("devTestConfig().Validate() failed: %v", err)
	}
	if err := cfg.ValidateEnv(true); err != nil {
		t.Fatalf("devTestConfig().ValidateEnv(true) failed: %v", err)
	}

	// AnnouncementCacheTTL == 0 is valid (disables caching).
	zeroCache := devTestConfig()
	zeroCache.AnnouncementCacheTTL = 0
	if err := zeroCache.Validate(); err != nil {
		t.Fatalf("AnnouncementCacheTTL == 0 should be valid, got %v", err)
	}

	// Open custom email provider driver name passes config validation (bound at runtime via SPI registry).
	customDriver := devTestConfig()
	customDriver.Provider = "postmark_custom"
	customDriver.ProviderConfig = map[string]any{"server_token": "tok_123"}
	if err := customDriver.Validate(); err != nil {
		t.Fatalf("open custom provider driver should validate cleanly, got %v", err)
	}

	// Invalid provider name rejected.
	badDriver := devTestConfig()
	badDriver.Provider = "INVALID PROVIDER!"
	if err := badDriver.Validate(); err == nil {
		t.Fatal("expected invalid provider name to fail Validate")
	}

	// Missing required stream sender rejected.
	missingStream := devTestConfig()
	delete(missingStream.StreamSenders, string(public.StreamTransactional))
	if err := missingStream.Validate(); err == nil {
		t.Fatal("expected missing transactional stream sender to fail Validate")
	}

	// Short secrets rejected.
	badPepper := devTestConfig()
	badPepper.SuppressionPepper = config.NewSecret("short")
	if err := badPepper.Validate(); err == nil {
		t.Fatal("expected short suppression_pepper to fail Validate")
	}
	badEncKey := devTestConfig()
	badEncKey.JobPayloadEncryptionKey = config.NewSecret("short")
	if err := badEncKey.Validate(); err == nil {
		t.Fatal("expected short job_payload_encryption_key to fail Validate")
	}
	badPrevEmptyKID := devTestConfig()
	badPrevEmptyKID.PreviousJobPayloadEncryptionKeys = map[string]config.Secret{
		"": config.NewSecret("valid-previous-secret-0123456789"),
	}
	if err := badPrevEmptyKID.Validate(); err == nil {
		t.Fatal("expected empty kid in previous_job_payload_encryption_keys to fail Validate")
	}
	badPrevShort := devTestConfig()
	badPrevShort.PreviousJobPayloadEncryptionKeys = map[string]config.Secret{
		"v0": config.NewSecret("short"),
	}
	if err := badPrevShort.Validate(); err == nil {
		t.Fatal("expected short secret in previous_job_payload_encryption_keys to fail Validate")
	}
	badPrevDupKID := devTestConfig()
	badPrevDupKID.JobPayloadEncryptionKeyID = "v2"
	badPrevDupKID.PreviousJobPayloadEncryptionKeys = map[string]config.Secret{
		"v2": config.NewSecret("valid-previous-secret-0123456789"),
	}
	if err := badPrevDupKID.Validate(); err == nil {
		t.Fatal("expected duplicate active kid in previous_job_payload_encryption_keys to fail Validate")
	}
	validKeyRotation := devTestConfig()
	validKeyRotation.JobPayloadEncryptionKey = config.NewSecret("valid-active-encryption-key-0123")
	validKeyRotation.JobPayloadEncryptionKeyID = "v2"
	validKeyRotation.PreviousJobPayloadEncryptionKeys = map[string]config.Secret{
		"v1": config.NewSecret("valid-previous-secret-0123456789"),
	}
	if err := validKeyRotation.Validate(); err != nil {
		t.Fatalf("valid key rotation config failed Validate(): %v", err)
	}

	// Invalid support email rejected.
	badSupport := devTestConfig()
	badSupport.SupportEmail = "not-an-email"
	if err := badSupport.Validate(); err == nil {
		t.Fatal("expected invalid support_email to fail Validate")
	}

	// Bad templates_override_dir fails fast.
	badOverrideDir := t.TempDir()
	enDir := filepath.Join(badOverrideDir, "en-US")
	if err := os.MkdirAll(enDir, 0o750); err != nil {
		t.Fatalf("mkdir override dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(enDir, "auth.otp.v1.subject.tmpl"), []byte("Code {{ .MissingField }}"), 0o600); err != nil {
		t.Fatalf("write bad override: %v", err)
	}
	badOverrideCfg := devTestConfig()
	badOverrideCfg.TemplatesOverrideDir = badOverrideDir
	if err := badOverrideCfg.Validate(); err == nil {
		t.Fatal("expected Validate() to fail when templates_override_dir contains missing key")
	}

	// Brand validation rejects unsafe URLs; valid Brand & LocaleOverrideDir pass.
	badBrandCfg := devTestConfig()
	badBrandCfg.Brand.LogoURL = "javascript:alert(1)"
	if err := badBrandCfg.Validate(); err == nil {
		t.Fatal("expected Validate() to reject invalid brand.logo_url")
	}

	localeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(localeDir, "en-US.json"), []byte(`{"custom":{"greeting":"Hello"}}`), 0o600); err != nil {
		t.Fatalf("write valid locale override: %v", err)
	}
	brandedCfg := devTestConfig()
	brandedCfg.LocaleOverrideDir = localeDir
	brandedCfg.Brand = notifications.BrandConfig{
		AppName:     "AcmeHub",
		LogoURL:     "https://acme.example.com/logo.png",
		AppURL:      "https://acme.example.com",
		LegalNotice: "Acme Corp.",
		FooterLinks: []notifications.BrandLink{{Label: "Docs", URL: "https://docs.acme.example.com"}},
	}
	if err := brandedCfg.Validate(); err != nil {
		t.Fatalf("branded config Validate() failed: %v", err)
	}
	effBrand := brandedCfg.EffectiveBrand(&notifications.BrandConfig{
		AppName:     "OverlayDefault",
		AddressLine: "100 Main St",
	})
	if effBrand.AppName != "AcmeHub" || effBrand.AddressLine != "100 Main St" || effBrand.AppDomain != "acme.example.com" {
		t.Fatalf("unexpected EffectiveBrand merge: %+v", effBrand)
	}

	// Malformed JSON in locale_override_dir fails fast.
	badLocaleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badLocaleDir, "en-US.json"), []byte(`{invalid`), 0o600); err != nil {
		t.Fatalf("write invalid locale override: %v", err)
	}
	badLocaleCfg := devTestConfig()
	badLocaleCfg.LocaleOverrideDir = badLocaleDir
	if err := badLocaleCfg.Validate(); err == nil {
		t.Fatal("expected Validate() to fail on invalid locale_override_dir")
	}
}

func TestConfigValidateEnvNonDevEnforcesMandatoryTLSAndHTTPS(t *testing.T) {
	t.Parallel()

	prodCfg := func() notifications.Config {
		c := notifications.DefaultConfig()
		c.PublicBaseURL = "https://api.acme.example.com"
		c.FrontendBaseURL = "https://app.acme.example.com"
		c.SuppressionPepper = config.NewSecret("prod-suppression-pepper-secret-012345")
		c.UnsubscribeSecret = config.NewSecret("prod-unsubscribe-signing-secret-01234")
		c.JobPayloadEncryptionKey = config.NewSecret("prod-job-payload-encryption-key-01234")
		c.SMTP.Host = "smtp.acme.example.com"
		c.SMTP.Port = 587
		c.SMTP.TLSPolicy = notifications.SMTPTLSMandatory
		return c
	}

	if err := prodCfg().ValidateEnv(false); err != nil {
		t.Fatalf("valid non-dev config failed ValidateEnv(false): %v", err)
	}

	// Default dev config MUST fail in non-dev.
	if err := notifications.DefaultConfig().ValidateEnv(false); err == nil {
		t.Fatal("expected DefaultConfig().ValidateEnv(false) to fail")
	}

	// SMTP TLSPolicy=none MUST fail in non-dev.
	noneTLS := prodCfg()
	noneTLS.SMTP.TLSPolicy = notifications.SMTPTLSNone
	if err := noneTLS.ValidateEnv(false); err == nil {
		t.Fatal("expected smtp.tls_policy=none to fail ValidateEnv(false)")
	}

	// SMTP TLSPolicy=opportunistic MUST ALSO fail in non-dev (forbids downgrade!).
	oppTLS := prodCfg()
	oppTLS.SMTP.TLSPolicy = notifications.SMTPTLSOpportunistic
	if err := oppTLS.ValidateEnv(false); err == nil {
		t.Fatal("expected smtp.tls_policy=opportunistic to fail ValidateEnv(false)")
	}

	// Non-HTTPS FrontendBaseURL MUST fail in non-dev.
	httpFront := prodCfg()
	httpFront.FrontendBaseURL = "http://app.acme.example.com"
	if err := httpFront.ValidateEnv(false); err == nil {
		t.Fatal("expected http:// frontend_base_url to fail ValidateEnv(false)")
	}

	// Loopback PublicBaseURL MUST fail in non-dev.
	loopbackPub := prodCfg()
	loopbackPub.PublicBaseURL = "https://localhost:18080"
	if err := loopbackPub.ValidateEnv(false); err == nil {
		t.Fatal("expected loopback public_base_url to fail ValidateEnv(false)")
	}

	// DEV-03: Empty or dev/placeholder secrets MUST fail in non-dev via config.IsWeakDevSecret.
	for _, weak := range []string{
		"",
		"dev-notifications-suppression-pepper",
		"prod-secret-change-me-0123456789",
		"prod-placeholder-secret-01234567",
		"prod-notifications-secret_dev",
		"prod-replace-me-secret-012345678",
		"prod-dummy-secret-01234567890123",
	} {
		badPep := prodCfg()
		badPep.SuppressionPepper = config.NewSecret(weak)
		if err := badPep.ValidateEnv(false); err == nil {
			t.Errorf("expected suppression_pepper %q to fail ValidateEnv(false)", weak)
		}
		badUnsub := prodCfg()
		badUnsub.UnsubscribeSecret = config.NewSecret(weak)
		if err := badUnsub.ValidateEnv(false); err == nil {
			t.Errorf("expected unsubscribe_secret %q to fail ValidateEnv(false)", weak)
		}
		badEnc := prodCfg()
		badEnc.JobPayloadEncryptionKey = config.NewSecret(weak)
		if err := badEnc.ValidateEnv(false); err == nil {
			t.Errorf("expected job_payload_encryption_key %q to fail ValidateEnv(false)", weak)
		}
	}
}
