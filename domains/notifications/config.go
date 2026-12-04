// Package notifications implements transactional email delivery, personal in-app inbox,
// zero-PII suppression/cooldown controls, RFC 8058 one-click unsubscribe, and site-wide announcements.
package notifications

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/notifications/internal/templates"
	"github.com/felinics/memoh/v2/domains/notifications/public"
	notifspi "github.com/felinics/memoh/v2/domains/notifications/spi"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/i18n"
	"github.com/felinics/memoh/v2/kernel/pagination"
)

// Built-in email transport driver name, SMTP TLS modes, and config defaults/bounds.
const (
	// ProviderSMTP selects the built-in OSS SMTP email delivery driver.
	ProviderSMTP = "smtp"

	// SMTPTLSNone disables TLS negotiation for local development MTAs such as Mailpit.
	SMTPTLSNone = "none"
	// SMTPTLSOpportunistic upgrades to STARTTLS when advertised by the peer MTA.
	SMTPTLSOpportunistic = "opportunistic"
	// SMTPTLSMandatory enforces strict TLS negotiation (required in non-dev environments).
	SMTPTLSMandatory = "mandatory"

	// DefaultSMTPHost is the local-development SMTP host pointing to deploy/dev/compose.yaml Mailpit.
	DefaultSMTPHost = "127.0.0.1"
	// DefaultSMTPPort is the local-development SMTP port pointing to deploy/dev/compose.yaml Mailpit.
	DefaultSMTPPort = 11025

	defaultAuthFromEmail             = "Memoh Security <no-reply@auth.memoh.local>"
	defaultTransactionFromEmail      = "Memoh Service <service@notify.memoh.local>"
	defaultUpdatesFromEmail          = "Memoh Updates <updates@notify.memoh.local>"
	defaultPublicBaseURL             = "http://localhost:18080"
	defaultFrontendBaseURL           = "http://localhost:3000"
	defaultBrandAppName              = "Memoh"
	defaultUnsubscribeTokenTTL       = 90 * 24 * time.Hour
	defaultDedupLeaseTTL             = 5 * time.Minute
	defaultDedupRetention            = 30 * 24 * time.Hour
	defaultDeliveryRetention         = 90 * 24 * time.Hour
	defaultBounceProbeEligible       = 14 * 24 * time.Hour
	defaultBounceProbeInterval       = 24 * time.Hour
	defaultSecurityAlertTTL          = 24 * time.Hour
	defaultAnnouncementCacheTTL      = 5 * time.Second
	defaultMaxActiveAnnounce         = 10
	defaultCriticalMaxWorkers        = 8
	defaultDefaultMaxWorkers         = 8
	defaultCriticalWorkerTimeout     = 15 * time.Second
	defaultDefaultWorkerTimeout      = 30 * time.Second
	defaultCleanupInterval           = time.Hour
	defaultCleanupTimeout            = 30 * time.Second
	defaultCleanupBatchLimit         = 2000
	defaultCleanupMaxBatches         = 10
	defaultUnsubRateLimitPerIP       = 30
	defaultUnsubRateLimitPerToken    = 10
	defaultSMTPTimeout               = 10 * time.Second
	defaultJobPayloadEncryptionKeyID = "v1"

	maxTCPPort     = 65535
	minSecretBytes = 16
)

var (
	providerNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	requiredStreams     = []public.Stream{
		public.StreamCriticalAuth,
		public.StreamTransactional,
		public.StreamOperationalDigest,
	}
)

// BrandConfig configures parameterized email branding (logo, tagline, legal notice, address, and footer links).
type BrandConfig = notifspi.BrandConfig

// BrandLink describes a secondary helper link rendered in the email footer.
type BrandLink = notifspi.BrandLink

// SMTPConfig configures outbound SMTP delivery (e.g. local Mailpit 127.0.0.1:11025 or self-hosted MTA).
type SMTPConfig struct {
	Host       string        `json:"host" doc:"SMTP server hostname or IP"`
	Port       int           `json:"port" doc:"SMTP server TCP port"`
	Username   string        `json:"username,omitzero" doc:"Optional SMTP AUTH username"`
	Password   config.Secret `json:"password,omitzero" doc:"Optional SMTP AUTH password"`
	TLSPolicy  string        `json:"tls_policy" doc:"TLS policy: none, opportunistic, or mandatory" schema:"enum=none|opportunistic|mandatory"`
	AllowTLS12 bool          `json:"allow_tls12,omitzero" doc:"Relax outbound SMTP minimum TLS version from TLS 1.3 to TLS 1.2 for legacy MTAs"`
	Timeout    time.Duration `json:"timeout" doc:"Dial and send timeout per SMTP delivery"`
}

// Config configures the notifications domain across API and Worker processes.
type Config struct {
	Provider                         string                   `json:"provider" doc:"Active email transport driver registered in spi.EmailProviderRegistry (defaults to smtp)"`
	StreamSenders                    map[string]string        `json:"stream_senders" doc:"RFC 5322 sender addresses keyed by notification stream (critical_auth, transactional, operational_digest, and custom streams)"`
	PublicBaseURL                    string                   `json:"public_base_url" doc:"Public API base URL used for backend webhooks such as RFC 8058 one-click unsubscribe links"`
	FrontendBaseURL                  string                   `json:"frontend_base_url" doc:"Customer frontend base URL used to construct interactive email CTA links"`
	SuppressionPepper                config.Secret            `json:"suppression_pepper" doc:"HMAC-SHA256 secret pepper for zero-PII email suppression digests"`
	UnsubscribeSecret                config.Secret            `json:"unsubscribe_secret" doc:"HMAC-SHA256 signing secret for RFC 8058 one-click unsubscribe tokens"`
	JobPayloadEncryptionKey          config.Secret            `json:"job_payload_encryption_key,omitzero" doc:"Master secret used to derive AEAD keys for encrypting sensitive notification job payloads at rest"`
	JobPayloadEncryptionKeyID        string                   `json:"job_payload_encryption_key_id,omitzero" doc:"Active key identifier (kid) for job payload AEAD encryption (defaults to v1)"`
	PreviousJobPayloadEncryptionKeys map[string]config.Secret `json:"previous_job_payload_encryption_keys,omitzero" doc:"Optional prior job payload encryption secrets keyed by kid for zero-downtime key rotation"`
	DefaultPageSize                  int32                    `json:"default_page_size" doc:"Default page size for paginated notification list queries"`
	MaxPageSize                      int32                    `json:"max_page_size" doc:"Maximum page size for paginated notification list queries"`
	AppName                          string                   `json:"app_name" doc:"Brand application name injected into notification templates"`
	SupportEmail                     string                   `json:"support_email,omitzero" doc:"Optional support contact email injected into notification templates"`
	Brand                            BrandConfig              `json:"brand,omitzero" doc:"Parameterized email branding (logo, tagline, legal notice, address, and footer links)"`
	TemplatesOverrideDir             string                   `json:"templates_override_dir,omitzero" doc:"Optional directory overriding embedded templates (<template_id>.{subject,html,txt}.tmpl or <locale>/<template_id>.{subject,html,txt}.tmpl)"`
	LocaleOverrideDir                string                   `json:"locale_override_dir,omitzero" doc:"Optional directory overlaying or extending i18n JSON locale catalogs (<bcp47>.json)"`
	UnsubscribeTokenTTL              time.Duration            `json:"unsubscribe_token_ttl" doc:"Lifetime of RFC 8058 one-click unsubscribe tokens"`
	DedupLeaseTTL                    time.Duration            `json:"dedup_lease_ttl" doc:"Lease duration for in-flight delivery dedup locks before stale retry reclaim"`
	DedupRetention                   time.Duration            `json:"dedup_retention" doc:"Retention age for completed delivery dedup records before periodic purge"`
	DeliveryRetention                time.Duration            `json:"delivery_retention" doc:"Retention age for notification delivery log records before periodic purge"`
	HardBounceProbeEligibility       time.Duration            `json:"hard_bounce_probe_eligibility" doc:"Minimum age before a hard-bounced address allows critical auth recovery probes"`
	HardBounceProbeInterval          time.Duration            `json:"hard_bounce_probe_interval" doc:"Minimum interval between consecutive critical auth recovery probes"`
	SecurityAlertTTL                 time.Duration            `json:"security_alert_ttl" doc:"Expiration window for critical security alert email delivery jobs"`
	AnnouncementCacheTTL             time.Duration            `json:"announcement_cache_ttl" doc:"In-memory cache TTL for active site-wide banner queries (0 disables caching)"`
	MaxActiveAnnouncements           int32                    `json:"max_active_announcements" doc:"Maximum active site-wide banners returned per query"`
	CriticalMaxWorkers               int                      `json:"critical_max_workers" doc:"Worker concurrency for notifications_critical queue"`
	DefaultMaxWorkers                int                      `json:"default_max_workers" doc:"Worker concurrency for notifications_default queue"`
	CriticalWorkerTimeout            time.Duration            `json:"critical_worker_timeout" doc:"Execution timeout for critical notification jobs"`
	DefaultWorkerTimeout             time.Duration            `json:"default_worker_timeout" doc:"Execution timeout for default notification jobs"`
	CleanupInterval                  time.Duration            `json:"cleanup_interval" doc:"Periodic interval for purging expired cooldowns, aged dedup rows, and aged delivery logs"`
	CleanupTimeout                   time.Duration            `json:"cleanup_timeout" doc:"Execution timeout for periodic notifications cleanup jobs"`
	CleanupBatchLimit                int                      `json:"cleanup_batch_limit" doc:"Maximum rows deleted per bounded cleanup batch"`
	CleanupMaxBatches                int                      `json:"cleanup_max_batches" doc:"Maximum bounded cleanup batches executed per periodic run"`
	UnsubscribeRateLimitPerIP        int64                    `json:"unsubscribe_rate_limit_per_ip" doc:"Per-IP requests per minute allowed on POST /webhooks/v1/unsubscribe/{token}"`
	UnsubscribeRateLimitPerToken     int64                    `json:"unsubscribe_rate_limit_per_token" doc:"Per-token-digest requests per minute allowed on POST /webhooks/v1/unsubscribe/{token}"`
	SMTP                             SMTPConfig               `json:"smtp" doc:"Built-in SMTP email driver settings"`
	ProviderConfig                   map[string]any           `json:"provider_config,omitzero" doc:"Driver-specific configuration forwarded to custom EmailProviderFactory registrations"`
}

// DefaultConfig returns fail-safe notification defaults (empty secrets and mandatory SMTP TLS;
// local development configs explicitly supply dev secrets and smtp.tls_policy=none for Mailpit).
func DefaultConfig() Config {
	return Config{
		Provider: ProviderSMTP,
		StreamSenders: map[string]string{
			string(public.StreamCriticalAuth):      defaultAuthFromEmail,
			string(public.StreamTransactional):     defaultTransactionFromEmail,
			string(public.StreamOperationalDigest): defaultUpdatesFromEmail,
		},
		PublicBaseURL:                defaultPublicBaseURL,
		FrontendBaseURL:              defaultFrontendBaseURL,
		SuppressionPepper:            config.NewSecret(""),
		UnsubscribeSecret:            config.NewSecret(""),
		JobPayloadEncryptionKey:      config.NewSecret(""),
		DefaultPageSize:              pagination.DefaultLimit,
		MaxPageSize:                  pagination.MaxLimit,
		AppName:                      defaultBrandAppName,
		UnsubscribeTokenTTL:          defaultUnsubscribeTokenTTL,
		DedupLeaseTTL:                defaultDedupLeaseTTL,
		DedupRetention:               defaultDedupRetention,
		DeliveryRetention:            defaultDeliveryRetention,
		HardBounceProbeEligibility:   defaultBounceProbeEligible,
		HardBounceProbeInterval:      defaultBounceProbeInterval,
		SecurityAlertTTL:             defaultSecurityAlertTTL,
		AnnouncementCacheTTL:         defaultAnnouncementCacheTTL,
		MaxActiveAnnouncements:       defaultMaxActiveAnnounce,
		CriticalMaxWorkers:           defaultCriticalMaxWorkers,
		DefaultMaxWorkers:            defaultDefaultMaxWorkers,
		CriticalWorkerTimeout:        defaultCriticalWorkerTimeout,
		DefaultWorkerTimeout:         defaultDefaultWorkerTimeout,
		CleanupInterval:              defaultCleanupInterval,
		CleanupTimeout:               defaultCleanupTimeout,
		CleanupBatchLimit:            defaultCleanupBatchLimit,
		CleanupMaxBatches:            defaultCleanupMaxBatches,
		UnsubscribeRateLimitPerIP:    defaultUnsubRateLimitPerIP,
		UnsubscribeRateLimitPerToken: defaultUnsubRateLimitPerToken,
		SMTP: SMTPConfig{
			Host:      DefaultSMTPHost,
			Port:      DefaultSMTPPort,
			TLSPolicy: SMTPTLSMandatory,
			Timeout:   defaultSMTPTimeout,
		},
	}
}

// EffectiveBrand resolves the normalized BrandConfig by layering OSS defaults, optional extension defaults,
// legacy top-level AppName/SupportEmail fields, and explicit Config.Brand overrides in priority order.
func (c Config) EffectiveBrand(extBrand *BrandConfig) BrandConfig {
	out := notifspi.DefaultBrandConfig()
	if extBrand != nil {
		out = out.Merge(*extBrand)
	}
	if appName := strings.TrimSpace(c.AppName); appName != "" && (appName != defaultBrandAppName || out.AppName == "") {
		out.AppName = appName
	}
	if supportEmail := strings.TrimSpace(c.SupportEmail); supportEmail != "" {
		out.SupportEmail = supportEmail
	}
	return out.Merge(c.Brand).Normalize()
}

// Validate enforces stream sender identities, URLs, secrets, pagination, worker bounds, and built-in SMTP validation.
func (c Config) Validate() error {
	var errs []error
	c.appendProviderErrors(&errs)
	c.appendSenderAndURLErrors(&errs)
	c.appendSecretAndPaginationErrors(&errs)
	c.appendTimingAndWorkerErrors(&errs)
	c.appendBrandAndTemplateErrors(&errs)
	return errors.Join(errs...)
}

// ValidateEnv enforces environment-aware security invariants in addition to Validate.
// In non-dev environments (!isDev), dev secrets are forbidden, PublicBaseURL and FrontendBaseURL must use non-loopback
// HTTPS, and built-in SMTP must enforce mandatory TLS (forbidding both none and opportunistic) off local Mailpit.
func (c Config) ValidateEnv(isDev bool) error {
	var errs []error
	if err := c.Validate(); err != nil {
		errs = append(errs, err)
	}
	if isDev {
		return errors.Join(errs...)
	}

	if isWeakOrDevSecret(c.SuppressionPepper.ExposeSecret()) {
		errs = append(errs, errors.New("notifications: suppression_pepper must not be empty or use a dev/placeholder value outside dev"))
	}
	if isWeakOrDevSecret(c.UnsubscribeSecret.ExposeSecret()) {
		errs = append(errs, errors.New("notifications: unsubscribe_secret must not be empty or use a dev/placeholder value outside dev"))
	}
	if isWeakOrDevSecret(c.JobPayloadEncryptionKey.ExposeSecret()) {
		errs = append(errs, errors.New("notifications: job_payload_encryption_key must not be empty or use a dev/placeholder value outside dev"))
	}
	if err := validateNonDevHTTPSURL("public_base_url", c.PublicBaseURL); err != nil {
		errs = append(errs, err)
	}
	if err := validateNonDevHTTPSURL("frontend_base_url", c.FrontendBaseURL); err != nil {
		errs = append(errs, err)
	}
	if strings.EqualFold(strings.TrimSpace(c.Provider), ProviderSMTP) {
		if !strings.EqualFold(strings.TrimSpace(c.SMTP.TLSPolicy), SMTPTLSMandatory) {
			errs = append(errs, fmt.Errorf("notifications: smtp.tls_policy must be %q outside dev (got %q)", SMTPTLSMandatory, c.SMTP.TLSPolicy))
		}
		if isLoopbackHost(c.SMTP.Host) && c.SMTP.Port == DefaultSMTPPort {
			errs = append(errs, errors.New("notifications: smtp must not target local dev Mailpit outside dev"))
		}
	}
	return errors.Join(errs...)
}

func (c Config) appendProviderErrors(errs *[]error) {
	driver := strings.ToLower(strings.TrimSpace(c.Provider))
	if !providerNamePattern.MatchString(driver) {
		*errs = append(*errs, fmt.Errorf("notifications: invalid provider driver %q", c.Provider))
		return
	}
	if driver != ProviderSMTP {
		return
	}
	if strings.TrimSpace(c.SMTP.Host) == "" {
		*errs = append(*errs, errors.New("notifications: smtp.host is required when provider=smtp"))
	}
	if c.SMTP.Port < 1 || c.SMTP.Port > maxTCPPort {
		*errs = append(*errs, errors.New("notifications: smtp.port must be between 1 and 65535"))
	}
	switch strings.ToLower(strings.TrimSpace(c.SMTP.TLSPolicy)) {
	case SMTPTLSNone, SMTPTLSOpportunistic, SMTPTLSMandatory:
	default:
		*errs = append(*errs, fmt.Errorf("notifications: unsupported smtp.tls_policy %q", c.SMTP.TLSPolicy))
	}
	if c.SMTP.Timeout <= 0 {
		*errs = append(*errs, errors.New("notifications: smtp.timeout must be positive"))
	}
}

func (c Config) appendSenderAndURLErrors(errs *[]error) {
	for _, stream := range requiredStreams {
		if strings.TrimSpace(c.StreamSenders[string(stream)]) == "" {
			*errs = append(*errs, fmt.Errorf("notifications: stream_senders[%q] is required", stream))
		}
	}
	for streamKey, rawAddr := range c.StreamSenders {
		if !public.Stream(streamKey).Valid() {
			*errs = append(*errs, fmt.Errorf("notifications: invalid stream_senders key %q", streamKey))
		}
		if strings.TrimSpace(rawAddr) == "" || strings.ContainsAny(rawAddr, "\r\n") {
			*errs = append(*errs, fmt.Errorf("notifications: stream_senders[%q] must be non-empty and CRLF-free", streamKey))
			continue
		}
		if _, err := mail.ParseAddress(rawAddr); err != nil {
			*errs = append(*errs, fmt.Errorf("notifications: invalid stream_senders[%q] %q: %w", streamKey, rawAddr, err))
		}
	}
	if err := validateHTTPBaseURL("public_base_url", c.PublicBaseURL); err != nil {
		*errs = append(*errs, err)
	}
	if err := validateHTTPBaseURL("frontend_base_url", c.FrontendBaseURL); err != nil {
		*errs = append(*errs, err)
	}
}

func (c Config) appendSecretAndPaginationErrors(errs *[]error) {
	if len(strings.TrimSpace(c.SuppressionPepper.ExposeSecret())) < minSecretBytes {
		*errs = append(*errs, errors.New("notifications: suppression_pepper must be at least 16 characters"))
	}
	if len(strings.TrimSpace(c.UnsubscribeSecret.ExposeSecret())) < minSecretBytes {
		*errs = append(*errs, errors.New("notifications: unsubscribe_secret must be at least 16 characters"))
	}
	if rawEncKey := c.JobPayloadEncryptionKey.ExposeSecret(); rawEncKey != "" && len(strings.TrimSpace(rawEncKey)) < minSecretBytes {
		*errs = append(*errs, errors.New("notifications: job_payload_encryption_key must be at least 16 characters"))
	}
	activeKID := strings.TrimSpace(c.JobPayloadEncryptionKeyID)
	if activeKID == "" {
		activeKID = defaultJobPayloadEncryptionKeyID
	}
	for kid, prevSecret := range c.PreviousJobPayloadEncryptionKeys {
		switch trimmedKID := strings.TrimSpace(kid); trimmedKID {
		case "":
			*errs = append(*errs, errors.New("notifications: previous_job_payload_encryption_keys key id must not be empty"))
		case activeKID:
			*errs = append(*errs, fmt.Errorf("notifications: previous_job_payload_encryption_keys must not reuse active key id %q", activeKID))
		}
		if len(strings.TrimSpace(prevSecret.ExposeSecret())) < minSecretBytes {
			*errs = append(*errs, fmt.Errorf("notifications: previous_job_payload_encryption_keys[%q] must be at least 16 characters", kid))
		}
	}
	if c.DefaultPageSize < 1 {
		*errs = append(*errs, errors.New("notifications: default_page_size must be >= 1"))
	}
	if c.MaxPageSize < c.DefaultPageSize {
		*errs = append(*errs, errors.New("notifications: max_page_size must be >= default_page_size"))
	}
	if c.MaxActiveAnnouncements < 1 {
		*errs = append(*errs, errors.New("notifications: max_active_announcements must be >= 1"))
	}
}

func (c Config) appendTimingAndWorkerErrors(errs *[]error) {
	for name, d := range map[string]time.Duration{
		"unsubscribe_token_ttl":         c.UnsubscribeTokenTTL,
		"dedup_lease_ttl":               c.DedupLeaseTTL,
		"dedup_retention":               c.DedupRetention,
		"delivery_retention":            c.DeliveryRetention,
		"hard_bounce_probe_eligibility": c.HardBounceProbeEligibility,
		"hard_bounce_probe_interval":    c.HardBounceProbeInterval,
		"security_alert_ttl":            c.SecurityAlertTTL,
		"critical_worker_timeout":       c.CriticalWorkerTimeout,
		"default_worker_timeout":        c.DefaultWorkerTimeout,
		"cleanup_interval":              c.CleanupInterval,
		"cleanup_timeout":               c.CleanupTimeout,
	} {
		if d <= 0 {
			*errs = append(*errs, fmt.Errorf("notifications: %s must be positive", name))
		}
	}
	if c.AnnouncementCacheTTL < 0 {
		*errs = append(*errs, errors.New("notifications: announcement_cache_ttl must not be negative"))
	}
	if c.CriticalMaxWorkers < 1 {
		*errs = append(*errs, errors.New("notifications: critical_max_workers must be >= 1"))
	}
	if c.DefaultMaxWorkers < 1 {
		*errs = append(*errs, errors.New("notifications: default_max_workers must be >= 1"))
	}
	if c.CleanupBatchLimit < 1 {
		*errs = append(*errs, errors.New("notifications: cleanup_batch_limit must be >= 1"))
	}
	if c.CleanupMaxBatches < 1 {
		*errs = append(*errs, errors.New("notifications: cleanup_max_batches must be >= 1"))
	}
	if c.UnsubscribeRateLimitPerIP < 1 {
		*errs = append(*errs, errors.New("notifications: unsubscribe_rate_limit_per_ip must be >= 1"))
	}
	if c.UnsubscribeRateLimitPerToken < 1 {
		*errs = append(*errs, errors.New("notifications: unsubscribe_rate_limit_per_token must be >= 1"))
	}
}

func (c Config) appendBrandAndTemplateErrors(errs *[]error) {
	if strings.TrimSpace(c.AppName) == "" || strings.ContainsAny(c.AppName, "\r\n") {
		*errs = append(*errs, errors.New("notifications: app_name is required and must not contain CRLF"))
	}
	if c.SupportEmail != "" {
		if strings.ContainsAny(c.SupportEmail, "\r\n") {
			*errs = append(*errs, errors.New("notifications: support_email must not contain CRLF"))
		} else if _, err := mail.ParseAddress(c.SupportEmail); err != nil {
			*errs = append(*errs, fmt.Errorf("notifications: invalid support_email %q: %w", c.SupportEmail, err))
		}
	}
	if err := c.Brand.Validate(); err != nil {
		*errs = append(*errs, fmt.Errorf("notifications: brand: %w", err))
	}
	if err := validateLocaleOverrideDir(c.LocaleOverrideDir); err != nil {
		*errs = append(*errs, err)
	}
	if strings.TrimSpace(c.TemplatesOverrideDir) == "" {
		return
	}
	info, err := os.Stat(c.TemplatesOverrideDir)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("notifications: templates_override_dir: %w", err))
		return
	}
	if !info.IsDir() {
		*errs = append(*errs, errors.New("notifications: templates_override_dir must be a directory"))
		return
	}
	if _, rerr := templates.NewRenderer(templates.Options{
		OverrideDir:       c.TemplatesOverrideDir,
		LocaleOverrideDir: c.LocaleOverrideDir,
		Brand:             c.EffectiveBrand(nil),
		FrontendBaseURL:   c.FrontendBaseURL,
	}); rerr != nil {
		*errs = append(*errs, fmt.Errorf("notifications: validate templates_override_dir: %w", rerr))
	}
}

func validateLocaleOverrideDir(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return fmt.Errorf("notifications: locale_override_dir: %w", err)
	}
	if !info.IsDir() {
		return errors.New("notifications: locale_override_dir must be a directory")
	}
	if _, err := i18n.LoadOverrideDir(trimmed); err != nil {
		return fmt.Errorf("notifications: validate locale_override_dir: %w", err)
	}
	return nil
}

func validateHTTPBaseURL(field, rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("notifications: %s is required", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != httpkit.SchemeHTTP && u.Scheme != httpkit.SchemeHTTPS) {
		return fmt.Errorf("notifications: %s %q must be a valid http:// or https:// URL", field, rawURL)
	}
	return nil
}

func validateNonDevHTTPSURL(field, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != httpkit.SchemeHTTPS || u.Host == "" {
		return fmt.Errorf("notifications: %s must use https:// outside dev", field)
	}
	if isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("notifications: %s must not point to loopback outside dev", field)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(host))
	if trimmed == "localhost" || strings.HasSuffix(trimmed, ".localhost") {
		return true
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isWeakOrDevSecret(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return true
	}
	if strings.HasPrefix(lower, "dev-") {
		return true
	}
	return strings.Contains(lower, "change-me") || strings.Contains(lower, "placeholder")
}
