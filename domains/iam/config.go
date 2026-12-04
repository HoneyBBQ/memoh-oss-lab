// Package iam implements identity, team isolation, and role-based membership management.
package iam

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/felinics/memoh/v2/domains/iam/internal/webauthn"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpclient"
)

const (
	defaultPublicBaseURL             = "http://localhost:18080"
	defaultAdminBaseURL              = "http://localhost:18081"
	defaultFrontendBaseURL           = "http://localhost:3000"
	defaultAdminFrontendBaseURL      = "http://localhost:3001"
	defaultStaffSessionTTLHours      = 12
	defaultSessionTTLHours           = 168
	defaultOTPTTLMinutes             = 10
	defaultOTPMaxAttempts            = 5
	defaultPATExpiryDays             = 90
	maxPATTTLDays                    = 365
	defaultTeamDeleteGraceDays       = 7
	defaultRPID                      = "localhost"
	defaultDisplayBrandName          = "Memoh"
	defaultStepUpWindowMinutes       = 5
	defaultPersonalTeamName          = "Personal Team"
	defaultCLIClientName             = "Memoh CLI"
	defaultPasskeyNickname           = "Passkey"
	defaultWaitlistCooldownHours     = 7 * 24
	defaultInvitationTTLHours        = 7 * 24
	defaultOAuthStateTTLMinutes      = 10
	defaultEmailChangeTTLMinutes     = 20
	defaultFactorChallengeTTLMinutes = 5
	defaultFirstFactorWindowMinutes  = 15
	defaultFactorAlertTTLHours       = 24
	defaultDeviceCodeTTLMinutes      = 10
	defaultDevicePollIntervalSeconds = 5
	defaultPATRotationGraceMinutes   = 5
	defaultPATMaxRotationGraceHours  = 24
	defaultPublicRateLimitPerIP      = 30
	defaultPublicRateLimitPerEmail   = 5
	defaultAuthActionRateLimit       = 10
	defaultInviteRateLimit           = 30
	defaultCleanupTimeout            = 30 * time.Second

	minOTPPepperLen         = 16
	minTOTPEncryptionKeyLen = 32
	defaultTOTPKeyID        = "v1"

	defaultLoginPath             = "/login"
	defaultMFAPath               = "/login/mfa"
	defaultWaitlistPath          = "/waitlist"
	defaultDeviceVerifyPath      = "/device"
	defaultTeamInvitePathPrefix  = "/teams/invites/"
	defaultEmailChangeResultPath = "/settings/email-change"
)

// RoutesConfig defines external client redirect paths and backend callback routes rendered into links.
type RoutesConfig struct {
	LoginPath             string `json:"login_path" doc:"Frontend relative path for customer sign-in redirects"`
	MFAPath               string `json:"mfa_path" doc:"Frontend relative path for second-factor MFA challenge redirects"`
	WaitlistPath          string `json:"waitlist_path" doc:"Frontend relative path for waitlist and invite-only admission redirects"`
	DeviceVerifyPath      string `json:"device_verify_path" doc:"Frontend relative path for RFC 8628 CLI device authorization verification"`
	TeamInvitePathPrefix  string `json:"team_invite_path_prefix" doc:"Frontend relative path prefix prepended to team invitation tokens in email links"`
	EmailChangeCancelPath string `json:"email_change_cancel_path" doc:"Public backend relative path handling emergency email change cancellation links"`
	EmailChangeResultPath string `json:"email_change_result_path" doc:"Frontend relative path displaying email change cancellation status"`
}

// WebAuthnConfig defines the relying party, permitted browser origins, and algorithm policy.
type WebAuthnConfig struct {
	RPID             string   `json:"rp_id" doc:"WebAuthn relying party identifier (effective domain without scheme or port)"`
	RPDisplayName    string   `json:"rp_display_name" doc:"Human-readable relying party name displayed in browser passkey prompts"`
	RPOrigins        []string `json:"rp_origins" doc:"Allowed browser origins permitted to complete WebAuthn passkey ceremonies"`
	AllowLegacyES256 *bool    `json:"allow_legacy_es256,omitempty" doc:"Whether to append legacy ES256 (-7) at the end of WebAuthn pubKeyCredParams for older authenticators (defaults to true; set false to enforce PQC/CNSA 2.0-only algorithms)"`
}

// Config defines startup-validated settings for the IAM domain (maps to the "iam:" YAML section).
type Config struct {
	PublicBaseURL             string                   `json:"public_base_url"`
	AdminBaseURL              string                   `json:"admin_base_url"`
	FrontendBaseURL           string                   `json:"frontend_base_url"`
	AdminFrontendBaseURL      string                   `json:"admin_frontend_base_url"`
	OAuth                     CustomerOAuthConfig      `json:"oauth,omitzero"`
	StaffAuth                 StaffAuthConfig          `json:"staff_auth,omitzero"`
	SessionCookieName         string                   `json:"session_cookie_name"`
	SessionTTLHours           int                      `json:"session_ttl_hours"`
	MaxTeamsPerUser           int                      `json:"max_teams_per_user,omitzero" doc:"Optional maximum owned active teams per user (0 means unlimited)"`
	CredentialEnvironment     string                   `json:"credential_environment,omitzero" doc:"Active credential environment enforced for PAT and Team API key issuance/resolution (defaults to live)"`
	AdmissionMode             public.AdmissionMode     `json:"admission_mode" schema:"enum=OPEN|WAITLIST|INVITE_ONLY"`
	OTPPepper                 config.Secret            `json:"otp_pepper" doc:"Required to enable email OTP; provision a secret shared by API replicas"`
	OTPTTLMinutes             int                      `json:"otp_ttl_minutes"`
	OTPMaxAttempts            int32                    `json:"otp_max_attempts"`
	DefaultPATExpiryDays      int                      `json:"pat_default_ttl_days"`
	MaxPATExpiryDays          int                      `json:"pat_max_ttl_days"`
	TeamDeleteGraceDays       int                      `json:"team_deletion_grace_days"`
	WebAuthn                  WebAuthnConfig           `json:"webauthn"`
	TOTPIssuer                string                   `json:"totp_issuer"`
	TOTPEncryptionKey         config.Secret            `json:"totp_encryption_key" doc:"32+ char secret key used to derive AES-256-GCM key for TOTP secrets at rest"`
	TOTPKeyID                 string                   `json:"totp_key_id,omitzero" doc:"Active key identifier (kid) for TOTP secret AEAD encryption (defaults to v1)"`
	PreviousTOTPKeys          map[string]config.Secret `json:"previous_totp_keys,omitzero" doc:"Optional prior TOTP encryption secrets keyed by kid for zero-downtime key rotation"`
	StepUpWindowMinutes       int                      `json:"step_up_window_minutes"`
	DefaultPersonalTeamName   string                   `json:"default_personal_team_name"`
	DefaultCLIClientName      string                   `json:"default_cli_client_name"`
	DefaultPasskeyNickname    string                   `json:"default_passkey_nickname"`
	WaitlistCooldownHours     int                      `json:"waitlist_cooldown_hours"`
	InvitationTTLHours        int                      `json:"invitation_ttl_hours"`
	OAuthStateTTLMinutes      int                      `json:"oauth_state_ttl_minutes"`
	EmailChangeTTLMinutes     int                      `json:"email_change_ttl_minutes"`
	FactorChallengeTTLMinutes int                      `json:"factor_challenge_ttl_minutes"`
	FirstFactorWindowMinutes  int                      `json:"first_factor_window_minutes"`
	FactorAlertTTLHours       int                      `json:"factor_alert_ttl_hours"`
	DeviceCodeTTLMinutes      int                      `json:"device_code_ttl_minutes"`
	DevicePollIntervalSeconds int32                    `json:"device_poll_interval_seconds"`
	PATRotationGraceMinutes   *int                     `json:"pat_rotation_grace_minutes,omitempty" doc:"Default overlap minutes after PAT/API key rotation (0 = immediate cutover; nil defaults to 5)"`
	PATMaxRotationGraceHours  int                      `json:"pat_max_rotation_grace_hours"`
	PublicRateLimitPerIP      int64                    `json:"public_rate_limit_per_ip"`
	PublicRateLimitPerEmail   int64                    `json:"public_rate_limit_per_email"`
	AuthActionRateLimit       int64                    `json:"auth_action_rate_limit"`
	InviteRateLimit           int64                    `json:"invite_rate_limit"`
	CleanupInterval           time.Duration            `json:"cleanup_interval"`
	CleanupTimeout            time.Duration            `json:"cleanup_timeout"`
	Routes                    RoutesConfig             `json:"routes"`
	OutboundHTTP              httpclient.Config        `json:"outbound_http"`
}

func (w WebAuthnConfig) enabled() bool {
	return w.RPID != "" || w.RPDisplayName != "" || len(w.RPOrigins) > 0
}

func (w WebAuthnConfig) allowLegacyES256() bool {
	if w.AllowLegacyES256 == nil {
		return true
	}
	return *w.AllowLegacyES256
}

func defaultRoutesConfig() RoutesConfig {
	return RoutesConfig{
		LoginPath:             defaultLoginPath,
		MFAPath:               defaultMFAPath,
		WaitlistPath:          defaultWaitlistPath,
		DeviceVerifyPath:      defaultDeviceVerifyPath,
		TeamInvitePathPrefix:  defaultTeamInvitePathPrefix,
		EmailChangeCancelPath: public.EmailChangeCancelPath,
		EmailChangeResultPath: defaultEmailChangeResultPath,
	}
}

func (r RoutesConfig) withDefaults() RoutesConfig {
	d := defaultRoutesConfig()
	for dst, fallback := range map[*string]string{
		&r.LoginPath:             d.LoginPath,
		&r.MFAPath:               d.MFAPath,
		&r.WaitlistPath:          d.WaitlistPath,
		&r.DeviceVerifyPath:      d.DeviceVerifyPath,
		&r.TeamInvitePathPrefix:  d.TeamInvitePathPrefix,
		&r.EmailChangeCancelPath: d.EmailChangeCancelPath,
		&r.EmailChangeResultPath: d.EmailChangeResultPath,
	} {
		if strings.TrimSpace(*dst) == "" {
			*dst = fallback
		}
	}
	return r
}

func validateRoutePath(name, p string) error {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "://") {
		return fmt.Errorf("iam: routes.%s must be a relative path starting with '/'", name)
	}
	return nil
}

// DefaultConfig returns OWASP-hardened session and IAM operational defaults.
func DefaultConfig() Config {
	return Config{
		PublicBaseURL:         defaultPublicBaseURL,
		AdminBaseURL:          defaultAdminBaseURL,
		FrontendBaseURL:       defaultFrontendBaseURL,
		AdminFrontendBaseURL:  defaultAdminFrontendBaseURL,
		OAuth:                 defaultCustomerOAuth(),
		StaffAuth:             StaffAuthConfig{SessionTTLHours: defaultStaffSessionTTLHours},
		SessionCookieName:     public.HostSessionCookieName,
		SessionTTLHours:       defaultSessionTTLHours,
		MaxTeamsPerUser:       0,
		CredentialEnvironment: public.EnvLive,
		AdmissionMode:         public.AdmissionOpen,
		OTPPepper:             config.NewSecret(""),
		OTPTTLMinutes:         defaultOTPTTLMinutes,
		OTPMaxAttempts:        defaultOTPMaxAttempts,
		DefaultPATExpiryDays:  defaultPATExpiryDays,
		MaxPATExpiryDays:      maxPATTTLDays,
		TeamDeleteGraceDays:   defaultTeamDeleteGraceDays,
		WebAuthn: WebAuthnConfig{
			RPID:             defaultRPID,
			RPDisplayName:    defaultDisplayBrandName,
			RPOrigins:        []string{defaultFrontendBaseURL, defaultPublicBaseURL},
			AllowLegacyES256: new(true),
		},
		TOTPIssuer:                defaultDisplayBrandName,
		TOTPEncryptionKey:         config.NewSecret(""),
		TOTPKeyID:                 defaultTOTPKeyID,
		StepUpWindowMinutes:       defaultStepUpWindowMinutes,
		DefaultPersonalTeamName:   defaultPersonalTeamName,
		DefaultCLIClientName:      defaultCLIClientName,
		DefaultPasskeyNickname:    defaultPasskeyNickname,
		WaitlistCooldownHours:     defaultWaitlistCooldownHours,
		InvitationTTLHours:        defaultInvitationTTLHours,
		OAuthStateTTLMinutes:      defaultOAuthStateTTLMinutes,
		EmailChangeTTLMinutes:     defaultEmailChangeTTLMinutes,
		FactorChallengeTTLMinutes: defaultFactorChallengeTTLMinutes,
		FirstFactorWindowMinutes:  defaultFirstFactorWindowMinutes,
		FactorAlertTTLHours:       defaultFactorAlertTTLHours,
		DeviceCodeTTLMinutes:      defaultDeviceCodeTTLMinutes,
		DevicePollIntervalSeconds: defaultDevicePollIntervalSeconds,
		PATRotationGraceMinutes:   new(defaultPATRotationGraceMinutes),
		PATMaxRotationGraceHours:  defaultPATMaxRotationGraceHours,
		PublicRateLimitPerIP:      defaultPublicRateLimitPerIP,
		PublicRateLimitPerEmail:   defaultPublicRateLimitPerEmail,
		AuthActionRateLimit:       defaultAuthActionRateLimit,
		InviteRateLimit:           defaultInviteRateLimit,
		CleanupInterval:           time.Hour,
		CleanupTimeout:            defaultCleanupTimeout,
		Routes:                    defaultRoutesConfig(),
		OutboundHTTP:              httpclient.DefaultTrustedConfig(),
	}
}

// Validate enforces IAM configuration invariants at startup.
func (c Config) Validate() error {
	c = c.withOperationalDefaults()
	if err := c.validateCoreSettings(); err != nil {
		return err
	}
	if err := c.validateOperationalSettings(); err != nil {
		return err
	}
	if err := c.validateRoutesAndSecurity(); err != nil {
		return err
	}
	return c.withFederationDefaults().validateFederation()
}

// ValidateEnv enforces environment-aware secret hygiene in addition to Validate.
// In non-dev environments, empty or weak/dev-like OTP pepper and TOTP encryption key values are rejected.
func (c Config) ValidateEnv(isDev bool) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if isDev {
		return nil
	}
	if config.IsWeakDevSecret(c.OTPPepper.ExposeSecret()) {
		return errors.New("iam: otp_pepper must not be empty or use a dev/placeholder value in non-dev environments")
	}
	if config.IsWeakDevSecret(c.TOTPEncryptionKey.ExposeSecret()) {
		return errors.New("iam: totp_encryption_key must not be empty or use a dev/placeholder value in non-dev environments")
	}
	for kid, prevSecret := range c.PreviousTOTPKeys {
		if config.IsWeakDevSecret(prevSecret.ExposeSecret()) {
			return fmt.Errorf("iam: previous_totp_keys[%q] must not be empty or use a dev/placeholder value in non-dev environments", kid)
		}
	}
	return nil
}

func (c Config) withOperationalDefaults() Config {
	d := DefaultConfig()
	for dst, fallback := range map[*string]string{
		&c.DefaultPersonalTeamName: d.DefaultPersonalTeamName,
		&c.DefaultCLIClientName:    d.DefaultCLIClientName,
		&c.DefaultPasskeyNickname:  d.DefaultPasskeyNickname,
		&c.CredentialEnvironment:   d.CredentialEnvironment,
		&c.TOTPKeyID:               d.TOTPKeyID,
	} {
		if strings.TrimSpace(*dst) == "" {
			*dst = fallback
		}
	}
	for dst, fallback := range map[*int]int{
		&c.WaitlistCooldownHours:     d.WaitlistCooldownHours,
		&c.InvitationTTLHours:        d.InvitationTTLHours,
		&c.OAuthStateTTLMinutes:      d.OAuthStateTTLMinutes,
		&c.EmailChangeTTLMinutes:     d.EmailChangeTTLMinutes,
		&c.FactorChallengeTTLMinutes: d.FactorChallengeTTLMinutes,
		&c.FirstFactorWindowMinutes:  d.FirstFactorWindowMinutes,
		&c.FactorAlertTTLHours:       d.FactorAlertTTLHours,
		&c.DeviceCodeTTLMinutes:      d.DeviceCodeTTLMinutes,
		&c.PATMaxRotationGraceHours:  d.PATMaxRotationGraceHours,
	} {
		if *dst == 0 {
			*dst = fallback
		}
	}
	// Preserve explicit 0 grace window (P1-10); default only when nil.
	if c.PATRotationGraceMinutes == nil {
		c.PATRotationGraceMinutes = new(defaultPATRotationGraceMinutes)
	}
	if c.WebAuthn.AllowLegacyES256 == nil {
		c.WebAuthn.AllowLegacyES256 = new(true)
	}
	if c.DevicePollIntervalSeconds == 0 {
		c.DevicePollIntervalSeconds = d.DevicePollIntervalSeconds
	}
	for dst, fallback := range map[*int64]int64{
		&c.PublicRateLimitPerIP:    d.PublicRateLimitPerIP,
		&c.PublicRateLimitPerEmail: d.PublicRateLimitPerEmail,
		&c.AuthActionRateLimit:     d.AuthActionRateLimit,
		&c.InviteRateLimit:         d.InviteRateLimit,
	} {
		if *dst == 0 {
			*dst = fallback
		}
	}
	for dst, fallback := range map[*time.Duration]time.Duration{
		&c.CleanupInterval: d.CleanupInterval,
		&c.CleanupTimeout:  d.CleanupTimeout,
	} {
		if *dst == 0 {
			*dst = fallback
		}
	}
	c.Routes = c.Routes.withDefaults()
	if c.OutboundHTTP == (httpclient.Config{}) {
		c.OutboundHTTP = d.OutboundHTTP
	}
	return c
}

func (c Config) patRotationGraceMinutes() int {
	if c.PATRotationGraceMinutes == nil {
		return defaultPATRotationGraceMinutes
	}
	return *c.PATRotationGraceMinutes
}

func (c Config) validateCoreSettings() error {
	if strings.TrimSpace(c.SessionCookieName) == "" {
		return errors.New("iam: session_cookie_name is required")
	}
	if c.SessionTTLHours <= 0 {
		return errors.New("iam: session_ttl_hours must be positive")
	}
	if c.MaxTeamsPerUser < 0 {
		return errors.New("iam: max_teams_per_user must be non-negative")
	}
	if !public.ValidEnvironment(strings.TrimSpace(c.CredentialEnvironment)) {
		return errors.New("iam: credential_environment is invalid")
	}
	if !c.AdmissionMode.Valid() {
		return errors.New("iam: admission_mode must be OPEN, WAITLIST, or INVITE_ONLY")
	}
	if len(strings.TrimSpace(c.OTPPepper.ExposeSecret())) < minOTPPepperLen {
		return errors.New("iam: otp_pepper must be at least 16 characters")
	}
	if c.OTPTTLMinutes <= 0 || c.OTPMaxAttempts <= 0 {
		return errors.New("iam: otp_ttl_minutes and otp_max_attempts must be positive")
	}
	if c.DefaultPATExpiryDays <= 0 || c.MaxPATExpiryDays < c.DefaultPATExpiryDays || c.MaxPATExpiryDays > maxPATTTLDays {
		return errors.New("iam: PAT TTLs must satisfy 0 < default <= maximum <= 365 days")
	}
	return nil
}

func (c Config) validateOperationalSettings() error {
	if c.TeamDeleteGraceDays <= 0 {
		return errors.New("iam: team_deletion_grace_days must be positive")
	}
	if c.StepUpWindowMinutes <= 0 {
		return errors.New("iam: step_up_window_minutes must be positive")
	}
	for _, ttl := range []int{
		c.WaitlistCooldownHours, c.InvitationTTLHours, c.OAuthStateTTLMinutes,
		c.EmailChangeTTLMinutes, c.FactorChallengeTTLMinutes, c.FirstFactorWindowMinutes,
		c.FactorAlertTTLHours, c.DeviceCodeTTLMinutes, c.PATMaxRotationGraceHours,
	} {
		if ttl <= 0 {
			return errors.New("iam: operational TTLs and intervals must be positive")
		}
	}
	graceMinutes := c.patRotationGraceMinutes()
	if c.DevicePollIntervalSeconds <= 0 || graceMinutes < 0 {
		return errors.New("iam: operational TTLs and intervals must be positive")
	}
	if time.Duration(graceMinutes)*time.Minute > time.Duration(c.PATMaxRotationGraceHours)*time.Hour {
		return errors.New("iam: pat_rotation_grace_minutes must not exceed pat_max_rotation_grace_hours")
	}
	if c.PublicRateLimitPerIP <= 0 || c.PublicRateLimitPerEmail <= 0 || c.AuthActionRateLimit <= 0 || c.InviteRateLimit <= 0 {
		return errors.New("iam: rate limits must be positive")
	}
	if c.CleanupInterval <= 0 || c.CleanupTimeout <= 0 {
		return errors.New("iam: cleanup_interval and cleanup_timeout must be positive")
	}
	return nil
}

func (c Config) validateRoutesAndSecurity() error {
	for name, path := range map[string]string{
		"login_path":               c.Routes.LoginPath,
		"mfa_path":                 c.Routes.MFAPath,
		"waitlist_path":            c.Routes.WaitlistPath,
		"device_verify_path":       c.Routes.DeviceVerifyPath,
		"team_invite_path_prefix":  c.Routes.TeamInvitePathPrefix,
		"email_change_cancel_path": c.Routes.EmailChangeCancelPath,
		"email_change_result_path": c.Routes.EmailChangeResultPath,
	} {
		if err := validateRoutePath(name, path); err != nil {
			return err
		}
	}
	if err := c.OutboundHTTP.Validate(); err != nil {
		return fmt.Errorf("iam: invalid outbound_http config: %w", err)
	}
	if err := c.validateTOTPKeys(); err != nil {
		return err
	}
	if _, err := webauthn.New(webauthn.Config{
		RPID:             c.WebAuthn.RPID,
		RPDisplayName:    c.WebAuthn.RPDisplayName,
		RPOrigins:        c.WebAuthn.RPOrigins,
		ChallengeTimeout: time.Duration(c.FactorChallengeTTLMinutes) * time.Minute,
		AllowLegacyES256: c.WebAuthn.allowLegacyES256(),
	}); err != nil {
		return fmt.Errorf("iam: invalid webauthn config: %w", err)
	}
	return nil
}

func (c Config) validateTOTPKeys() error {
	if !c.TOTPEncryptionKey.IsEmpty() && len(strings.TrimSpace(c.TOTPEncryptionKey.ExposeSecret())) < minTOTPEncryptionKeyLen {
		return errors.New("iam: totp_encryption_key must be at least 32 characters")
	}
	if len(c.PreviousTOTPKeys) == 0 {
		return nil
	}
	if c.TOTPEncryptionKey.IsEmpty() {
		return errors.New("iam: totp_encryption_key is required when previous_totp_keys is configured")
	}
	activeKID := strings.TrimSpace(c.TOTPKeyID)
	if activeKID == "" {
		activeKID = defaultTOTPKeyID
	}
	seen := make(map[string]struct{}, len(c.PreviousTOTPKeys))
	for kid, prevSecret := range c.PreviousTOTPKeys {
		trimmedKID := strings.TrimSpace(kid)
		if trimmedKID == "" {
			return errors.New("iam: previous_totp_keys key id must not be empty")
		}
		if trimmedKID == activeKID {
			return fmt.Errorf("iam: previous_totp_keys must not reuse active totp_key_id %q", activeKID)
		}
		if _, dup := seen[trimmedKID]; dup {
			return fmt.Errorf("iam: previous_totp_keys contains duplicate key id %q", trimmedKID)
		}
		seen[trimmedKID] = struct{}{}
		if len(strings.TrimSpace(prevSecret.ExposeSecret())) < minTOTPEncryptionKeyLen {
			return fmt.Errorf("iam: previous_totp_keys[%q] must be at least 32 characters", kid)
		}
	}
	return nil
}
