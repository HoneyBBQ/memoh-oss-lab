package iam

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/felinics/memoh/v2/domains/iam/internal/oauthprov"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/httpclient"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const (
	defaultGoogleIssuerURL = "https://accounts.google.com"
	defaultGitHubAuthURL   = "https://github.com/login/oauth/authorize"
	//nolint:gosec // G101: public GitHub OAuth endpoint URL, not a credential.
	defaultGitHubTokenURL   = "https://github.com/login/oauth/access_token"
	defaultGitHubAPIBaseURL = "https://api.github.com"

	maxStaffSessionTTLHours = int(math.MaxInt64 / int64(time.Hour))
)

// CustomerOAuthConfig configures the independently enabled customer sign-in providers.
type CustomerOAuthConfig struct {
	Google OIDCProviderConfig `json:"google,omitzero"`
	GitHub GitHubOAuthConfig  `json:"github,omitzero"`
	Apple  AppleOAuthConfig   `json:"apple,omitzero"`
	OIDC   CustomerOIDCConfig `json:"oidc,omitzero" doc:"Optional generic OpenID Connect provider for customer sign-in"`
}

// CustomerOIDCConfig configures a generic OpenID Connect identity provider for customer sign-in.
type CustomerOIDCConfig struct {
	Enabled                 bool          `json:"enabled" doc:"Whether generic customer OIDC sign-in is enabled"`
	IssuerURL               string        `json:"issuer_url,omitzero" doc:"OpenID Connect issuer base URL supporting /.well-known/openid-configuration discovery"`
	ClientID                string        `json:"client_id,omitzero" doc:"OIDC client identifier registered with the external identity provider"`
	ClientSecret            config.Secret `json:"client_secret,omitzero" doc:"OIDC client secret used during authorization code exchange"`
	Scopes                  []string      `json:"scopes,omitzero" doc:"Optional OAuth2/OIDC scopes requested during login (defaults to openid, email, profile)"`
	AllowedAuthorizeOrigins []string      `json:"allowed_authorize_origins,omitzero" doc:"Optional extra allowed authorization endpoint origins beyond the issuer origin"`
	AllowedSigningAlgs      []string      `json:"allowed_signing_algs,omitzero" doc:"Allowed customer OIDC ID token JWS signing algorithms (defaults to RS384, RS512, PS384, PS512, ES384, ES512, RS256; excludes ES256 and EdDSA by default)"`
}

// OIDCProviderConfig configures a customer OIDC client using a shared secret.
type OIDCProviderConfig struct {
	Enabled                 bool          `json:"enabled"`
	IssuerURL               string        `json:"issuer_url"`
	ClientID                string        `json:"client_id"`
	ClientSecret            config.Secret `json:"client_secret"`
	GroupsClaim             string        `json:"groups_claim,omitzero"`
	AllowedAuthorizeOrigins []string      `json:"allowed_authorize_origins,omitzero"`
	AllowedSigningAlgs      []string      `json:"allowed_signing_algs,omitzero" doc:"Allowed OIDC ID token JWS signing algorithms (defaults to RS384, RS512, PS384, PS512, ES384, ES512, RS256; excludes ES256 and EdDSA by default)"`
}

// GitHubOAuthConfig configures GitHub's OAuth endpoints and API.
type GitHubOAuthConfig struct {
	Enabled                 bool          `json:"enabled"`
	AuthURL                 string        `json:"auth_url"`
	TokenURL                string        `json:"token_url"`
	APIBaseURL              string        `json:"api_base_url"`
	ClientID                string        `json:"client_id"`
	ClientSecret            config.Secret `json:"client_secret"`
	AllowedAuthorizeOrigins []string      `json:"allowed_authorize_origins,omitzero"`
}

// AppleOAuthConfig configures Apple Sign-In and the key used for client authentication.
type AppleOAuthConfig struct {
	Enabled                 bool          `json:"enabled"`
	IssuerURL               string        `json:"issuer_url"`
	ClientID                string        `json:"client_id"`
	TeamID                  string        `json:"team_id"`
	KeyID                   string        `json:"key_id"`
	PrivateKeyPEM           config.Secret `json:"private_key_pem"`
	AllowedAuthorizeOrigins []string      `json:"allowed_authorize_origins,omitzero"`
	AllowedSigningAlgs      []string      `json:"allowed_signing_algs,omitzero" doc:"Allowed Apple ID token JWS signing algorithms (defaults to RS384, RS512, PS384, PS512, ES384, ES512, RS256; excludes ES256 and EdDSA by default)"`
}

// StaffRoleConfig defines one optional GitOps-configured additive workforce staff role.
type StaffRoleConfig struct {
	Name        string   `json:"name" doc:"Uppercase role identifier matching ^[A-Z][A-Z0-9_]{1,63}$ (cannot override built-in roles)"`
	Priority    int      `json:"priority" doc:"Precedence when multiple OIDC groups match (higher wins; must be > 0)"`
	Permissions []string `json:"permissions" doc:"Atomic staff:* permissions granted to this custom role (no wildcards)"`
}

// StaffAuthConfig configures authentication on the isolated admin listener.
type StaffAuthConfig struct {
	SessionTTLHours int               `json:"session_ttl_hours"`
	OIDC            StaffOIDCConfig   `json:"oidc,omitzero"`
	BreakGlass      BreakGlassConfig  `json:"break_glass,omitzero"`
	CustomRoles     []StaffRoleConfig `json:"custom_roles,omitzero" doc:"Optional GitOps-defined additive staff roles"`
}

// StaffOIDCConfig configures a generic workforce OIDC identity provider and maps its group claims to staff roles.
type StaffOIDCConfig struct {
	Enabled                 bool              `json:"enabled"`
	IssuerURL               string            `json:"issuer_url"`
	ClientID                string            `json:"client_id"`
	ClientSecret            config.Secret     `json:"client_secret"`
	GroupsClaim             string            `json:"groups_claim,omitzero"`
	AllowedAuthorizeOrigins []string          `json:"allowed_authorize_origins,omitzero"`
	AllowedSigningAlgs      []string          `json:"allowed_signing_algs,omitzero" doc:"Allowed workforce OIDC ID token JWS signing algorithms (defaults to RS384, RS512, PS384, PS512, ES384, ES512, RS256; excludes ES256 and EdDSA by default)"`
	GroupRoleMapping        map[string]string `json:"group_role_mapping"`
}

// BreakGlassConfig configures offline recovery; all account addresses receive use alerts.
type BreakGlassConfig struct {
	Enabled  bool                      `json:"enabled"`
	Accounts []BreakGlassAccountConfig `json:"accounts"`
}

// BreakGlassAccountConfig stores a pre-hashed emergency token and its operator metadata.
type BreakGlassAccountConfig struct {
	Email          string `json:"email"`
	DisplayName    string `json:"display_name"`
	TokenSHA256Hex string `json:"token_sha256_hex"`
}

func defaultCustomerOAuth() CustomerOAuthConfig {
	return CustomerOAuthConfig{
		Google: OIDCProviderConfig{IssuerURL: defaultGoogleIssuerURL},
		GitHub: GitHubOAuthConfig{
			AuthURL: defaultGitHubAuthURL, TokenURL: defaultGitHubTokenURL, APIBaseURL: defaultGitHubAPIBaseURL,
		},
		Apple: AppleOAuthConfig{IssuerURL: oauthprov.AppleIssuer},
	}
}

func (c Config) withFederationDefaults() Config {
	d := DefaultConfig()
	defaultString(&c.PublicBaseURL, d.PublicBaseURL)
	defaultString(&c.AdminBaseURL, d.AdminBaseURL)
	defaultString(&c.FrontendBaseURL, d.FrontendBaseURL)
	defaultString(&c.AdminFrontendBaseURL, d.AdminFrontendBaseURL)
	defaultString(&c.OAuth.Google.IssuerURL, d.OAuth.Google.IssuerURL)
	defaultString(&c.OAuth.Apple.IssuerURL, d.OAuth.Apple.IssuerURL)
	defaultString(&c.OAuth.GitHub.AuthURL, d.OAuth.GitHub.AuthURL)
	defaultString(&c.OAuth.GitHub.TokenURL, d.OAuth.GitHub.TokenURL)
	defaultString(&c.OAuth.GitHub.APIBaseURL, d.OAuth.GitHub.APIBaseURL)
	c.PublicBaseURL = strings.TrimSuffix(c.PublicBaseURL, "/")
	c.AdminBaseURL = strings.TrimSuffix(c.AdminBaseURL, "/")
	c.FrontendBaseURL = strings.TrimSuffix(c.FrontendBaseURL, "/")
	c.AdminFrontendBaseURL = strings.TrimSuffix(c.AdminFrontendBaseURL, "/")
	c.OAuth.GitHub.APIBaseURL = strings.TrimSuffix(c.OAuth.GitHub.APIBaseURL, "/")
	defaultZero(&c.StaffAuth.SessionTTLHours, d.StaffAuth.SessionTTLHours)
	return c
}

func validateAuthURL(name, value string, allowPath, allowPrivateHTTP bool) error {
	if err := httpclient.ValidateExternalURL(value, true); err != nil {
		return fmt.Errorf("iam: invalid %s URL: %w", name, err)
	}
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (!allowPath && u.Path != "" && u.Path != "/") {
		return fmt.Errorf("iam: invalid %s URL", name)
	}
	if u.Scheme == httpkit.SchemeHTTPS {
		return nil
	}
	if u.Scheme == httpkit.SchemeHTTP && (allowPrivateHTTP || httpclient.IsLoopbackHost(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("iam: %s requires HTTPS outside loopback", name)
}

func validateOriginList(name string, origins []string, allowPrivateHTTP bool) error {
	for _, raw := range origins {
		origin := strings.TrimSpace(raw)
		if origin == "" {
			continue
		}
		if err := validateAuthURL(name, origin, false, allowPrivateHTTP); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) validateFederation(opts ValidateOptions) error {
	bases := []struct{ name, value string }{
		{"public_base_url", c.PublicBaseURL},
		{"frontend_base_url", c.FrontendBaseURL},
	}
	if opts.AdminEnabled {
		bases = append(bases,
			struct{ name, value string }{"admin_base_url", c.AdminBaseURL},
			struct{ name, value string }{"admin_frontend_base_url", c.AdminFrontendBaseURL},
		)
	}
	for _, base := range bases {
		if err := validateAuthURL(base.name, base.value, false, opts.AllowPrivateHTTP); err != nil {
			return err
		}
	}
	if err := c.validateOAuthProviders(opts); err != nil {
		return err
	}
	if !opts.AdminEnabled {
		return nil
	}
	if err := c.validateStaffAuth(); err != nil {
		return err
	}
	return c.validateBreakGlass()
}

func (c Config) validateOAuthProviders(opts ValidateOptions) error {
	g, gh, a, co, o := c.OAuth.Google, c.OAuth.GitHub, c.OAuth.Apple, c.OAuth.OIDC, c.StaffAuth.OIDC
	providers := []struct {
		enabled                  bool
		name, endpoint, clientID string
		secret                   config.Secret
		origins, signingAlgs     []string
	}{
		{g.Enabled, "Google issuer", g.IssuerURL, g.ClientID, g.ClientSecret, g.AllowedAuthorizeOrigins, g.AllowedSigningAlgs},
		{gh.Enabled, "GitHub authorization", gh.AuthURL, gh.ClientID, gh.ClientSecret, gh.AllowedAuthorizeOrigins, nil},
		{co.Enabled, "customer OIDC issuer", co.IssuerURL, co.ClientID, co.ClientSecret, co.AllowedAuthorizeOrigins, co.AllowedSigningAlgs},
	}
	if opts.AdminEnabled {
		providers = append(providers, struct {
			enabled                  bool
			name, endpoint, clientID string
			secret                   config.Secret
			origins, signingAlgs     []string
		}{o.Enabled, "staff OIDC issuer", o.IssuerURL, o.ClientID, o.ClientSecret, o.AllowedAuthorizeOrigins, o.AllowedSigningAlgs})
	}
	for _, p := range providers {
		if err := validateSharedSecretProvider(p.enabled, p.name, p.endpoint, p.clientID, p.secret, p.origins, p.signingAlgs, opts.AllowPrivateHTTP); err != nil {
			return err
		}
	}
	if err := validateCustomerOIDCScopes(co); err != nil {
		return err
	}
	if err := validateGitHubEndpoints(gh, opts.AllowPrivateHTTP); err != nil {
		return err
	}
	return validateAppleConfig(a, opts.AllowPrivateHTTP)
}

func validateCustomerOIDCScopes(co CustomerOIDCConfig) error {
	if !co.Enabled || len(co.Scopes) == 0 {
		return nil
	}
	hasOpenID := false
	for _, raw := range co.Scopes {
		s := strings.TrimSpace(raw)
		if s == "" || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
			return errors.New("iam: customer OIDC scopes must be non-empty tokens without whitespace")
		}
		if s == "openid" {
			hasOpenID = true
		}
	}
	if !hasOpenID {
		return errors.New("iam: customer OIDC scopes must include \"openid\"")
	}
	return nil
}

func validateSharedSecretProvider(enabled bool, name, endpoint, clientID string, secret config.Secret, origins, signingAlgs []string, allowPrivateHTTP bool) error {
	if err := oauthprov.ValidateAllowedSigningAlgs(signingAlgs); err != nil {
		return fmt.Errorf("iam: %s allowed_signing_algs: %w", name, err)
	}
	if !enabled {
		return nil
	}
	if err := validateAuthURL(name, endpoint, true, allowPrivateHTTP); err != nil {
		return err
	}
	if strings.TrimSpace(clientID) == "" || secret.IsEmpty() {
		return fmt.Errorf("iam: %s requires a client ID and secret", name)
	}
	return validateOriginList(name+" allowed_authorize_origins", origins, allowPrivateHTTP)
}

func validateGitHubEndpoints(gh GitHubOAuthConfig, allowPrivateHTTP bool) error {
	if !gh.Enabled {
		return nil
	}
	if err := validateAuthURL("GitHub token", gh.TokenURL, true, allowPrivateHTTP); err != nil {
		return err
	}
	return validateAuthURL("GitHub API", gh.APIBaseURL, true, allowPrivateHTTP)
}

func validateAppleConfig(a AppleOAuthConfig, allowPrivateHTTP bool) error {
	if err := oauthprov.ValidateAllowedSigningAlgs(a.AllowedSigningAlgs); err != nil {
		return fmt.Errorf("iam: Apple allowed_signing_algs: %w", err)
	}
	if !a.Enabled {
		return nil
	}
	if err := validateAuthURL("Apple issuer", a.IssuerURL, true, allowPrivateHTTP); err != nil {
		return err
	}
	if strings.TrimSpace(a.ClientID) == "" || strings.TrimSpace(a.TeamID) == "" || strings.TrimSpace(a.KeyID) == "" {
		return errors.New("iam: Apple client_id, team_id and key_id are required")
	}
	if _, err := oauthprov.ParseAppleKey(a.PrivateKeyPEM); err != nil {
		return fmt.Errorf("iam: invalid Apple private key: %w", err)
	}
	return validateOriginList("Apple allowed_authorize_origins", a.AllowedAuthorizeOrigins, allowPrivateHTTP)
}

func (c Config) validateStaffAuth() error {
	if c.StaffAuth.SessionTTLHours < 1 || c.StaffAuth.SessionTTLHours > maxStaffSessionTTLHours {
		return errors.New("iam: invalid staff session_ttl_hours")
	}
	if err := validateStaffCustomRoles(c.StaffAuth.CustomRoles); err != nil {
		return err
	}
	for group, role := range c.StaffAuth.OIDC.GroupRoleMapping {
		if strings.TrimSpace(group) == "" {
			return errors.New("iam: staff OIDC group must not be empty")
		}
		if !public.ValidStaffRole(strings.ToUpper(strings.TrimSpace(role))) {
			return errors.New("iam: invalid staff OIDC role mapping")
		}
	}
	return nil
}

func validateStaffCustomRoles(roles []StaffRoleConfig) error {
	seenRoles := make(map[string]struct{}, len(roles))
	for _, cr := range roles {
		if !public.ValidStaffRole(cr.Name) {
			return fmt.Errorf("iam: invalid custom staff role name %q", cr.Name)
		}
		if _, dup := seenRoles[cr.Name]; dup {
			return fmt.Errorf("iam: duplicate custom staff role %q", cr.Name)
		}
		seenRoles[cr.Name] = struct{}{}
		if cr.Priority <= 0 {
			return fmt.Errorf("iam: custom staff role %q priority must be > 0", cr.Name)
		}
		if len(cr.Permissions) == 0 {
			return fmt.Errorf("iam: custom staff role %q must grant at least one permission", cr.Name)
		}
		seenPerms := make(map[string]struct{}, len(cr.Permissions))
		for _, perm := range cr.Permissions {
			if !isValidCustomStaffPermission(perm) {
				return fmt.Errorf("iam: custom staff role %q has invalid permission %q", cr.Name, perm)
			}
			if _, dup := seenPerms[perm]; dup {
				return fmt.Errorf("iam: custom staff role %q has duplicate permission %q", cr.Name, perm)
			}
			seenPerms[perm] = struct{}{}
		}
	}
	return nil
}

func isValidCustomStaffPermission(perm string) bool {
	if !strings.HasPrefix(perm, authctx.StaffPermissionPrefix) || len(perm) <= len(authctx.StaffPermissionPrefix) {
		return false
	}
	if strings.Contains(perm, "*") {
		return false
	}
	return strings.IndexFunc(perm, unicode.IsSpace) < 0
}

func (c Config) validateBreakGlass() error {
	if !c.StaffAuth.BreakGlass.Enabled {
		return nil
	}
	if len(c.StaffAuth.BreakGlass.Accounts) == 0 {
		return errors.New("iam: break-glass requires accounts")
	}
	seen := make(map[string]bool)
	for _, account := range c.StaffAuth.BreakGlass.Accounts {
		email := strings.ToLower(strings.TrimSpace(account.Email))
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email || seen[email] {
			return errors.New("iam: invalid or duplicate break-glass email")
		}
		seen[email] = true
		digest, err := hex.DecodeString(account.TokenSHA256Hex)
		if err != nil || len(digest) != sha256.Size {
			return errors.New("iam: break-glass token_sha256_hex must be a SHA-256 digest")
		}
	}
	return nil
}
