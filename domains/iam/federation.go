package iam

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/oauth2"

	"github.com/felinics/memoh/v2/domains/iam/internal/oauthprov"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/federation"
	"github.com/felinics/memoh/v2/domains/iam/internal/service/shared"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

const (
	oauthCallbackSuffix = "/callback"
	providerGoogle      = "google"
	providerGitHub      = "github"
	providerApple       = "apple"
	providerOIDC        = "oidc"
)

func buildFederationWiring(
	cfg Config,
	extraProviders []iamspi.IdentityProvider,
	mp metric.MeterProvider,
	tp trace.TracerProvider,
	logger *slog.Logger,
	nowFn func() time.Time,
) (*iamspi.IdentityProviderRegistry, shared.FederationSettings, transport.Options) {
	reg, err := iamspi.NewIdentityProviderRegistry()
	if err != nil {
		panic(fmt.Sprintf("iam: init identity provider registry: %v", err))
	}
	common := oauthprov.CommonOptions{
		HTTP: cfg.OutboundHTTP, MeterProvider: mp, TracerProvider: tp, Logger: logger, Now: nowFn,
	}
	registerBuiltInProviders(reg, cfg, common)
	registerExtensionProviders(reg, extraProviders)

	breakGlassEnabled, breakGlassAccounts := parseBreakGlassAccounts(cfg.StaffAuth.BreakGlass)
	fedSettings := shared.FederationSettings{
		StaffSessionTTL:    time.Duration(cfg.StaffAuth.SessionTTLHours) * time.Hour,
		StaffGroupRoles:    maps.Clone(cfg.StaffAuth.OIDC.GroupRoleMapping),
		BreakGlassEnabled:  breakGlassEnabled,
		BreakGlassAccounts: breakGlassAccounts,
		StateTTL:           time.Duration(cfg.OAuthStateTTLMinutes) * time.Minute,
		DefaultClientName:  cfg.DefaultCLIClientName,
		DeviceLifetime:     time.Duration(cfg.DeviceCodeTTLMinutes) * time.Minute,
		DevicePollInterval: cfg.DevicePollIntervalSeconds,
	}
	transportOpts := transport.Options{
		SessionCookieName:        cfg.SessionCookieName,
		MFATicketTTL:             time.Duration(cfg.FactorChallengeTTLMinutes) * time.Minute,
		FrontendBaseURL:          cfg.FrontendBaseURL,
		AdminFrontendBaseURL:     cfg.AdminFrontendBaseURL,
		CustomerAuthorizeOrigins: reg.AllowedAuthorizeOrigins(iamspi.IdentityPlaneCustomer),
		StaffAuthorizeOrigins:    reg.AllowedAuthorizeOrigins(iamspi.IdentityPlaneStaff),
		LoginPath:                cfg.Routes.LoginPath,
		MFAPath:                  cfg.Routes.MFAPath,
		WaitlistPath:             cfg.Routes.WaitlistPath,
		DeviceVerifyPath:         cfg.Routes.DeviceVerifyPath,
		EmailChangeCancelPath:    cfg.Routes.EmailChangeCancelPath,
		EmailChangeResultPath:    cfg.Routes.EmailChangeResultPath,
	}
	return reg, fedSettings, transportOpts
}

func registerBuiltInProviders(reg *iamspi.IdentityProviderRegistry, cfg Config, common oauthprov.CommonOptions) {
	register := func(p iamspi.IdentityProvider) {
		if err := reg.Register(p); err != nil {
			panic(fmt.Sprintf("iam: register built-in identity provider %q: %v", p.Name(), err))
		}
	}
	if g := cfg.OAuth.Google; g.Enabled {
		register(oauthprov.NewOIDC(oauthprov.OIDCConfig{
			Name: providerGoogle, Plane: iamspi.IdentityPlaneCustomer, Issuer: g.IssuerURL,
			ClientID: g.ClientID, ClientSecret: g.ClientSecret,
			RedirectURL: cfg.PublicBaseURL + transport.CustomerOAuthPath + "/" + providerGoogle + oauthCallbackSuffix,
			GroupsClaim: g.GroupsClaim, AuthoritativeEmail: true, AllowsAutoLink: true,
			AllowedAuthorizeOrigins: g.AllowedAuthorizeOrigins, AllowedSigningAlgs: g.AllowedSigningAlgs,
			CommonOptions: common,
		}))
	}
	if gh := cfg.OAuth.GitHub; gh.Enabled {
		register(oauthprov.NewGitHub(oauthprov.GitHubConfig{
			ClientID: gh.ClientID, ClientSecret: gh.ClientSecret,
			RedirectURL: cfg.PublicBaseURL + transport.CustomerOAuthPath + "/" + providerGitHub + oauthCallbackSuffix,
			Endpoint:    oauth2.Endpoint{AuthURL: gh.AuthURL, TokenURL: gh.TokenURL}, APIBaseURL: gh.APIBaseURL,
			AllowedAuthorizeOrigins: gh.AllowedAuthorizeOrigins, CommonOptions: common,
		}))
	}
	if a := cfg.OAuth.Apple; a.Enabled {
		key, err := oauthprov.ParseAppleKey(a.PrivateKeyPEM)
		if err != nil {
			panic(fmt.Sprintf("iam: invalid Apple private key: %v", err))
		}
		register(oauthprov.NewApple(oauthprov.AppleConfig{
			Issuer: a.IssuerURL, ClientID: a.ClientID,
			RedirectURL: cfg.PublicBaseURL + transport.CustomerOAuthPath + "/" + providerApple + oauthCallbackSuffix,
			TeamID:      a.TeamID, KeyID: a.KeyID, PrivateKey: key,
			AllowedAuthorizeOrigins: a.AllowedAuthorizeOrigins, AllowedSigningAlgs: a.AllowedSigningAlgs,
			CommonOptions: common,
		}))
	}
	if co := cfg.OAuth.OIDC; co.Enabled {
		register(oauthprov.NewOIDC(oauthprov.OIDCConfig{
			Name: providerOIDC, Plane: iamspi.IdentityPlaneCustomer, Issuer: co.IssuerURL,
			ClientID: co.ClientID, ClientSecret: co.ClientSecret,
			RedirectURL: cfg.PublicBaseURL + transport.CustomerOAuthPath + "/" + providerOIDC + oauthCallbackSuffix,
			Scopes:      co.Scopes, AuthoritativeEmail: true, AllowsAutoLink: true,
			AllowedAuthorizeOrigins: co.AllowedAuthorizeOrigins, AllowedSigningAlgs: co.AllowedSigningAlgs,
			CommonOptions: common,
		}))
	}
	if o := cfg.StaffAuth.OIDC; o.Enabled {
		register(oauthprov.NewOIDC(oauthprov.OIDCConfig{
			Name: federation.StaffOIDCProviderName, Plane: iamspi.IdentityPlaneStaff, Issuer: o.IssuerURL,
			ClientID: o.ClientID, ClientSecret: o.ClientSecret,
			RedirectURL: cfg.AdminBaseURL + transport.StaffOIDCPath + oauthCallbackSuffix,
			Scopes:      []string{"openid", "email", "profile", "groups"}, GroupsClaim: o.GroupsClaim,
			AuthoritativeEmail: true, AllowsAutoLink: false,
			AllowedAuthorizeOrigins: o.AllowedAuthorizeOrigins, AllowedSigningAlgs: o.AllowedSigningAlgs,
			CommonOptions: common,
		}))
	}
}

func registerExtensionProviders(reg *iamspi.IdentityProviderRegistry, extra []iamspi.IdentityProvider) {
	for _, extProvider := range extra {
		if extProvider == nil {
			continue
		}
		if err := reg.Register(extProvider); err != nil {
			panic(fmt.Sprintf("iam: register extension identity provider %q: %v", extProvider.Name(), err))
		}
	}
}

func parseBreakGlassAccounts(cfg BreakGlassConfig) (bool, []ports.BreakGlassAccount) {
	if !cfg.Enabled {
		return false, nil
	}
	if len(cfg.Accounts) == 0 {
		panic("iam: break-glass enabled without accounts")
	}
	accounts := make([]ports.BreakGlassAccount, 0, len(cfg.Accounts))
	for i, account := range cfg.Accounts {
		digest, err := hex.DecodeString(account.TokenSHA256Hex)
		if err != nil || len(digest) != sha256.Size {
			panic(fmt.Sprintf("iam: invalid break-glass account[%d] token_sha256_hex: must be a 64-char hex SHA-256 digest", i))
		}
		accounts = append(accounts, ports.BreakGlassAccount{
			Email:       strings.ToLower(strings.TrimSpace(account.Email)),
			DisplayName: strings.TrimSpace(account.DisplayName),
			TokenDigest: [sha256.Size]byte(digest),
		})
	}
	return true, accounts
}

// ValidateStaffAuthConfig enforces GitOps staff_auth.custom_roles and group_role_mapping guardrails
// against built-in/extension staff roles and known atomic staff:* permissions, then atomically registers
// valid custom roles into IAM's live StaffRoleRegistry. Bootstrap callers must fail fast if this returns an error.
func (m *Module) ValidateStaffAuthConfig(knownStaffPerms []authctx.Permission) error {
	if m == nil || m.policy == nil || m.policy.StaffRoles == nil {
		return errors.New("iam: module staff role registry is not initialized")
	}
	m.staffAuthMu.Lock()
	defer m.staffAuthMu.Unlock()

	if err := validateStaffCustomRoles(m.staffAuth.CustomRoles); err != nil {
		return err
	}
	allowed := m.allowedStaffPermissions(knownStaffPerms)
	specs, customNames, err := m.validateCustomStaffRoles(allowed)
	if err != nil {
		return err
	}
	if err := m.validateStaffOIDCGroupMappings(customNames); err != nil {
		return err
	}
	if !m.customRolesApplied {
		for _, spec := range specs {
			if regErr := m.policy.StaffRoles.Register(spec); regErr != nil {
				return fmt.Errorf("iam: register custom staff role %q: %w", spec.Name, regErr)
			}
		}
		m.customRolesApplied = true
	}
	return nil
}

func (m *Module) allowedStaffPermissions(knownStaffPerms []authctx.Permission) map[authctx.Permission]struct{} {
	allowed := make(map[authctx.Permission]struct{}, len(knownStaffPerms)+4)
	for _, spec := range m.policy.StaffRoles.List() {
		if _, isBase := m.baseStaffRoles[spec.Name]; !isBase {
			continue
		}
		for _, perm := range spec.Permissions {
			if perm != "" {
				allowed[perm] = struct{}{}
			}
		}
	}
	for _, perm := range knownStaffPerms {
		trimmed := authctx.Permission(strings.TrimSpace(string(perm)))
		if isValidCustomStaffPermission(string(trimmed)) {
			allowed[trimmed] = struct{}{}
		}
	}
	return allowed
}

func (m *Module) validateCustomStaffRoles(allowed map[authctx.Permission]struct{}) ([]iamspi.StaffRoleSpec, map[public.StaffRole]struct{}, error) {
	specs := make([]iamspi.StaffRoleSpec, 0, len(m.staffAuth.CustomRoles))
	customNames := make(map[public.StaffRole]struct{}, len(m.staffAuth.CustomRoles))
	for _, cr := range m.staffAuth.CustomRoles {
		name := cr.Name
		if _, isBase := m.baseStaffRoles[name]; isBase {
			return nil, nil, fmt.Errorf("iam: staff_auth.custom_roles[%q] cannot override built-in or extension staff role", name)
		}
		perms := make([]authctx.Permission, 0, len(cr.Permissions))
		for _, rawPerm := range cr.Permissions {
			perm := authctx.Permission(rawPerm)
			if _, ok := allowed[perm]; !ok {
				return nil, nil, fmt.Errorf("iam: staff_auth.custom_roles[%q] references unknown staff permission %q", name, perm)
			}
			perms = append(perms, perm)
		}
		customNames[name] = struct{}{}
		specs = append(specs, iamspi.StaffRoleSpec{
			Name:        name,
			Priority:    cr.Priority,
			Permissions: perms,
		})
	}
	return specs, customNames, nil
}

func (m *Module) validateStaffOIDCGroupMappings(customNames map[public.StaffRole]struct{}) error {
	if !m.staffAuth.OIDC.Enabled {
		return nil
	}
	for group, rawRole := range m.staffAuth.OIDC.GroupRoleMapping {
		role := strings.ToUpper(strings.TrimSpace(rawRole))
		_, inBase := m.baseStaffRoles[role]
		_, inCustom := customNames[role]
		if !inBase && !inCustom {
			return fmt.Errorf("iam: staff_auth.oidc.group_role_mapping[%q] references unregistered staff role %q", group, role)
		}
	}
	return nil
}

func cloneStaffAuthConfig(cfg StaffAuthConfig) StaffAuthConfig {
	out := cfg
	out.OIDC.GroupRoleMapping = maps.Clone(cfg.OIDC.GroupRoleMapping)
	out.OIDC.AllowedAuthorizeOrigins = slices.Clone(cfg.OIDC.AllowedAuthorizeOrigins)
	out.OIDC.AllowedSigningAlgs = slices.Clone(cfg.OIDC.AllowedSigningAlgs)
	out.BreakGlass.Accounts = slices.Clone(cfg.BreakGlass.Accounts)
	if len(cfg.CustomRoles) > 0 {
		out.CustomRoles = make([]StaffRoleConfig, len(cfg.CustomRoles))
		for i, cr := range cfg.CustomRoles {
			out.CustomRoles[i] = StaffRoleConfig{
				Name:        cr.Name,
				Priority:    cr.Priority,
				Permissions: slices.Clone(cr.Permissions),
			}
		}
	}
	return out
}

func snapshotStaffRoleNames(reg *iamspi.StaffRoleRegistry) map[public.StaffRole]struct{} {
	if reg == nil {
		return map[public.StaffRole]struct{}{}
	}
	list := reg.List()
	names := make(map[public.StaffRole]struct{}, len(list))
	for _, spec := range list {
		names[spec.Name] = struct{}{}
	}
	return names
}
