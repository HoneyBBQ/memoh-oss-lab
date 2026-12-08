package spi

import "github.com/felinics/memoh/v2/kernel/authctx"

// Extension aggregates optional service-provider hooks injected into the IAM module
// by a composition root or external edition.
type Extension struct {
	// TeamMiddlewares supplies same-transaction read-only admission guards for team lifecycle mutations.
	TeamMiddlewares TeamAdmissionMiddlewares
	// IdentityProviders registers additional or custom external OAuth/OIDC identity providers.
	IdentityProviders []IdentityProvider
	// PermissionContributors contributes additional team, staff, account, role, and lifeline RBAC rules.
	PermissionContributors []PermissionContributor
	// Mailer optionally supplies an outbound transactional email adapter for OTP, email-change,
	// security alerts, break-glass alerts, and team invitations.
	Mailer OutboundMailer
	// StaffAuditor optionally overrides the default stateless admin auditor with durable audit persistence.
	StaffAuditor authctx.AdminAuditor
}

// MergeExtensions combines multiple IAM extensions in order.
// Middleware lists, identity providers, and permission contributors are concatenated (skipping nil entries),
// while the last non-nil Mailer and StaffAuditor win.
func MergeExtensions(exts ...Extension) Extension {
	var out Extension
	for _, ext := range exts {
		out.TeamMiddlewares = MergeTeamAdmissionMiddlewares(out.TeamMiddlewares, ext.TeamMiddlewares)
		for _, p := range ext.IdentityProviders {
			if p != nil {
				out.IdentityProviders = append(out.IdentityProviders, p)
			}
		}
		for _, c := range ext.PermissionContributors {
			if c != nil {
				out.PermissionContributors = append(out.PermissionContributors, c)
			}
		}
		if ext.Mailer != nil {
			out.Mailer = ext.Mailer
		}
		if ext.StaffAuditor != nil {
			out.StaffAuditor = ext.StaffAuditor
		}
	}
	return out
}
