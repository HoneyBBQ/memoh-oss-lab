package public

import (
	"context"
	"regexp"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/authctx"
)

// Stable federation, workforce and device authorization error codes.
const (
	// CodeOAuthUnavailable indicates the configured OAuth provider cannot be reached or is disabled.
	CodeOAuthUnavailable = "iam.oauth_unavailable"
	// CodeOAuthInvalidState indicates the OAuth state or browser binding validation failed.
	CodeOAuthInvalidState = "iam.oauth_invalid_state"
	// CodeOAuthInvalidIdentity indicates the external provider returned an unusable identity claim.
	CodeOAuthInvalidIdentity = "iam.oauth_invalid_identity"
	// CodeOAuthEmailUnverified indicates the provider did not assert a verified email address.
	CodeOAuthEmailUnverified = "iam.oauth_email_unverified"
	// CodeOAuthAlreadyLinked indicates the external identity is already bound to an account.
	CodeOAuthAlreadyLinked = "iam.oauth_already_linked"
	// CodeOAuthLinkRequired indicates first-time social login requires linking to an existing user.
	CodeOAuthLinkRequired = "iam.oauth_link_required"
	// CodeOAuthIdentityNotFound indicates the specified linked OAuth identity does not exist.
	CodeOAuthIdentityNotFound = "iam.oauth_identity_not_found"
	// CodeStaffUnmappedGroup indicates OIDC claims contained no mapped Memoh staff role group.
	CodeStaffUnmappedGroup = "iam.staff_unmapped_group"
	// CodeStaffInactive indicates the matched workforce account is disabled.
	CodeStaffInactive = "iam.staff_inactive"
	// CodeStaffIdentityConflict indicates a mismatched subject/email mapping on workforce login.
	CodeStaffIdentityConflict = "iam.staff_identity_conflict"
	// CodeInvalidStaffSession indicates the staff session credential is invalid or expired.
	CodeInvalidStaffSession = "iam.invalid_staff_token"
	// CodeBreakGlassUnavailable indicates offline break-glass admin login is disabled.
	CodeBreakGlassUnavailable = "iam.break_glass_unavailable"
	// CodeBreakGlassInvalid indicates the submitted break-glass token or identity failed verification.
	CodeBreakGlassInvalid = "iam.break_glass_invalid"
	// CodeDeviceCodeConflict indicates conflicting device authorization code state.
	CodeDeviceCodeConflict = "iam.device_code_conflict"
	// CodeDeviceExpiredToken indicates the CLI device authorization code has expired.
	CodeDeviceExpiredToken = "iam.device_expired_token" //nolint:gosec // Error code identifier, not a credential.
	// CodeDeviceSlowDown instructs a polling CLI client to increase its polling interval.
	CodeDeviceSlowDown = "iam.device_slow_down"
	// CodeDeviceAuthorizationPending indicates the user has not yet completed device approval.
	CodeDeviceAuthorizationPending = "iam.device_authorization_pending"
	// CodeDeviceAccessDenied indicates the user explicitly denied the device authorization request.
	CodeDeviceAccessDenied = "iam.device_access_denied"
	// CodeDeviceAlreadyConsumed indicates the device code was already exchanged for a credential.
	CodeDeviceAlreadyConsumed = "iam.device_already_consumed"
	// CodeDeviceNotPending indicates the device grant is no longer awaiting approval.
	CodeDeviceNotPending = "iam.device_not_pending"

	// Built-in neutral OSS workforce roles assigned independently of customer team roles.

	// StaffReadOnly grants read-only access across internal staff consoles.
	StaffReadOnly = "READONLY"
	// StaffOps grants infrastructure and operations actions on the staff plane.
	StaffOps = "OPS"
	// StaffSuperadmin grants full staff administrative capabilities.
	StaffSuperadmin = "SUPERADMIN"

	// Workforce account lifecycle statuses.

	// StaffStatusActive indicates an active workforce staff account eligible to sign in.
	StaffStatusActive = "ACTIVE"
	// StaffStatusDisabled indicates a disabled workforce staff account blocked from signing in.
	StaffStatusDisabled = "DISABLED"

	// StaffCookieName is the HTTPS workforce session cookie, distinct from all customer cookies.
	StaffCookieName = "__Host-memoh_admin_sid"
	// LocalStaffCookieName is used only on plain HTTP loopback.
	LocalStaffCookieName = "memoh_admin_sid"
)

var staffRolePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// OAuthIdentity is the customer-visible metadata for a linked provider.
type OAuthIdentity struct {
	// ID uniquely identifies the linked external identity record.
	ID uuid.UUID
	// Provider names the external OAuth provider (for example google or github).
	Provider string
	// ProviderEmail is the verified email returned by the external provider.
	ProviderEmail string
	// CreatedAt records when the identity was linked in UTC.
	CreatedAt time.Time
	// LastUsedAt records when this identity was last used to sign in.
	LastUsedAt *time.Time
}

// OAuthStart carries the provider redirect and separate browser binding value.
type OAuthStart struct {
	// AuthorizeURL is the provider authorization endpoint URL with state and PKCE parameters.
	AuthorizeURL string
	// BrowserBinding is the high-entropy cookie value binding the callback to the initiating browser.
	BrowserBinding string
}

// OAuthCallbackInput carries the response and binding needed to complete a ceremony.
type OAuthCallbackInput struct {
	// Provider names the external OAuth provider handling the callback.
	Provider string
	// State is the opaque state token returned by the provider.
	State string
	// Code is the OAuth authorization code returned by the provider.
	Code string
	// BrowserBinding is the ceremony cookie value read from the browser request.
	BrowserBinding string
	// DisplayName overrides the profile display name when creating a new user.
	DisplayName string
	// LoginClient captures client IP and User-Agent metadata.
	LoginClient
}

// OAuthLogin distinguishes link completion from login and admission outcomes.
type OAuthLogin struct {
	// LoginResult holds the authenticated session result when sign-in completed.
	LoginResult
	// ReturnTo holds the validated post-callback redirect path.
	ReturnTo string
	// Linked reports whether an external identity was newly attached to an existing account.
	Linked bool
	// LinkRequired reports whether login stopped pending explicit account linking.
	LinkRequired bool
}

// StaffRole identifies a workforce role assigned on the isolated admin plane.
type StaffRole = string

// StaffSessionResolver accepts only credentials issued for the isolated staff plane.
type StaffSessionResolver interface {
	// ResolveStaffSession validates a raw staff session token and returns its staff AuthContext.
	ResolveStaffSession(ctx context.Context, token string) (authctx.AuthContext, error)
}

// StaffUser is workforce profile metadata, with no associated customer identity.
type StaffUser struct {
	// ID uniquely identifies the staff principal.
	ID uuid.UUID
	// Email is the staff corporate email address.
	Email string
	// DisplayName is the staff member display name.
	DisplayName string
	// Role is the resolved workforce StaffRole.
	Role string
	// Status records whether the staff account is active or disabled.
	Status string
	// IsBreakGlass reports whether the identity was created for emergency offline access.
	IsBreakGlass bool
	// CreatedAt records when the staff identity was first provisioned in UTC.
	CreatedAt time.Time
	// UpdatedAt records when the staff identity was last updated in UTC.
	UpdatedAt time.Time
}

// StaffLogin contains staff metadata and the one-time session token for the cookie.
type StaffLogin struct {
	// Staff holds the authenticated workforce user profile.
	Staff StaffUser
	// Token is the plaintext staff session secret returned once for cookie issuance.
	Token string
	// ExpiresAt records when the staff session expires in UTC.
	ExpiresAt time.Time
}

// BreakGlassInput authenticates one configured offline emergency account.
type BreakGlassInput struct {
	// Email identifies the break-glass staff account.
	Email string
	// EmergencyToken is the offline shared emergency token.
	EmergencyToken string
	// Reason records the mandatory justification for invoking emergency access.
	Reason string
	// LoginClient captures client IP and User-Agent metadata.
	LoginClient
}

// DeviceStartInput requests a new CLI device grant with explicit or default scopes.
type DeviceStartInput struct {
	// ClientName is the human-readable CLI/client label shown during user approval.
	ClientName string
	// ClientIP is the sanitized caller IP initiating the device flow.
	ClientIP string
	// Scopes lists the permission strings requested for the issued token.
	Scopes []string
	// ScopedTeamID optionally pins the resulting credential to a single team.
	ScopedTeamID *TeamID
}

// DeviceStart contains the two one-time codes and device polling parameters.
type DeviceStart struct {
	// DeviceCode is the high-entropy code polled by the CLI client.
	DeviceCode string
	// UserCode is the short confirmation code entered by the user in the browser.
	UserCode string
	// ExpiresIn specifies how many seconds remain before the device grant expires.
	ExpiresIn int32
	// Interval specifies the minimum polling interval in seconds.
	Interval int32
}

// DeviceDetails is the grant metadata displayed to the approving customer.
type DeviceDetails struct {
	// ClientName is the requesting CLI/client name shown on the approval screen.
	ClientName string
	// RequestedScopes lists the permissions requested by the device grant.
	RequestedScopes []string
	// ScopedTeamID optionally identifies the pre-selected target team.
	ScopedTeamID *TeamID
	// ExpiresAt records when the device authorization code expires in UTC.
	ExpiresAt time.Time
}

// ValidStaffRole reports whether role matches the open-set uppercase staff role format.
// Runtime role allowlists and permission bindings are enforced by iam/spi.StaffRoleRegistry.
func ValidStaffRole(role string) bool {
	return staffRolePattern.MatchString(role)
}

// StaffPermissions returns the built-in OSS staff-plane permissions for neutral OSS staff roles.
// Custom staff roles registered through iam/spi receive their permissions from the runtime StaffRoleRegistry.
func StaffPermissions(role string) []authctx.Permission {
	switch role {
	case StaffReadOnly:
		return []authctx.Permission{authctx.StaffReadOnly}
	case StaffOps:
		return []authctx.Permission{authctx.StaffReadOnly, PermStaffWrite}
	case StaffSuperadmin:
		return []authctx.Permission{authctx.StaffReadOnly, PermStaffWrite, PermStaffGovernanceWrite}
	default:
		return nil
	}
}
