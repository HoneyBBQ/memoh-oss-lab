// Package authctx provides strongly-typed Customer, Staff, and Machine authentication contexts.
package authctx

import (
	"context"
	"slices"
	"strings"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

// Supported principal planes for physical authentication boundary separation.
const (
	// PlaneAnonymous indicates an unauthenticated caller.
	PlaneAnonymous Plane = "anonymous"
	// PlaneCustomer indicates an authenticated customer browser session.
	PlaneCustomer Plane = "customer"
	// PlaneStaff indicates an authenticated platform staff session on the admin plane.
	PlaneStaff Plane = "staff"
	// PlaneMachine indicates a machine credential (PAT or team API key).
	PlaneMachine Plane = "machine"
)

// Supported credential kinds across Customer, Machine, and Staff planes.
const (
	// CredentialSession identifies a customer browser session cookie.
	CredentialSession CredentialKind = "session"
	// CredentialPAT identifies a personal access token.
	CredentialPAT CredentialKind = "pat"
	// CredentialTeamAPIKey identifies a team-scoped API key.
	CredentialTeamAPIKey CredentialKind = "team_api_key" // #nosec G101 -- public credential-kind discriminator, not secret material.
	// CredentialStaffSession identifies an admin-plane staff session.
	CredentialStaffSession CredentialKind = "staff_session"
)

// Canonical route permissions, prefixes, and error codes enforced across auth boundaries.
const (
	// Public explicitly marks a non-RPC HTTP route as unauthenticated.
	Public Permission = "public"
	// SelfRead is the account-level read permission granted to customer sessions and scoped PATs.
	SelfRead Permission = "iam:self:read"
	// StaffReadOnly is the baseline read-only staff permission on the isolated admin plane.
	StaffReadOnly Permission = "staff:read"
	// StaffWrite is the write-level staff permission on the isolated admin plane.
	StaffWrite Permission = "staff:write"
	// StaffPermissionPrefix is the canonical permission prefix for staff-plane routes.
	StaffPermissionPrefix = "staff:"

	// TeamStatusSuspended is the canonical lifecycle status for a suspended team.
	TeamStatusSuspended = "SUSPENDED"

	// CodeUnauthenticated is returned when no valid authentication credential is present.
	CodeUnauthenticated = "auth.unauthenticated"
	// CodeWrongPlane is returned when the authenticated principal plane cannot access the target route.
	CodeWrongPlane = "auth.wrong_plane"
	// CodeTeamRequired is returned when a tenant-scoped route lacks an active team context.
	CodeTeamRequired = "auth.team_required"
	// CodeMissingRoutePermission is returned when a route lacks explicit authorization metadata.
	CodeMissingRoutePermission = "auth.missing_route_permission"
	// CodeCustomerOnly is returned when a customer browser session is required.
	CodeCustomerOnly = "auth.customer_only"
	// CodeForbidden is returned when the authenticated principal lacks the required permission.
	CodeForbidden = "auth.forbidden"
	// CodeStaffOnly is returned when an operation requires a staff principal.
	CodeStaffOnly = "auth.staff_only"
	// CodeStaffRequired is returned when an admin service operation requires staff authorization.
	CodeStaffRequired = "auth.staff_required"
	// CodeTeamSuspended is returned when a team is suspended and the route is not on the lifeline allowlist.
	CodeTeamSuspended = "auth.team_suspended"
	// CodeInvalidToken is returned when a presented session, PAT, or API key token is malformed or revoked.
	CodeInvalidToken = "auth.invalid_token" //nolint:gosec // Public error code identifier, not a credential.
	// CodeInvalidTeamHeader is returned when the team selection header cannot be parsed or is unauthorized.
	CodeInvalidTeamHeader = "auth.invalid_team_header"
	// CodeInvalidInternalToken is returned when an internal service-to-service token fails verification.
	CodeInvalidInternalToken = "auth.invalid_internal_token" //nolint:gosec // Public error code identifier, not a credential.
	// CodeInternalOnly is returned when an internal RPC procedure is invoked outside the internal plane.
	CodeInternalOnly = "auth.internal_only"

	fieldRequiredPermission = "required_permission"
)

// Plane separates Customer, Staff, and Machine principals physically.
type Plane string

// CredentialKind identifies the credential mechanism that produced an AuthContext.
type CredentialKind string

// Permission is a compile-time typed route capability requirement.
type Permission string

// AuthContext carries verified principal and team scope for the lifetime of a request.
type AuthContext struct {
	// Plane identifies the physical authentication plane of the principal.
	Plane Plane
	// CredentialKind identifies the credential mechanism that authenticated the request.
	CredentialKind CredentialKind
	// CredentialID identifies the underlying session, PAT, or API key record when applicable.
	CredentialID string
	// ActorID is the authenticated user or staff actor UUID.
	ActorID uuid.UUID
	// TeamID is the active tenant team UUID when scoped to a team.
	TeamID uuid.UUID
	// TeamStatus is the lifecycle status of the active team (e.g. ACTIVE or SUSPENDED).
	TeamStatus string
	// SessionID is the active session identifier when authenticated via a session.
	SessionID string
	// StaffRole holds the staff operator role on the admin plane.
	StaffRole string
	// Permissions holds the granted permissions for the active principal and scope.
	Permissions []Permission
}

type ctxKey struct{}

// WithContext attaches an AuthContext to ctx.
func WithContext(ctx context.Context, ac AuthContext) context.Context {
	return context.WithValue(ctx, ctxKey{}, ac)
}

// FromContext retrieves the AuthContext from ctx, returning false if unauthenticated.
func FromContext(ctx context.Context) (AuthContext, bool) {
	ac, ok := ctx.Value(ctxKey{}).(AuthContext)
	if !ok || ac.Plane == "" || ac.Plane == PlaneAnonymous {
		return AuthContext{Plane: PlaneAnonymous}, false
	}
	return ac, true
}

// IsMachinePlane reports whether p represents a non-interactive machine credential plane.
func IsMachinePlane(p Plane) bool {
	return p == PlaneMachine
}

// RequireTeam enforces a verified Customer or Machine principal bound to a non-nil TeamID.
func RequireTeam(ctx context.Context) (AuthContext, error) {
	ac, ok := FromContext(ctx)
	if !ok {
		return AuthContext{}, apperr.New(apperr.KindUnauthenticated, CodeUnauthenticated, "authentication required")
	}
	if ac.Plane != PlaneCustomer && !IsMachinePlane(ac.Plane) {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, CodeWrongPlane, "principal plane not allowed on tenant endpoint")
	}
	if ac.TeamID == uuid.Nil() {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, CodeTeamRequired, "active team context required")
	}
	return ac, nil
}

// RequireStaff enforces an authenticated PlaneStaff principal with a non-nil ActorID.
func RequireStaff(ctx context.Context) (AuthContext, error) {
	ac, ok := FromContext(ctx)
	if !ok {
		return AuthContext{}, apperr.New(apperr.KindUnauthenticated, CodeUnauthenticated, "authentication required")
	}
	if ac.Plane != PlaneStaff || ac.ActorID == uuid.Nil() {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, CodeStaffRequired, "staff principal is required")
	}
	return ac, nil
}

// AuthorizeStaff enforces an authenticated PlaneStaff principal and, when required is non-empty,
// uniformly checks that required is a valid staff:* permission present in ac.Permissions.
func AuthorizeStaff(ctx context.Context, required Permission) error {
	ac, ok := FromContext(ctx)
	if !ok {
		return apperr.New(apperr.KindUnauthenticated, CodeUnauthenticated, "authentication required")
	}
	if ac.Plane != PlaneStaff {
		return apperr.New(apperr.KindPermissionDenied, CodeStaffOnly, "staff identity required")
	}
	if required == "" {
		return nil
	}
	if !hasStaffPermissionPrefix(required) || !slices.Contains(ac.Permissions, required) {
		return apperr.New(apperr.KindPermissionDenied, CodeForbidden, "insufficient staff permissions").
			WithField(fieldRequiredPermission, string(required))
	}
	return nil
}

// AuthorizeAccount enforces an authenticated customer-plane principal without requiring a TeamID.
// When allowMachine is false, only interactive PlaneCustomer sessions are permitted.
// When required is non-empty, ac.Permissions must contain required uniformly across all planes.
func AuthorizeAccount(ctx context.Context, allowMachine bool, required Permission) error {
	ac, err := requireCustomerOrMachine(ctx, allowMachine, "principal plane not allowed on customer endpoint")
	if err != nil {
		return err
	}
	if required == "" {
		return nil
	}
	if !slices.Contains(ac.Permissions, required) {
		return apperr.New(apperr.KindPermissionDenied, CodeForbidden, "insufficient permissions").
			WithField(fieldRequiredPermission, string(required))
	}
	return nil
}

// AuthorizeTeam enforces an authenticated customer-plane principal bound to a non-nil TeamID
// and uniformly checks that ac.Permissions contains required (reporting CodeTeamSuspended when
// a suspended team lacks the non-lifeline permission).
func AuthorizeTeam(ctx context.Context, allowMachine bool, required Permission) error {
	if required == "" {
		return apperr.New(apperr.KindInternal, CodeMissingRoutePermission, "route registered without explicit permission")
	}
	ac, err := requireCustomerOrMachine(ctx, allowMachine, "principal plane not allowed on tenant endpoint")
	if err != nil {
		return err
	}
	if ac.TeamID == uuid.Nil() {
		return apperr.New(apperr.KindPermissionDenied, CodeTeamRequired, "active team context required")
	}
	if !slices.Contains(ac.Permissions, required) {
		if ac.TeamStatus == TeamStatusSuspended {
			return apperr.New(apperr.KindPermissionDenied, CodeTeamSuspended, "team is suspended").
				WithField(fieldRequiredPermission, string(required))
		}
		return apperr.New(apperr.KindPermissionDenied, CodeForbidden, "insufficient team permissions").
			WithField(fieldRequiredPermission, string(required))
	}
	return nil
}

// Authorize enforces single-permission complete mediation with zero magic bypasses:
// staff:* permissions route uniformly through AuthorizeStaff, and all other non-empty
// permissions route through AuthorizeTeam.
func Authorize(ctx context.Context, required Permission) error {
	if required == "" {
		return apperr.New(apperr.KindInternal, CodeMissingRoutePermission, "route registered without explicit permission")
	}
	if strings.HasPrefix(string(required), StaffPermissionPrefix) {
		return AuthorizeStaff(ctx, required)
	}
	return AuthorizeTeam(ctx, true, required)
}

func requireCustomerOrMachine(ctx context.Context, allowMachine bool, wrongPlaneMsg string) (AuthContext, error) {
	ac, ok := FromContext(ctx)
	if !ok {
		return AuthContext{}, apperr.New(apperr.KindUnauthenticated, CodeUnauthenticated, "authentication required")
	}
	if ac.Plane != PlaneCustomer && !IsMachinePlane(ac.Plane) {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, CodeWrongPlane, wrongPlaneMsg)
	}
	if !allowMachine && IsMachinePlane(ac.Plane) {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, CodeCustomerOnly, "customer session required")
	}
	return ac, nil
}

func hasStaffPermissionPrefix(perm Permission) bool {
	return strings.HasPrefix(string(perm), StaffPermissionPrefix) && len(perm) > len(StaffPermissionPrefix)
}
