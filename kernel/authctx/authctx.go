// Package authctx provides strongly-typed Customer, Staff, and Machine authentication contexts.
package authctx

import (
	"context"
	"slices"
	"uuid"

	"github.com/felinics/memoh/v2/kernel/apperr"
)

// Plane separates Customer, Staff, and Machine principals physically.
type Plane string

// Supported principal planes for physical authentication boundary separation.
const (
	PlaneAnonymous Plane = "anonymous"
	PlaneCustomer  Plane = "customer"
	PlaneStaff     Plane = "staff"
	PlaneMachine   Plane = "machine"
)

// Permission is a compile-time typed route capability requirement.
type Permission string

const (
	// Public explicitly marks an endpoint as unauthenticated.
	Public Permission = "public"
	// Authenticated requires a valid Customer session without a specific team permission.
	Authenticated Permission = "authenticated"
	// StaffReadOnly requires an authenticated Staff principal on the isolated admin plane.
	StaffReadOnly Permission = "staff:read"
)

// AuthContext carries verified principal and team scope for the lifetime of a request.
type AuthContext struct {
	Plane       Plane
	ActorID     uuid.UUID
	TeamID      uuid.UUID
	SessionID   string
	StaffRole   string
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

// RequireTeam enforces a verified Customer or Machine principal bound to a non-nil TeamID.
func RequireTeam(ctx context.Context) (AuthContext, error) {
	ac, ok := FromContext(ctx)
	if !ok {
		return AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.unauthenticated", "authentication required")
	}
	if ac.Plane != PlaneCustomer && ac.Plane != PlaneMachine {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, "auth.wrong_plane", "principal plane not allowed on tenant endpoint")
	}
	if ac.TeamID == uuid.Nil() {
		return AuthContext{}, apperr.New(apperr.KindPermissionDenied, "auth.team_required", "active team context required")
	}
	return ac, nil
}

// Authorize enforces complete-mediation permission checks before a handler executes.
func Authorize(ctx context.Context, required Permission) error {
	if required == "" {
		return apperr.New(apperr.KindInternal, "auth.missing_route_permission", "route registered without explicit permission")
	}
	if required == Public {
		return nil
	}
	ac, ok := FromContext(ctx)
	if !ok {
		return apperr.New(apperr.KindUnauthenticated, "auth.unauthenticated", "authentication required")
	}
	if required == Authenticated {
		if ac.Plane != PlaneCustomer {
			return apperr.New(apperr.KindPermissionDenied, "auth.customer_only", "customer session required")
		}
		return nil
	}
	if required == StaffReadOnly {
		if ac.Plane != PlaneStaff {
			return apperr.New(apperr.KindPermissionDenied, "auth.staff_only", "staff identity required")
		}
		return nil
	}
	if _, err := RequireTeam(ctx); err != nil {
		return err
	}
	if !slices.Contains(ac.Permissions, required) {
		return apperr.New(apperr.KindPermissionDenied, "auth.forbidden", "insufficient team permissions").
			WithField("required_permission", string(required))
	}
	return nil
}
