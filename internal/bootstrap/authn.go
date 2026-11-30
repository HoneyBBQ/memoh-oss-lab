package bootstrap

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"uuid"

	auditpub "github.com/felinics/memoh/v2/domains/audit/public"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
)

// SessionResolver resolves an opaque session or Bearer credential into a verified AuthContext.
type SessionResolver interface {
	ResolveCredential(ctx context.Context, token string) (authctx.AuthContext, error)
}

// SessionResolverFunc adapts an ordinary function to SessionResolver.
type SessionResolverFunc func(ctx context.Context, token string) (authctx.AuthContext, error)

// ResolveCredential calls fn(ctx, token).
func (fn SessionResolverFunc) ResolveCredential(ctx context.Context, token string) (authctx.AuthContext, error) {
	return fn(ctx, token)
}

// PublicAuthenticator resolves customer/machine credentials for the public (:8080) HTTP plane
// before httpkit.EdgeMiddleware scrubs Cookie and Authorization headers.
type PublicAuthenticator struct {
	sessionCookieName string
	allowDevTokens    bool
	resolver          SessionResolver
}

// NewPublicAuthenticator constructs an Authenticator restricted to Customer and Machine principals.
func NewPublicAuthenticator(cfg APIConfig, resolver SessionResolver) *PublicAuthenticator {
	cookieName := strings.TrimSpace(cfg.IAM.SessionCookieName)
	if cookieName == "" {
		cookieName = "__Host-memoh_sid"
	}
	return &PublicAuthenticator{
		sessionCookieName: cookieName,
		allowDevTokens:    cfg.IsDevEnv(),
		resolver:          resolver,
	}
}

// Authenticate extracts a session cookie or Bearer token and maps it to a Customer/Machine AuthContext.
func (a *PublicAuthenticator) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	token := extractBearerOrCookie(r, a.sessionCookieName)
	if token == "" {
		return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
	}

	if a.allowDevTokens && strings.HasPrefix(token, "dev:") {
		return parseDevCustomerToken(token)
	}

	if a.resolver == nil {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_token", "invalid or expired session")
	}

	ac, err := a.resolver.ResolveCredential(r.Context(), token)
	if err != nil {
		return authctx.AuthContext{}, err
	}
	if ac.Plane != authctx.PlaneCustomer && ac.Plane != authctx.PlaneMachine {
		return authctx.AuthContext{}, apperr.New(apperr.KindPermissionDenied, "auth.wrong_plane", "staff credentials are rejected on public plane")
	}
	return ac, nil
}

// AdminAuthenticator resolves staff credentials exclusively for the isolated admin (:8081) HTTP plane.
type AdminAuthenticator struct {
	allowDevTokens bool
	resolver       SessionResolver
}

// NewAdminAuthenticator constructs an Authenticator restricted strictly to Staff principals.
func NewAdminAuthenticator(cfg APIConfig, resolver SessionResolver) *AdminAuthenticator {
	return &AdminAuthenticator{
		allowDevTokens: cfg.IsDevEnv(),
		resolver:       resolver,
	}
}

// Authenticate resolves a staff Bearer token or session into a PlaneStaff AuthContext.
func (a *AdminAuthenticator) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	token := extractBearerOrCookie(r, "__Host-memoh_admin_sid")
	if token == "" {
		return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
	}

	if a.allowDevTokens && strings.HasPrefix(token, "dev-staff:") {
		return parseDevStaffToken(token)
	}

	if a.resolver == nil {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_staff_token", "invalid staff session")
	}

	ac, err := a.resolver.ResolveCredential(r.Context(), token)
	if err != nil {
		return authctx.AuthContext{}, err
	}
	if ac.Plane != authctx.PlaneStaff {
		return authctx.AuthContext{}, apperr.New(apperr.KindPermissionDenied, "auth.staff_only", "staff identity required")
	}
	return ac, nil
}

func extractBearerOrCookie(r *http.Request, cookieName string) string {
	if rawAuth := strings.TrimSpace(r.Header.Get("Authorization")); rawAuth != "" {
		if len(rawAuth) > 7 && strings.EqualFold(rawAuth[:7], "Bearer ") {
			return strings.TrimSpace(rawAuth[7:])
		}
	}
	if cookieName != "" {
		if c, err := r.Cookie(cookieName); err == nil && strings.TrimSpace(c.Value) != "" {
			return strings.TrimSpace(c.Value)
		}
	}
	return ""
}

// parseDevCustomerToken parses "dev:<actor_uuid>:<team_uuid>:<role>" in local/dev/test environments.
func parseDevCustomerToken(raw string) (authctx.AuthContext, error) {
	parts := strings.Split(strings.TrimPrefix(raw, "dev:"), ":")
	if len(parts) != 3 {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev token format")
	}
	actorID, err := uuid.Parse(parts[0])
	if err != nil || actorID == uuid.Nil() {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev actor UUID")
	}
	teamID, err := uuid.Parse(parts[1])
	if err != nil || teamID == uuid.Nil() {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev team UUID")
	}
	role := iampub.Role(strings.ToUpper(strings.TrimSpace(parts[2])))
	if !role.Valid() {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev team role")
	}

	perms := slices.Clone(iampub.PermissionsForRole(role))
	perms = append(perms, auditpub.PermRead)
	if role == iampub.RoleOwner || role == iampub.RoleAdmin {
		perms = append(perms, auditpub.PermExport)
	}

	return authctx.AuthContext{
		Plane:       authctx.PlaneCustomer,
		ActorID:     actorID,
		TeamID:      teamID,
		SessionID:   "dev-session",
		Permissions: perms,
	}, nil
}

// parseDevStaffToken parses "dev-staff:<actor_uuid>:<staff_role>" in local/dev/test environments.
func parseDevStaffToken(raw string) (authctx.AuthContext, error) {
	parts := strings.Split(strings.TrimPrefix(raw, "dev-staff:"), ":")
	if len(parts) != 2 {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev staff token format")
	}
	actorID, err := uuid.Parse(parts[0])
	if err != nil || actorID == uuid.Nil() {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev staff actor UUID")
	}
	staffRole := strings.ToUpper(strings.TrimSpace(parts[1]))
	if staffRole == "" {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, "auth.invalid_dev_token", "invalid dev staff role")
	}
	return authctx.AuthContext{
		Plane:       authctx.PlaneStaff,
		ActorID:     actorID,
		SessionID:   "dev-staff-session",
		StaffRole:   staffRole,
		Permissions: []authctx.Permission{authctx.StaffReadOnly},
	}, nil
}
