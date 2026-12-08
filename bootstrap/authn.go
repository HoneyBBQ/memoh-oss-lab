package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"uuid"

	"connectrpc.com/connect"

	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	errCodeUnauthenticatedCred = "auth.invalid_token" //nolint:gosec // G101: public error code string, not a credential
	codeWrongPlane             = "auth.wrong_plane"
	codeInvalidTeamHeader      = "auth.invalid_team_header"
)

// PublicAuthOption customizes PublicAuthenticator construction.
type PublicAuthOption func(*PublicAuthenticator)

type defaultTeamIDProvider interface {
	DefaultTeamID(ctx context.Context) (uuid.UUID, bool, error)
}

// PublicAuthenticator routes browser cookies and structured machine bearer credentials before edge scrubbing.
type PublicAuthenticator struct {
	sessionCookieName string
	teamHeader        string
	singleTenant      bool
	defaultTeamID     func(context.Context) (uuid.UUID, bool, error)
	resolver          iampub.CredentialResolver
}

// AdminAuthenticator resolves staff credentials exclusively for the isolated admin (:18081) HTTP plane.
type AdminAuthenticator struct {
	resolver iampub.StaffSessionResolver
}

type (
	explicitBearerKey         struct{}
	explicitBearerInterceptor struct{}
)

// WithDefaultTeamResolver injects the single-tenant default workspace ID lookup used when
// authenticated callers omit X-Memoh-Team-ID in single_tenant mode.
func WithDefaultTeamResolver(fn func(context.Context) (uuid.UUID, bool, error)) PublicAuthOption {
	return func(a *PublicAuthenticator) {
		a.defaultTeamID = fn
	}
}

// NewPublicAuthenticator constructs an Authenticator restricted to Customer and Machine principals.
func NewPublicAuthenticator(cfg APIConfig, resolver iampub.CredentialResolver, opts ...PublicAuthOption) *PublicAuthenticator {
	teamHeader := strings.TrimSpace(cfg.Edge.TeamHeader)
	if teamHeader == "" {
		teamHeader = httpkit.DefaultTeamHeader
	}
	a := &PublicAuthenticator{
		sessionCookieName: cfg.IAM.SessionCookieName,
		teamHeader:        teamHeader,
		singleTenant:      cfg.IAM.Tenancy.Mode == iampub.TenancyModeSingle,
		resolver:          resolver,
	}
	if provider, ok := resolver.(defaultTeamIDProvider); ok && provider != nil {
		a.defaultTeamID = provider.DefaultTeamID
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// NewAdminAuthenticator constructs an Authenticator restricted strictly to Staff principals.
func NewAdminAuthenticator(_ APIConfig, resolver iampub.StaffSessionResolver) *AdminAuthenticator {
	return &AdminAuthenticator{resolver: resolver}
}

// Authenticate validates the credential source and format before delegating to the IAM credential resolver.
func (a *PublicAuthenticator) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	teamID, supplied, teamErr := requestedTeam(r, a.teamHeader)
	if teamErr != nil {
		return authctx.AuthContext{}, teamErr
	}
	token, bearer := a.extractCredentialToken(r)
	if !bearer && token == "" {
		return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
	}
	kind := resolveCredentialKind(token, bearer)
	if kind == "" || a.resolver == nil {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, errCodeUnauthenticatedCred, "invalid or expired credential")
	}
	if a.singleTenant && a.defaultTeamID != nil {
		return a.authenticateSingleTenant(r, token, kind, teamID, supplied)
	}
	return a.resolveAndFinalize(r, token, kind, teamID, supplied)
}

func (a *PublicAuthenticator) authenticateSingleTenant(
	r *http.Request,
	token string,
	kind authctx.CredentialKind,
	teamID uuid.UUID,
	supplied bool,
) (authctx.AuthContext, error) {
	defTeamID, initialized, err := a.defaultTeamID(r.Context())
	if err != nil {
		return authctx.AuthContext{}, err
	}
	if supplied {
		if !initialized || defTeamID == uuid.Nil() || teamID != defTeamID {
			// Authenticate the credential first so invalid/stale tokens never leak workspace existence
			// and stale browser cookies still fall back cleanly on PUBLIC routes.
			if _, authErr := a.resolveAndFinalize(r, token, kind, uuid.Nil(), false); authErr != nil {
				return authctx.AuthContext{}, authErr
			}
			return authctx.AuthContext{}, apperr.New(apperr.KindPermissionDenied, iampub.CodeTeamForbidden, "team scope does not match single-tenant workspace")
		}
		return a.resolveAndFinalize(r, token, kind, defTeamID, true)
	}
	if initialized && defTeamID != uuid.Nil() {
		return a.resolveAndFinalize(r, token, kind, defTeamID, true)
	}
	return a.resolveAndFinalize(r, token, kind, uuid.Nil(), false)
}

func (a *PublicAuthenticator) resolveAndFinalize(
	r *http.Request,
	token string,
	kind authctx.CredentialKind,
	teamID uuid.UUID,
	supplied bool,
) (authctx.AuthContext, error) {
	ac, err := a.resolver.ResolveCredential(r.Context(), iampub.CredentialRequest{
		Token:        token,
		Kind:         kind,
		TeamID:       teamID,
		TeamSupplied: supplied,
		RestoreTeam:  r.Method == http.MethodPost && r.URL.Path == iamv1connect.TeamServiceRestoreTeamProcedure,
	})
	if err != nil {
		return authctx.AuthContext{}, err
	}
	return finalizeResolvedPublicAuth(ac, kind, teamID, supplied)
}

func (a *PublicAuthenticator) extractCredentialToken(r *http.Request) (string, bool) {
	token, bearer := explicitBearer(r)
	if bearer {
		return token, true
	}
	local := httpkit.RequestMetaFromContext(r.Context()).LocalPlainHTTP
	cookie, err := r.Cookie(iampub.SessionCookieName(a.sessionCookieName, false))
	if errors.Is(err, http.ErrNoCookie) && local {
		cookie, err = r.Cookie(iampub.SessionCookieName(a.sessionCookieName, true))
	}
	if err == nil {
		return cookie.Value, false
	}
	return "", false
}

// Authenticate resolves a staff session cookie or Bearer token into a PlaneStaff AuthContext.
func (a *AdminAuthenticator) Authenticate(r *http.Request) (authctx.AuthContext, error) {
	token, bearer := explicitBearer(r)
	if !bearer {
		cookie, err := r.Cookie(iampub.StaffCookieName)
		if errors.Is(err, http.ErrNoCookie) && httpkit.RequestMetaFromContext(r.Context()).LocalPlainHTTP {
			cookie, err = r.Cookie(iampub.LocalStaffCookieName)
		}
		if err == nil {
			token = cookie.Value
		}
	}
	if bearer && token == "" {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, iampub.CodeInvalidStaffSession, "invalid staff session")
	}
	if token == "" {
		return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
	}
	if a.resolver == nil {
		return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, iampub.CodeInvalidStaffSession, "invalid staff session")
	}

	ac, err := a.resolver.ResolveStaffSession(r.Context(), token)
	if err != nil {
		if ae, ok := errors.AsType[*apperr.Error](err); ok && ae.Kind == apperr.KindNotFound {
			return authctx.AuthContext{}, apperr.New(apperr.KindUnauthenticated, iampub.CodeInvalidStaffSession, "invalid or expired staff session")
		}
		return authctx.AuthContext{}, err
	}
	if ac.Plane != authctx.PlaneStaff || ac.ActorID == uuid.Nil() {
		return authctx.AuthContext{}, apperr.New(apperr.KindPermissionDenied, "auth.staff_only", "staff identity required")
	}
	if ac.CredentialKind == "" {
		ac.CredentialKind = authctx.CredentialStaffSession
	}
	return ac, nil
}

func (explicitBearerInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := verifyExplicitBearerResolved(ctx); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (explicitBearerInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (explicitBearerInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := verifyExplicitBearerResolved(ctx); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

func resolveCredentialKind(token string, bearer bool) authctx.CredentialKind {
	if bearer {
		return iampub.MachineCredentialKind(token)
	}
	if iampub.IsSessionTokenShape(token) {
		return authctx.CredentialSession
	}
	return ""
}

func finalizeResolvedPublicAuth(
	ac authctx.AuthContext,
	kind authctx.CredentialKind,
	teamID uuid.UUID,
	supplied bool,
) (authctx.AuthContext, error) {
	expected := authctx.PlaneMachine
	if kind == authctx.CredentialSession {
		expected = authctx.PlaneCustomer
	}
	if ac.Plane != expected || ac.CredentialKind != kind || ac.ActorID == uuid.Nil() {
		return authctx.AuthContext{}, apperr.New(apperr.KindPermissionDenied, codeWrongPlane, "credential principal rejected on public plane")
	}
	teamCleared := false
	if (supplied && ac.TeamID != teamID) || (!supplied && kind != authctx.CredentialTeamAPIKey) {
		if ac.TeamID != uuid.Nil() {
			teamCleared = true
		}
		ac.TeamID = uuid.Nil()
	}
	if teamCleared {
		ac.Permissions = slices.DeleteFunc(slices.Clone(ac.Permissions), func(p authctx.Permission) bool {
			return p != authctx.SelfRead
		})
	}
	return ac, nil
}

// An explicit Bearer header blocks cookie fallback even when empty or malformed.
func explicitBearer(r *http.Request) (string, bool) {
	values := r.Header.Values(httpkit.HeaderAuthorization)
	if len(values) > 1 {
		return "", true
	}
	if len(values) == 1 {
		words := strings.Fields(values[0])
		if len(words) != 0 && strings.EqualFold(words[0], httpkit.AuthSchemeBearer) {
			if len(words) == 2 {
				return words[1], true
			}
			return "", true
		}
	}
	return "", false
}

// withExplicitBearer records only bearer presence before EdgeMiddleware scrubs the raw header.
func withExplicitBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, present := explicitBearer(r); present {
			r = r.WithContext(context.WithValue(r.Context(), explicitBearerKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

func isPublicMFAChallengeProcedure(path string) bool {
	switch path {
	case iamv1connect.AuthServiceVerifyMFAChallengeProcedure,
		iamv1connect.AuthServiceBeginPasskeyMFAChallengeProcedure,
		iamv1connect.AuthServiceFinishPasskeyMFAChallengeProcedure:
		return true
	default:
		return false
	}
}

// withMFATicketCookies captures the short-lived HttpOnly OAuth MFA ticket cookie before EdgeMiddleware
// scrubs raw Cookie headers on public MFA challenge ConnectRPC procedures.
func withMFATicketCookies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && isPublicMFAChallengeProcedure(r.URL.Path) && r.Header.Get(httpkit.HeaderCookie) != "" {
			values := make(map[string]string, 2)
			for _, name := range []string{iampub.HostMFATicketCookieName, iampub.LocalMFATicketCookieName} {
				if cookies := r.CookiesNamed(name); len(cookies) == 1 {
					values[name] = cookies[0].Value
				}
			}
			if len(values) > 0 {
				r = r.WithContext(httpkit.WithCeremonyCookies(r.Context(), values))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requireValidExplicitBearer prevents explicitly rejected Bearers from becoming anonymous on public Unary and Streaming RPCs.
// Requests with only a stale browser cookie may still use public login and admission routes.
func requireValidExplicitBearer() connect.Interceptor {
	return explicitBearerInterceptor{}
}

func verifyExplicitBearerResolved(ctx context.Context) error {
	if present, _ := ctx.Value(explicitBearerKey{}).(bool); present {
		if _, ok := authctx.FromContext(ctx); !ok {
			return rpckit.ToConnectError(ctx, apperr.New(apperr.KindUnauthenticated, errCodeUnauthenticatedCred, "invalid or expired credential"))
		}
	}
	return nil
}

func requestedTeam(r *http.Request, headerName string) (uuid.UUID, bool, error) {
	header := strings.TrimSpace(headerName)
	if header == "" {
		header = httpkit.DefaultTeamHeader
	}
	values := r.Header.Values(header)
	if len(values) == 0 {
		return uuid.Nil(), false, nil
	}
	if len(values) > 1 {
		return uuid.Nil(), false, apperr.New(apperr.KindInvalidInput, codeInvalidTeamHeader, "malformed "+header+" header")
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		return uuid.Nil(), false, apperr.New(apperr.KindInvalidInput, codeInvalidTeamHeader, "malformed "+header+" header")
	}
	if id, err := iampub.ParseTeamID(value); err == nil && !id.IsZero() {
		return id.UUID(), true, nil
	}
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil() {
		return uuid.Nil(), false, apperr.New(apperr.KindInvalidInput, codeInvalidTeamHeader, "malformed "+header+" header")
	}
	return id, true, nil
}
