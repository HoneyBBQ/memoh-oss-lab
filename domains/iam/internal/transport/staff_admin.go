package transport

import (
	"context"
	"net/http"
	"strings"
	"time"
	"uuid"

	"google.golang.org/protobuf/types/known/timestamppb"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const (
	staffOIDCStartSuffix    = "/start"
	staffOIDCCallbackSuffix = "/callback"
	staffOIDCProviderName   = "oidc"
)

var _ iamadminv1connect.StaffServiceHandler = (*AdminStaffHandler)(nil)

// AdminStaffHandler serves staff-plane memoh.iam.admin.v1.StaffService RPCs and isolated workforce OIDC routes.
type AdminStaffHandler struct {
	admin     AdminStaffService
	staffAuth StaffAuthService
	providers *iamspi.IdentityProviderRegistry
	options   Options
}

// BreakGlassLogin issues an opaque staff cookie for valid emergency credentials.
func (h *AdminStaffHandler) BreakGlassLogin(ctx context.Context, req *iamadminv1.BreakGlassLoginRequest) (*iamadminv1.BreakGlassLoginResponse, error) {
	meta := httpkit.RequestMetaFromContext(ctx)
	out, err := h.staffAuth.BreakGlassLogin(ctx, public.BreakGlassInput{
		Email:          req.GetEmail(),
		EmergencyToken: req.GetEmergencyToken(),
		Reason:         req.GetReason(),
		ClientIP:       meta.ClientIP,
		UserAgent:      meta.UserAgent,
	})
	if err != nil {
		return nil, err
	}
	backfillWideEventAuth(ctx, authctx.PlaneStaff, out.Staff.ID, uuid.Nil())
	setStaffSession(ctx, out.Token, out.ExpiresAt)
	return &iamadminv1.BreakGlassLoginResponse{
		Staff:     toProtoStaff(out.Staff),
		ExpiresAt: timestamppb.New(out.ExpiresAt),
	}, nil
}

// GetStaffMe returns the profile, role, and resolved permissions of the authenticated staff operator.
func (h *AdminStaffHandler) GetStaffMe(ctx context.Context, _ *iamadminv1.GetStaffMeRequest) (*iamadminv1.GetStaffMeResponse, error) {
	actor, session, err := staffSessionActor(ctx)
	if err != nil {
		return nil, err
	}
	user, err := h.staffAuth.GetStaffMe(ctx, actor, session)
	if err != nil {
		return nil, err
	}
	ac, _ := authctx.FromContext(ctx)
	return noStore(ctx, &iamadminv1.GetStaffMeResponse{
		Staff:       toProtoStaff(user),
		Permissions: permissionStrings(ac.Permissions),
	}), nil
}

// StaffLogout revokes the active staff session and expires its cookie.
func (h *AdminStaffHandler) StaffLogout(ctx context.Context, _ *iamadminv1.StaffLogoutRequest) (*iamadminv1.StaffLogoutResponse, error) {
	actor, session, err := staffSessionActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.staffAuth.StaffLogout(ctx, actor, session); err != nil {
		return nil, err
	}
	setStaffSession(ctx, "", time.Time{})
	return &iamadminv1.StaffLogoutResponse{}, nil
}

// ListStaffUsers lists filtered, keyset-paginated workforce staff accounts on the isolated staff plane.
func (h *AdminStaffHandler) ListStaffUsers(
	ctx context.Context,
	req *iamadminv1.ListStaffUsersRequest,
) (*iamadminv1.ListStaffUsersResponse, error) {
	res, err := h.admin.ListStaffUsers(ctx, ports.AdminListStaffUsersInput{
		Statuses: req.GetStatuses(),
		Roles:    req.GetRoles(),
		Query:    req.GetQuery(),
		Limit:    req.GetLimit(),
		Cursor:   req.GetPageToken(),
	})
	if err != nil {
		return nil, err
	}
	return &iamadminv1.ListStaffUsersResponse{
		Items:         mapItems(res.StaffUsers, toProtoStaff),
		NextPageToken: res.NextCursor,
	}, nil
}

// CreateStaffUser provisions a new workforce staff account.
func (h *AdminStaffHandler) CreateStaffUser(
	ctx context.Context,
	req *iamadminv1.CreateStaffUserRequest,
) (*iamadminv1.CreateStaffUserResponse, error) {
	staff, err := h.admin.CreateStaffUser(ctx, ports.AdminCreateStaffUserInput{
		Email:       req.GetEmail(),
		DisplayName: req.GetDisplayName(),
		Role:        req.GetRole(),
		OIDCIssuer:  req.GetOidcIssuer(),
		OIDCSubject: req.GetOidcSubject(),
		Reason:      req.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return &iamadminv1.CreateStaffUserResponse{
		Staff: toProtoStaff(staff),
	}, nil
}

// UpdateStaffUserStatus activates or disables an internal operations staff account.
func (h *AdminStaffHandler) UpdateStaffUserStatus(
	ctx context.Context,
	req *iamadminv1.UpdateStaffUserStatusRequest,
) (*iamadminv1.UpdateStaffUserStatusResponse, error) {
	staffID, err := parseStaffIDParam(req.GetStaffUserId())
	if err != nil {
		return nil, err
	}
	staff, err := h.admin.UpdateStaffUserStatus(ctx, staffID, req.GetStatus(), req.GetReason())
	if err != nil {
		return nil, err
	}
	return &iamadminv1.UpdateStaffUserStatusResponse{
		Staff: toProtoStaff(staff),
	}, nil
}

// UpdateStaffUserRole updates an internal operations staff account's assigned role.
func (h *AdminStaffHandler) UpdateStaffUserRole(
	ctx context.Context,
	req *iamadminv1.UpdateStaffUserRoleRequest,
) (*iamadminv1.UpdateStaffUserRoleResponse, error) {
	staffID, err := parseStaffIDParam(req.GetStaffUserId())
	if err != nil {
		return nil, err
	}
	staff, err := h.admin.UpdateStaffUserRole(ctx, staffID, req.GetRole(), req.GetReason())
	if err != nil {
		return nil, err
	}
	return &iamadminv1.UpdateStaffUserRoleResponse{
		Staff: toProtoStaff(staff),
	}, nil
}

// RevokeStaffSessions revokes all active workforce sessions for a staff account.
func (h *AdminStaffHandler) RevokeStaffSessions(
	ctx context.Context,
	req *iamadminv1.RevokeStaffSessionsRequest,
) (*iamadminv1.RevokeStaffSessionsResponse, error) {
	staffID, err := parseStaffIDParam(req.GetStaffUserId())
	if err != nil {
		return nil, err
	}
	revoked, err := h.admin.RevokeStaffSessions(ctx, staffID, req.GetReason())
	if err != nil {
		return nil, err
	}
	return &iamadminv1.RevokeStaffSessionsResponse{
		RevokedSessions: revoked,
	}, nil
}

func (h *AdminStaffHandler) registerStaffOIDC(router *httpkit.Router) {
	if router == nil || h.staffAuth == nil || h.providers == nil {
		return
	}
	authorizeOrigins := mergeOrigins(
		h.options.StaffAuthorizeOrigins,
		h.providers.AllowedAuthorizeOrigins(iamspi.IdentityPlaneStaff),
	)
	for _, provider := range h.providers.List(iamspi.IdentityPlaneStaff) {
		h.registerStaffProvider(router, provider, authorizeOrigins)
	}
}

func (h *AdminStaffHandler) registerStaffProvider(
	router *httpkit.Router,
	provider iamspi.IdentityProvider,
	authorizeOrigins []string,
) {
	p := provider
	name := strings.ToLower(strings.TrimSpace(p.Name()))
	opSegment := sanitizeOperationSegment(name)
	basePath := staffProviderBasePath(name)
	ceremony := staffCeremonySpec(basePath)

	router.RegisterRedirect(httpkit.RedirectSpec{
		OperationID:            "iam-staff-" + opSegment + "-start",
		Path:                   basePath + staffOIDCStartSuffix,
		AllowedRedirectOrigins: authorizeOrigins,
	}, authctx.Public, func(ctx context.Context, _ *http.Request) (httpkit.RedirectResult, error) {
		out, err := h.staffAuth.StartStaffAuth(ctx, name, httpkit.RequestMetaFromContext(ctx).ClientIP)
		if err != nil {
			return httpkit.RedirectResult{}, err
		}
		return httpkit.RedirectResult{
			Location: out.AuthorizeURL,
			Status:   http.StatusFound,
			Cookies:  []*http.Cookie{ceremony.cookie(ctx, out.BrowserBinding)},
		}, nil
	})
	router.RegisterRedirect(httpkit.RedirectSpec{
		OperationID:            "iam-staff-" + opSegment + "-callback",
		Method:                 p.CallbackMethod(),
		Path:                   basePath + staffOIDCCallbackSuffix,
		AllowCrossSitePost:     p.AllowsCrossSitePost(),
		MaxBodyBytes:           maxFormPostBodyBytes,
		AllowedRedirectOrigins: redirectOrigins(h.options.AdminFrontendBaseURL),
		CeremonyCookies:        []string{ceremony.secureName, ceremony.localName},
	}, authctx.Public, func(ctx context.Context, r *http.Request) (httpkit.RedirectResult, error) {
		response := httpkit.RedirectResult{Status: http.StatusSeeOther, Location: h.options.AdminFrontendBaseURL}
		in, err := oauthCallbackInput(ctx, r, ceremony, p)
		if err != nil {
			return response, err
		}
		in.Provider = name
		out, consumed, err := h.staffAuth.FinishStaffOIDC(ctx, in)
		if consumed {
			response.Cookies = []*http.Cookie{ceremony.cookie(ctx, "")}
		}
		if err != nil {
			return response, err
		}
		backfillWideEventAuth(ctx, authctx.PlaneStaff, out.Staff.ID, uuid.Nil())
		response.Cookies = append(response.Cookies, staffSessionCookies(ctx, out.Token, out.ExpiresAt)...)
		return response, nil
	})
}

func staffProviderBasePath(name string) string {
	if name == staffOIDCProviderName {
		return StaffOIDCPath
	}
	return StaffAuthPathPrefix + "/" + name
}

func staffSessionCookies(ctx context.Context, token string, expires time.Time) []*http.Cookie {
	return sessionCookies(ctx, public.StaffCookieName, public.LocalStaffCookieName, token, expires)
}

func setStaffSession(ctx context.Context, token string, expires time.Time) {
	setNoStoreHeader(ctx)
	writeSessionCookies(ctx, public.StaffCookieName, public.LocalStaffCookieName, token, expires)
}

func staffSessionActor(ctx context.Context) (uuid.UUID, uuid.UUID, error) {
	ac, _ := authctx.FromContext(ctx)
	session, err := uuid.Parse(ac.SessionID)
	if ac.Plane != authctx.PlaneStaff || ac.CredentialKind != authctx.CredentialStaffSession || err != nil || session == uuid.Nil() || ac.ActorID == uuid.Nil() {
		return uuid.Nil(), uuid.Nil(), apperr.New(apperr.KindUnauthenticated, public.CodeInvalidStaffSession, "invalid staff session")
	}
	return ac.ActorID, session, nil
}
