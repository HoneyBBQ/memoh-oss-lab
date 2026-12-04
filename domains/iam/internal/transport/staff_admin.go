package transport

import (
	"context"
	"net/http"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"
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
func (h *AdminStaffHandler) BreakGlassLogin(ctx context.Context, req *connect.Request[iamadminv1.BreakGlassLoginRequest]) (*connect.Response[iamadminv1.BreakGlassLoginResponse], error) {
	meta := httpkit.RequestMetaFromContext(ctx)
	out, err := h.staffAuth.BreakGlassLogin(ctx, public.BreakGlassInput{
		Email:          req.Msg.GetEmail(),
		EmergencyToken: req.Msg.GetEmergencyToken(),
		Reason:         req.Msg.GetReason(),
		ClientIP:       meta.ClientIP,
		UserAgent:      meta.UserAgent,
	})
	if err != nil {
		return nil, err
	}
	backfillWideEventAuth(ctx, authctx.PlaneStaff, public.FormatStaffID(out.Staff.ID), "")
	resp := connect.NewResponse(&iamadminv1.BreakGlassLoginResponse{
		Staff:     toProtoStaff(out.Staff),
		ExpiresAt: timestamppb.New(out.ExpiresAt),
	})
	setStaffSession(ctx, resp.Header(), out.Token, out.ExpiresAt)
	return resp, nil
}

// GetStaffMe returns the profile, role, and resolved permissions of the authenticated staff operator.
func (h *AdminStaffHandler) GetStaffMe(ctx context.Context, _ *connect.Request[iamadminv1.GetStaffMeRequest]) (*connect.Response[iamadminv1.GetStaffMeResponse], error) {
	actor, session, err := staffSessionActor(ctx)
	if err != nil {
		return nil, err
	}
	user, err := h.staffAuth.GetStaffMe(ctx, actor, session)
	if err != nil {
		return nil, err
	}
	ac, _ := authctx.FromContext(ctx)
	return noStore(&iamadminv1.GetStaffMeResponse{
		Staff:       toProtoStaff(user),
		Permissions: permissionStrings(ac.Permissions),
	}), nil
}

// StaffLogout revokes the active staff session and expires its cookie.
func (h *AdminStaffHandler) StaffLogout(ctx context.Context, _ *connect.Request[iamadminv1.StaffLogoutRequest]) (*connect.Response[iamadminv1.StaffLogoutResponse], error) {
	actor, session, err := staffSessionActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.staffAuth.StaffLogout(ctx, actor, session); err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamadminv1.StaffLogoutResponse{})
	setStaffSession(ctx, resp.Header(), "", time.Time{})
	return resp, nil
}

// ListStaffUsers lists filtered, keyset-paginated workforce staff accounts on the isolated staff plane.
func (h *AdminStaffHandler) ListStaffUsers(
	ctx context.Context,
	req *connect.Request[iamadminv1.ListStaffUsersRequest],
) (*connect.Response[iamadminv1.ListStaffUsersResponse], error) {
	res, err := h.admin.ListStaffUsers(ctx, ports.AdminListStaffUsersInput{
		Statuses: req.Msg.GetStatuses(),
		Roles:    req.Msg.GetRoles(),
		Query:    req.Msg.GetQuery(),
		Limit:    req.Msg.GetLimit(),
		Cursor:   req.Msg.GetPageToken(),
		Reason:   req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.ListStaffUsersResponse{
		Items:         mapItems(res.StaffUsers, toProtoStaff),
		NextPageToken: res.NextCursor,
	}), nil
}

// CreateStaffUser provisions a new workforce staff account.
func (h *AdminStaffHandler) CreateStaffUser(
	ctx context.Context,
	req *connect.Request[iamadminv1.CreateStaffUserRequest],
) (*connect.Response[iamadminv1.CreateStaffUserResponse], error) {
	staff, err := h.admin.CreateStaffUser(ctx, ports.AdminCreateStaffUserInput{
		Email:       req.Msg.GetEmail(),
		DisplayName: req.Msg.GetDisplayName(),
		Role:        req.Msg.GetRole(),
		OIDCIssuer:  req.Msg.GetOidcIssuer(),
		OIDCSubject: req.Msg.GetOidcSubject(),
		Reason:      req.Msg.GetReason(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.CreateStaffUserResponse{
		Staff: toProtoStaff(staff),
	}), nil
}

// UpdateStaffUserStatus activates or disables an internal operations staff account.
func (h *AdminStaffHandler) UpdateStaffUserStatus(
	ctx context.Context,
	req *connect.Request[iamadminv1.UpdateStaffUserStatusRequest],
) (*connect.Response[iamadminv1.UpdateStaffUserStatusResponse], error) {
	staffID, err := parseStaffIDParam(req.Msg.GetStaffUserId())
	if err != nil {
		return nil, err
	}
	staff, err := h.admin.UpdateStaffUserStatus(ctx, staffID, req.Msg.GetStatus(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.UpdateStaffUserStatusResponse{
		Staff: toProtoStaff(staff),
	}), nil
}

// UpdateStaffUserRole updates an internal operations staff account's assigned role.
func (h *AdminStaffHandler) UpdateStaffUserRole(
	ctx context.Context,
	req *connect.Request[iamadminv1.UpdateStaffUserRoleRequest],
) (*connect.Response[iamadminv1.UpdateStaffUserRoleResponse], error) {
	staffID, err := parseStaffIDParam(req.Msg.GetStaffUserId())
	if err != nil {
		return nil, err
	}
	staff, err := h.admin.UpdateStaffUserRole(ctx, staffID, req.Msg.GetRole(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.UpdateStaffUserRoleResponse{
		Staff: toProtoStaff(staff),
	}), nil
}

// RevokeStaffSessions revokes all active workforce sessions for a staff account.
func (h *AdminStaffHandler) RevokeStaffSessions(
	ctx context.Context,
	req *connect.Request[iamadminv1.RevokeStaffSessionsRequest],
) (*connect.Response[iamadminv1.RevokeStaffSessionsResponse], error) {
	staffID, err := parseStaffIDParam(req.Msg.GetStaffUserId())
	if err != nil {
		return nil, err
	}
	revoked, err := h.admin.RevokeStaffSessions(ctx, staffID, req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamadminv1.RevokeStaffSessionsResponse{
		RevokedSessions: revoked,
	}), nil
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
		backfillWideEventAuth(ctx, authctx.PlaneStaff, public.FormatStaffID(out.Staff.ID), "")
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

func setStaffSession(ctx context.Context, header http.Header, token string, expires time.Time) {
	header.Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	writeSessionCookies(ctx, header, public.StaffCookieName, public.LocalStaffCookieName, token, expires)
}

func staffSessionActor(ctx context.Context) (uuid.UUID, uuid.UUID, error) {
	ac, _ := authctx.FromContext(ctx)
	session, err := uuid.Parse(ac.SessionID)
	if ac.Plane != authctx.PlaneStaff || ac.CredentialKind != authctx.CredentialStaffSession || err != nil || session == uuid.Nil() || ac.ActorID == uuid.Nil() {
		return uuid.Nil(), uuid.Nil(), apperr.New(apperr.KindUnauthenticated, public.CodeInvalidStaffSession, "invalid staff session")
	}
	return ac.ActorID, session, nil
}
