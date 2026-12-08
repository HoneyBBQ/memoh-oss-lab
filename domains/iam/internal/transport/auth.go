package transport

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const queryParamUserCode = "?user_code="

var _ iamv1connect.AuthServiceHandler = (*AuthHandler)(nil)

// AuthHandler serves customer-plane AuthService RPCs.
type AuthHandler struct {
	identity   AuthIdentityService
	factor     AuthFactorService
	federation AuthFederationService
	options    Options
}

// SendEmailOTP starts an email ownership challenge.
func (h *AuthHandler) SendEmailOTP(ctx context.Context, req *connect.Request[iamv1.SendEmailOTPRequest]) (*connect.Response[iamv1.SendEmailOTPResponse], error) {
	meta := httpkit.RequestMetaFromContext(ctx)
	out, err := h.identity.SendEmailOTP(ctx, public.SendEmailOTPInput{
		Email:           req.Msg.GetEmail(),
		InvitationToken: req.Msg.GetInviteToken(),
		Locale:          req.Msg.GetLocale(),
		ClientIP:        meta.ClientIP,
	}, meta.AcceptLanguage)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.SendEmailOTPResponse{
		ChallengeId: out.ChallengeID.String(),
		ExpiresAt:   timestamppb.New(out.ExpiresAt),
	}), nil
}

// VerifyEmailOTP verifies an email challenge and issues an HTTP-only cookie on login.
func (h *AuthHandler) VerifyEmailOTP(ctx context.Context, req *connect.Request[iamv1.VerifyEmailOTPRequest]) (*connect.Response[iamv1.VerifyEmailOTPResponse], error) {
	meta := httpkit.RequestMetaFromContext(ctx)
	challengeID, _ := uuid.Parse(strings.TrimSpace(req.Msg.GetChallengeId())) // Invalid and unknown challenges share the service's generic failure.
	out, err := h.identity.VerifyEmailOTP(ctx, public.VerifyEmailOTPInput{
		ChallengeID:     challengeID,
		Email:           req.Msg.GetEmail(),
		Code:            req.Msg.GetCode(),
		InvitationToken: req.Msg.GetInviteToken(),
		UserDisplayName: req.Msg.GetUserDisplayName(),
		TeamDisplayName: req.Msg.GetTeamDisplayName(),
		ClientIP:        meta.ClientIP,
		UserAgent:       meta.UserAgent,
	})
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.VerifyEmailOTPResponse{})
	resp.Header().Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	switch out.Outcome {
	case public.LoginAuthenticated:
		msg, err := h.authenticatedLogin(ctx, resp.Header(), out)
		if err != nil {
			return nil, err
		}
		resp.Msg = msg
	case public.LoginMFARequired:
		resp.Msg.Outcome = iamv1.OtpOutcome_OTP_OUTCOME_MFA_REQUIRED
		resp.Msg.MfaTicket = out.MFATicket
		resp.Msg.MfaMethods = out.MFAMethods
	case public.LoginWaitlistRequired:
		resp.Msg.Outcome = iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED
	case public.LoginInviteRequired:
		resp.Msg.Outcome = iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED
	default:
		return nil, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "invalid login outcome")
	}
	return resp, nil
}

// RegisterWithPassword creates a customer account authenticated by a local password.
func (h *AuthHandler) RegisterWithPassword(
	ctx context.Context,
	req *connect.Request[iamv1.RegisterWithPasswordRequest],
) (*connect.Response[iamv1.RegisterWithPasswordResponse], error) {
	out, err := h.identity.RegisterWithPassword(ctx, public.RegisterWithPasswordInput{
		Email:           req.Msg.GetEmail(),
		Password:        req.Msg.GetPassword(),
		DisplayName:     req.Msg.GetDisplayName(),
		TeamDisplayName: req.Msg.GetTeamDisplayName(),
		InvitationToken: req.Msg.GetInviteToken(),
		Locale:          req.Msg.GetLocale(),
		Client:          loginClient(ctx),
	})
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.RegisterWithPasswordResponse{})
	resp.Header().Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	switch out.Outcome {
	case public.LoginAuthenticated:
		login, err := h.authenticatedLogin(ctx, resp.Header(), out)
		if err != nil {
			return nil, err
		}
		resp.Msg.Outcome = login.GetOutcome()
		resp.Msg.User = login.GetUser()
		resp.Msg.Teams = login.GetTeams()
		resp.Msg.ActiveTeamId = login.GetActiveTeamId()
	case public.LoginWaitlistRequired:
		resp.Msg.Outcome = iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED
	case public.LoginInviteRequired:
		resp.Msg.Outcome = iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED
	default:
		return nil, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "invalid registration outcome")
	}
	return resp, nil
}

// LoginWithPassword authenticates a customer account using an email address and local password.
func (h *AuthHandler) LoginWithPassword(
	ctx context.Context,
	req *connect.Request[iamv1.LoginWithPasswordRequest],
) (*connect.Response[iamv1.LoginWithPasswordResponse], error) {
	out, err := h.identity.LoginWithPassword(ctx, public.LoginWithPasswordInput{
		Email:    req.Msg.GetEmail(),
		Password: req.Msg.GetPassword(),
		Client:   loginClient(ctx),
	})
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.LoginWithPasswordResponse{})
	resp.Header().Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	switch out.Outcome {
	case public.LoginAuthenticated:
		login, err := h.authenticatedLogin(ctx, resp.Header(), out)
		if err != nil {
			return nil, err
		}
		resp.Msg.Outcome = login.GetOutcome()
		resp.Msg.User = login.GetUser()
		resp.Msg.Teams = login.GetTeams()
		resp.Msg.ActiveTeamId = login.GetActiveTeamId()
	case public.LoginMFARequired:
		resp.Msg.Outcome = iamv1.OtpOutcome_OTP_OUTCOME_MFA_REQUIRED
		resp.Msg.MfaTicket = out.MFATicket
		resp.Msg.MfaMethods = out.MFAMethods
	default:
		return nil, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "invalid login outcome")
	}
	return resp, nil
}

// BeginPasskeyLogin returns discoverable credential options.
func (h *AuthHandler) BeginPasskeyLogin(ctx context.Context, _ *connect.Request[iamv1.BeginPasskeyLoginRequest]) (*connect.Response[iamv1.BeginPasskeyLoginResponse], error) {
	out, err := h.factor.BeginPasskeyLogin(ctx, loginClient(ctx).ClientIP)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.BeginPasskeyLoginResponse{ChallengeId: out.ChallengeID.String(), OptionsJson: out.OptionsJSON}), nil
}

// FinishPasskeyLogin sets a session cookie after a valid discoverable assertion.
func (h *AuthHandler) FinishPasskeyLogin(ctx context.Context, req *connect.Request[iamv1.FinishPasskeyLoginRequest]) (*connect.Response[iamv1.FinishPasskeyLoginResponse], error) {
	id, err := parseID(req.Msg.GetChallengeId(), "challenge_id")
	if err != nil {
		return nil, err
	}
	out, err := h.factor.FinishPasskeyLogin(ctx, id, req.Msg.GetCredentialAssertionResponseJson(), loginClient(ctx))
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.FinishPasskeyLoginResponse{})
	login, err := h.authenticatedLogin(ctx, resp.Header(), out)
	if err != nil {
		return nil, err
	}
	resp.Msg.Outcome, resp.Msg.User, resp.Msg.Teams, resp.Msg.ActiveTeamId = login.GetOutcome(), login.GetUser(), login.GetTeams(), login.GetActiveTeamId()
	return resp, nil
}

// VerifyMFAChallenge sets a session cookie after the ticket and proof are accepted.
func (h *AuthHandler) VerifyMFAChallenge(ctx context.Context, req *connect.Request[iamv1.VerifyMFAChallengeRequest]) (*connect.Response[iamv1.VerifyMFAChallengeResponse], error) {
	ticket, fromCookie := resolveMFATicket(ctx, req.Header(), req.Msg.GetMfaTicket())
	out, err := h.factor.VerifyMFAChallenge(ctx, public.MFAProof{
		Ticket:       ticket,
		TOTPCode:     req.Msg.GetTotpCode(),
		RecoveryCode: req.Msg.GetRecoveryCode(),
	}, loginClient(ctx))
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.VerifyMFAChallengeResponse{})
	login, err := h.authenticatedLogin(ctx, resp.Header(), out)
	if err != nil {
		return nil, err
	}
	if fromCookie {
		clearMFATicketCookie(ctx, h.options, resp.Header())
	}
	resp.Msg.Outcome, resp.Msg.User, resp.Msg.Teams, resp.Msg.ActiveTeamId = login.GetOutcome(), login.GetUser(), login.GetTeams(), login.GetActiveTeamId()
	return resp, nil
}

// BeginPasskeyMFAChallenge returns assertion options bound to an MFA ticket.
func (h *AuthHandler) BeginPasskeyMFAChallenge(ctx context.Context, req *connect.Request[iamv1.BeginPasskeyMFAChallengeRequest]) (*connect.Response[iamv1.BeginPasskeyMFAChallengeResponse], error) {
	ticket, _ := resolveMFATicket(ctx, req.Header(), req.Msg.GetMfaTicket())
	out, err := h.factor.BeginPasskeyMFAChallenge(ctx, ticket, loginClient(ctx).ClientIP)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.BeginPasskeyMFAChallengeResponse{ChallengeId: out.ChallengeID.String(), OptionsJson: out.OptionsJSON}), nil
}

// FinishPasskeyMFAChallenge sets the session cookie after a valid bound assertion.
func (h *AuthHandler) FinishPasskeyMFAChallenge(ctx context.Context, req *connect.Request[iamv1.FinishPasskeyMFAChallengeRequest]) (*connect.Response[iamv1.FinishPasskeyMFAChallengeResponse], error) {
	id, err := parseID(req.Msg.GetChallengeId(), "challenge_id")
	if err != nil {
		return nil, err
	}
	ticket, fromCookie := resolveMFATicket(ctx, req.Header(), req.Msg.GetMfaTicket())
	out, err := h.factor.FinishPasskeyMFAChallenge(ctx, ticket, id, req.Msg.GetAssertionJson(), loginClient(ctx))
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.FinishPasskeyMFAChallengeResponse{})
	login, err := h.authenticatedLogin(ctx, resp.Header(), out)
	if err != nil {
		return nil, err
	}
	if fromCookie {
		clearMFATicketCookie(ctx, h.options, resp.Header())
	}
	resp.Msg.Outcome, resp.Msg.User, resp.Msg.Teams, resp.Msg.ActiveTeamId = login.GetOutcome(), login.GetUser(), login.GetTeams(), login.GetActiveTeamId()
	return resp, nil
}

// SubmitWaitlist submits a public request for admission.
func (h *AuthHandler) SubmitWaitlist(ctx context.Context, req *connect.Request[iamv1.SubmitWaitlistRequest]) (*connect.Response[iamv1.SubmitWaitlistResponse], error) {
	meta := httpkit.RequestMetaFromContext(ctx)
	err := h.identity.SubmitWaitlist(ctx, public.SubmitWaitlistInput{
		Email:       req.Msg.GetEmail(),
		DisplayName: req.Msg.GetDisplayName(),
		UseCaseNote: req.Msg.GetUseCaseNote(),
		ClientIP:    meta.ClientIP,
		Locale:      req.Msg.GetLocale(),
	}, meta.AcceptLanguage)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.SubmitWaitlistResponse{}), nil
}

// Logout revokes the current session and expires its cookie.
func (h *AuthHandler) Logout(ctx context.Context, _ *connect.Request[iamv1.LogoutRequest]) (*connect.Response[iamv1.LogoutResponse], error) {
	user, id, err := sessionActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.identity.Logout(ctx, user, id); err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.LogoutResponse{})
	setCustomerSessionCookie(ctx, h.options, resp.Header(), "", time.Time{})
	return resp, nil
}

// StartDeviceAuthorization returns the device code and browser verification links.
func (h *AuthHandler) StartDeviceAuthorization(ctx context.Context, req *connect.Request[iamv1.StartDeviceAuthorizationRequest]) (*connect.Response[iamv1.StartDeviceAuthorizationResponse], error) {
	team, err := optionalTeamPtr(req.Msg.GetScopedTeamId())
	if err != nil {
		return nil, err
	}
	out, err := h.federation.StartDeviceAuthorization(ctx, public.DeviceStartInput{
		ClientName:   req.Msg.GetClientName(),
		Scopes:       req.Msg.GetScopes(),
		ScopedTeamID: team,
		ClientIP:     httpkit.RequestMetaFromContext(ctx).ClientIP,
	})
	if err != nil {
		return nil, err
	}
	uri := h.options.FrontendBaseURL + h.options.deviceVerifyPath()
	return noStore(&iamv1.StartDeviceAuthorizationResponse{
		DeviceCode:              out.DeviceCode,
		UserCode:                out.UserCode,
		VerificationUri:         uri,
		VerificationUriComplete: uri + queryParamUserCode + url.QueryEscape(out.UserCode),
		ExpiresIn:               out.ExpiresIn,
		Interval:                out.Interval,
	}), nil
}

// InspectDeviceAuthorization returns pending consent details to the browser.
func (h *AuthHandler) InspectDeviceAuthorization(ctx context.Context, req *connect.Request[iamv1.InspectDeviceAuthorizationRequest]) (*connect.Response[iamv1.InspectDeviceAuthorizationResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.federation.InspectDeviceAuthorization(ctx, actor, req.Msg.GetUserCode(), loginClient(ctx).ClientIP)
	if err != nil {
		return nil, err
	}
	msg := &iamv1.InspectDeviceAuthorizationResponse{
		ClientName:      out.ClientName,
		RequestedScopes: out.RequestedScopes,
		ExpiresAt:       timestamppb.New(out.ExpiresAt),
	}
	if out.ScopedTeamID != nil {
		msg.ScopedTeamId = out.ScopedTeamID.String()
	}
	return noStore(msg), nil
}

// ApproveDeviceAuthorization records an authenticated browser's consent.
func (h *AuthHandler) ApproveDeviceAuthorization(ctx context.Context, req *connect.Request[iamv1.ApproveDeviceAuthorizationRequest]) (*connect.Response[iamv1.ApproveDeviceAuthorizationResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	team, err := optionalTeamPtr(req.Msg.GetScopedTeamId())
	if err != nil {
		return nil, err
	}
	if err := h.federation.ApproveDeviceAuthorization(ctx, actor, req.Msg.GetUserCode(), team, loginClient(ctx).ClientIP); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ApproveDeviceAuthorizationResponse{}), nil
}

// DenyDeviceAuthorization records an authenticated browser's refusal.
func (h *AuthHandler) DenyDeviceAuthorization(ctx context.Context, req *connect.Request[iamv1.DenyDeviceAuthorizationRequest]) (*connect.Response[iamv1.DenyDeviceAuthorizationResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.federation.DenyDeviceAuthorization(ctx, actor, req.Msg.GetUserCode(), loginClient(ctx).ClientIP); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.DenyDeviceAuthorizationResponse{}), nil
}

// PollDeviceToken returns a Bearer PAT only on successful redemption.
func (h *AuthHandler) PollDeviceToken(ctx context.Context, req *connect.Request[iamv1.PollDeviceTokenRequest]) (*connect.Response[iamv1.PollDeviceTokenResponse], error) {
	out, err := h.federation.PollDeviceToken(ctx, req.Msg.GetDeviceCode(), loginClient(ctx).ClientIP)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.PollDeviceTokenResponse{
		AccessToken: out.Token,
		TokenType:   httpkit.AuthSchemeBearer,
		ExpiresAt:   timestamppb.New(out.PAT.ExpiresAt),
		Pat:         toProtoPAT(out.PAT),
	}), nil
}

func (h *AuthHandler) authenticatedLogin(ctx context.Context, headers http.Header, out public.LoginResult) (*iamv1.VerifyEmailOTPResponse, error) {
	if out.Outcome != public.LoginAuthenticated || out.User.ID.IsZero() || !public.IsSessionTokenShape(out.SessionToken) {
		return nil, apperr.New(apperr.KindInternal, public.CodeStoreFailed, "invalid authenticated login result")
	}
	activeTeamID := activeTeamIDFromLogin(out)
	backfillWideEventAuth(ctx, authctx.PlaneCustomer, out.User.ID.UUID(), activeTeamUUIDFromLogin(out))
	msg := &iamv1.VerifyEmailOTPResponse{
		Outcome:      iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED,
		User:         toProtoUser(out.User),
		Teams:        mapItems(out.Teams, toProtoMembership),
		ActiveTeamId: activeTeamID,
	}
	headers.Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	setCustomerSessionCookie(ctx, h.options, headers, out.SessionToken, out.Session.ExpiresAt)
	return msg, nil
}

func resolveMFATicket(ctx context.Context, headers http.Header, explicit string) (string, bool) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed, false
	}
	local := httpkit.RequestMetaFromContext(ctx).LocalPlainHTTP
	names := []string{public.HostMFATicketCookieName}
	if local {
		names = []string{public.LocalMFATicketCookieName, public.HostMFATicketCookieName}
	}
	for _, name := range names {
		if value, ok := httpkit.CeremonyCookie(ctx, name); ok {
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				return trimmed, true
			}
		}
	}
	if headers != nil && len(headers.Values(httpkit.HeaderCookie)) > 0 {
		req := &http.Request{Header: headers}
		for _, name := range names {
			if cookies := req.CookiesNamed(name); len(cookies) == 1 {
				if trimmed := strings.TrimSpace(cookies[0].Value); trimmed != "" {
					return trimmed, true
				}
			}
		}
	}
	return "", false
}
