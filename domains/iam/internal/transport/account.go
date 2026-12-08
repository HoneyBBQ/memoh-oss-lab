package transport

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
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

const (
	queryParamToken           = "token"
	queryStatusPrefix         = "?status="
	emailChangeStatusConfirm  = "confirm"
	emailChangeStatusCanceled = "canceled"
	emailChangeStatusInvalid  = "invalid"
	mediaTypeHTMLUTF8         = "text/html; charset=utf-8"
	headerContentTypeOptions  = "X-Content-Type-Options"
	headerContentSecurityPol  = "Content-Security-Policy"
	contentTypeOptionsNoSniff = "nosniff"
	emailChangeCancelCSP      = "default-src 'none'; form-action 'self'"
	emailChangeCancelFormHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Cancel Email Change</title></head><body><h1>Cancel Email Change</h1><p>Confirm cancellation of this email change request. Active sessions for the account will be revoked.</p><form method="post" action="%s"><input type="hidden" name="token" value="%s"><button type="submit">Confirm Cancel Email Change</button></form></body></html>`
)

var _ iamv1connect.AccountServiceHandler = (*AccountHandler)(nil)

// AccountHandler serves customer-plane AccountService RPCs and the public email-change cancellation page.
type AccountHandler struct {
	identity   AccountIdentityService
	factor     AccountFactorService
	federation AccountFederationService
	options    Options
}

// GetMe returns the authenticated user profile and active session step-up expiry (if any).
func (h *AccountHandler) GetMe(ctx context.Context, _ *connect.Request[iamv1.GetMeRequest]) (*connect.Response[iamv1.GetMeResponse], error) {
	ac, _ := authctx.FromContext(ctx)
	var sessionID uuid.UUID
	if ac.CredentialKind == authctx.CredentialSession {
		sessionID, _ = uuid.Parse(ac.SessionID)
	}
	out, stepUpExpiresAt, err := h.identity.GetMe(ctx, public.UserIDFromUUID(ac.ActorID), sessionID)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.GetMeResponse{
		User:            toProtoUser(out),
		StepUpExpiresAt: timestamp(stepUpExpiresAt),
	}), nil
}

// UpdateMyProfile updates the authenticated customer's display_name and/or locale.
func (h *AccountHandler) UpdateMyProfile(ctx context.Context, req *connect.Request[iamv1.UpdateMyProfileRequest]) (*connect.Response[iamv1.UpdateMyProfileResponse], error) {
	userID, err := customerUserPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.identity.UpdateMyProfile(ctx, public.UpdateMyProfileInput{
		UserID:      userID,
		DisplayName: req.Msg.DisplayName,
		Locale:      req.Msg.Locale,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.UpdateMyProfileResponse{User: toProtoUser(out)}), nil
}

// DeleteMyAccount erases the signed-in customer's credentials and clears the browser cookie.
func (h *AccountHandler) DeleteMyAccount(ctx context.Context, _ *connect.Request[iamv1.DeleteMyAccountRequest]) (*connect.Response[iamv1.DeleteMyAccountResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.identity.DeleteMyAccount(ctx, actor); err != nil {
		return nil, err
	}
	resp := sensitiveResponse(&iamv1.DeleteMyAccountResponse{})
	setCustomerSessionCookie(ctx, h.options, resp.Header(), "", time.Time{})
	return resp, nil
}

// ListSessions returns active sessions for the current customer.
func (h *AccountHandler) ListSessions(ctx context.Context, _ *connect.Request[iamv1.ListSessionsRequest]) (*connect.Response[iamv1.ListSessionsResponse], error) {
	user, id, err := sessionActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.identity.ListSessions(ctx, user, id)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListSessionsResponse{Items: mapItems(out, toProtoSession)}), nil
}

// RevokeSession revokes a session owned by the current customer.
func (h *AccountHandler) RevokeSession(ctx context.Context, req *connect.Request[iamv1.RevokeSessionRequest]) (*connect.Response[iamv1.RevokeSessionResponse], error) {
	user, current, err := sessionActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetSessionId(), "session_id")
	if err != nil {
		return nil, err
	}
	if err := h.identity.RevokeSession(ctx, user, id); err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&iamv1.RevokeSessionResponse{})
	if id == current {
		setCustomerSessionCookie(ctx, h.options, resp.Header(), "", time.Time{})
	}
	return resp, nil
}

// RevokeOtherSessions revokes all other sessions owned by the current customer.
func (h *AccountHandler) RevokeOtherSessions(ctx context.Context, _ *connect.Request[iamv1.RevokeOtherSessionsRequest]) (*connect.Response[iamv1.RevokeOtherSessionsResponse], error) {
	user, current, err := sessionActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.identity.RevokeOtherSessions(ctx, user, current); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RevokeOtherSessionsResponse{}), nil
}

// BeginPasskeyRegistration returns creation options for the current browser session.
func (h *AccountHandler) BeginPasskeyRegistration(ctx context.Context, _ *connect.Request[iamv1.BeginPasskeyRegistrationRequest]) (*connect.Response[iamv1.BeginPasskeyRegistrationResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.factor.BeginPasskeyRegistration(ctx, actor)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.BeginPasskeyRegistrationResponse{ChallengeId: out.ChallengeID.String(), OptionsJson: out.OptionsJSON}), nil
}

// FinishPasskeyRegistration returns metadata for the newly bound passkey.
func (h *AccountHandler) FinishPasskeyRegistration(ctx context.Context, req *connect.Request[iamv1.FinishPasskeyRegistrationRequest]) (*connect.Response[iamv1.FinishPasskeyRegistrationResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetChallengeId(), "challenge_id")
	if err != nil {
		return nil, err
	}
	out, err := h.factor.FinishPasskeyRegistration(ctx, actor, id, req.Msg.GetNickname(), req.Msg.GetCredentialCreationResponseJson())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.FinishPasskeyRegistrationResponse{Passkey: toProtoPasskey(out)}), nil
}

// ListPasskeys lists the current customer's passkey metadata.
func (h *AccountHandler) ListPasskeys(ctx context.Context, _ *connect.Request[iamv1.ListPasskeysRequest]) (*connect.Response[iamv1.ListPasskeysResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.factor.ListPasskeys(ctx, actor)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.ListPasskeysResponse{Items: mapItems(out, toProtoPasskey)}), nil
}

// RenamePasskey changes the label of a passkey belonging to the current customer.
func (h *AccountHandler) RenamePasskey(ctx context.Context, req *connect.Request[iamv1.RenamePasskeyRequest]) (*connect.Response[iamv1.RenamePasskeyResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetPasskeyId(), "passkey_id")
	if err != nil {
		return nil, err
	}
	out, err := h.factor.RenamePasskey(ctx, actor, id, req.Msg.GetNickname())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.RenamePasskeyResponse{Passkey: toProtoPasskey(out)}), nil
}

// DeletePasskey removes a passkey belonging to the current customer.
func (h *AccountHandler) DeletePasskey(ctx context.Context, req *connect.Request[iamv1.DeletePasskeyRequest]) (*connect.Response[iamv1.DeletePasskeyResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetPasskeyId(), "passkey_id")
	if err != nil {
		return nil, err
	}
	if err := h.factor.DeletePasskey(ctx, actor, id); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.DeletePasskeyResponse{}), nil
}

// GetMFAStatus reports the current customer's factor metadata.
func (h *AccountHandler) GetMFAStatus(ctx context.Context, _ *connect.Request[iamv1.GetMFAStatusRequest]) (*connect.Response[iamv1.GetMFAStatusResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.factor.GetMFAStatus(ctx, actor)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.GetMFAStatusResponse{
		TotpEnabled:            out.TOTPEnabled,
		PasskeyCount:           out.PasskeyCount,
		RecoveryCodesRemaining: out.RecoveryCodesRemaining,
		HasPassword:            out.HasPassword,
	}), nil
}

// BeginTOTPEnrollment returns a one-time provisioning secret with caching disabled.
func (h *AccountHandler) BeginTOTPEnrollment(ctx context.Context, _ *connect.Request[iamv1.BeginTOTPEnrollmentRequest]) (*connect.Response[iamv1.BeginTOTPEnrollmentResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.factor.BeginTOTPEnrollment(ctx, actor)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.BeginTOTPEnrollmentResponse{SecretBase32: out.SecretBase32, OtpauthUri: out.OTPAuthURI}), nil
}

// ConfirmTOTPEnrollment returns the initial set of one-time recovery codes.
func (h *AccountHandler) ConfirmTOTPEnrollment(ctx context.Context, req *connect.Request[iamv1.ConfirmTOTPEnrollmentRequest]) (*connect.Response[iamv1.ConfirmTOTPEnrollmentResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	codes, err := h.factor.ConfirmTOTPEnrollment(ctx, actor, req.Msg.GetCode())
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.ConfirmTOTPEnrollmentResponse{RecoveryCodes: codes}), nil
}

// DisableTOTP removes the customer's TOTP factor.
func (h *AccountHandler) DisableTOTP(ctx context.Context, _ *connect.Request[iamv1.DisableTOTPRequest]) (*connect.Response[iamv1.DisableTOTPResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.factor.DisableTOTP(ctx, actor); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.DisableTOTPResponse{}), nil
}

// RegenerateRecoveryCodes returns a replacement set of one-time codes.
func (h *AccountHandler) RegenerateRecoveryCodes(ctx context.Context, _ *connect.Request[iamv1.RegenerateRecoveryCodesRequest]) (*connect.Response[iamv1.RegenerateRecoveryCodesResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	codes, err := h.factor.RegenerateRecoveryCodes(ctx, actor)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.RegenerateRecoveryCodesResponse{RecoveryCodes: codes}), nil
}

// BeginStepUp returns the available reauthentication methods for this session.
func (h *AccountHandler) BeginStepUp(ctx context.Context, _ *connect.Request[iamv1.BeginStepUpRequest]) (*connect.Response[iamv1.BeginStepUpResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.factor.BeginStepUp(ctx, actor, loginClient(ctx).ClientIP)
	if err != nil {
		return nil, err
	}
	msg := &iamv1.BeginStepUpResponse{Methods: out.Methods}
	if out.EmailChallenge != nil {
		msg.ChallengeId = out.EmailChallenge.ChallengeID.String()
		msg.ExpiresAt = timestamppb.New(out.EmailChallenge.ExpiresAt)
	}
	return noStore(msg), nil
}

// VerifyStepUp submits an email OTP, TOTP, or local password proof for this session.
func (h *AccountHandler) VerifyStepUp(ctx context.Context, req *connect.Request[iamv1.VerifyStepUpRequest]) (*connect.Response[iamv1.VerifyStepUpResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	var id uuid.UUID
	if req.Msg.GetChallengeId() != "" {
		id, err = parseID(req.Msg.GetChallengeId(), "challenge_id")
		if err != nil {
			return nil, err
		}
	}
	if err := h.factor.VerifyStepUp(ctx, actor, public.StepUpProof{
		ChallengeID: id,
		OTPCode:     req.Msg.GetOtpCode(),
		TOTPCode:    req.Msg.GetTotpCode(),
		Password:    req.Msg.GetPassword(),
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.VerifyStepUpResponse{}), nil
}

// ChangePassword sets or rotates the authenticated customer's local password.
func (h *AccountHandler) ChangePassword(
	ctx context.Context,
	req *connect.Request[iamv1.ChangePasswordRequest],
) (*connect.Response[iamv1.ChangePasswordResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.identity.ChangePassword(ctx, public.ChangePasswordInput{
		Actor:               actor,
		CurrentPassword:     req.Msg.GetCurrentPassword(),
		NewPassword:         req.Msg.GetNewPassword(),
		RevokeOtherSessions: req.Msg.GetRevokeOtherSessions(),
	}); err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.ChangePasswordResponse{}), nil
}

// BeginPasskeyStepUp starts a passkey assertion for this session.
func (h *AccountHandler) BeginPasskeyStepUp(ctx context.Context, _ *connect.Request[iamv1.BeginPasskeyStepUpRequest]) (*connect.Response[iamv1.BeginPasskeyStepUpResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.factor.BeginPasskeyStepUp(ctx, actor)
	if err != nil {
		return nil, err
	}
	return noStore(&iamv1.BeginPasskeyStepUpResponse{ChallengeId: out.ChallengeID.String(), OptionsJson: out.OptionsJSON}), nil
}

// FinishPasskeyStepUp submits the passkey assertion for this session.
func (h *AccountHandler) FinishPasskeyStepUp(ctx context.Context, req *connect.Request[iamv1.FinishPasskeyStepUpRequest]) (*connect.Response[iamv1.FinishPasskeyStepUpResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetChallengeId(), "challenge_id")
	if err != nil {
		return nil, err
	}
	if err := h.factor.FinishPasskeyStepUp(ctx, actor, id, req.Msg.GetAssertionJson()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.FinishPasskeyStepUpResponse{}), nil
}

// BeginOAuthLink starts the provider ceremony for an authenticated customer.
func (h *AccountHandler) BeginOAuthLink(ctx context.Context, req *connect.Request[iamv1.BeginOAuthLinkRequest]) (*connect.Response[iamv1.BeginOAuthLinkResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.federation.BeginOAuthLink(ctx, actor, req.Msg.GetProvider(), req.Msg.GetReturnTo())
	if err != nil {
		return nil, err
	}
	resp := noStore(&iamv1.BeginOAuthLinkResponse{AuthorizeUrl: out.AuthorizeURL})
	resp.Header().Add(httpkit.HeaderSetCookie, customerCeremony.cookie(ctx, out.BrowserBinding).String())
	return resp, nil
}

// ListOAuthIdentities returns the caller's provider links without subject identifiers.
func (h *AccountHandler) ListOAuthIdentities(ctx context.Context, _ *connect.Request[iamv1.ListOAuthIdentitiesRequest]) (*connect.Response[iamv1.ListOAuthIdentitiesResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.federation.ListOAuthIdentities(ctx, actor)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.ListOAuthIdentitiesResponse{Items: mapItems(out, func(in public.OAuthIdentity) *iamv1.OAuthIdentity {
		return &iamv1.OAuthIdentity{
			Id:            in.ID.String(),
			Provider:      in.Provider,
			ProviderEmail: in.ProviderEmail,
			CreatedAt:     timestamppb.New(in.CreatedAt),
			LastUsedAt:    timestamp(in.LastUsedAt),
		}
	})}), nil
}

// UnlinkOAuthIdentity removes the caller's links to a provider.
func (h *AccountHandler) UnlinkOAuthIdentity(ctx context.Context, req *connect.Request[iamv1.UnlinkOAuthIdentityRequest]) (*connect.Response[iamv1.UnlinkOAuthIdentityResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.federation.UnlinkOAuthIdentity(ctx, actor, req.Msg.GetProvider()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&iamv1.UnlinkOAuthIdentityResponse{}), nil
}

// BeginEmailChange starts a short-lived primary email change.
func (h *AccountHandler) BeginEmailChange(ctx context.Context, req *connect.Request[iamv1.BeginEmailChangeRequest]) (*connect.Response[iamv1.BeginEmailChangeResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	out, err := h.identity.BeginEmailChange(ctx, actor, req.Msg.GetNewEmail(), httpkit.RequestMetaFromContext(ctx).ClientIP)
	if err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.BeginEmailChangeResponse{
		RequestId:                    out.RequestID.String(),
		RequiresOldEmailConfirmation: out.RequiresOldEmailConfirmation,
		ExpiresAt:                    timestamppb.New(out.ExpiresAt),
	}), nil
}

// GetPendingEmailChange returns the authenticated customer's active, unexpired email change request, if any.
func (h *AccountHandler) GetPendingEmailChange(ctx context.Context, _ *connect.Request[iamv1.GetPendingEmailChangeRequest]) (*connect.Response[iamv1.GetPendingEmailChangeResponse], error) {
	userID, err := customerUserPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	out, found, err := h.identity.GetPendingEmailChange(ctx, userID)
	if err != nil {
		return nil, err
	}
	var pending *iamv1.PendingEmailChange
	if found {
		pending = toProtoPendingEmailChange(out)
	}
	return noStore(&iamv1.GetPendingEmailChangeResponse{Pending: pending}), nil
}

// ConfirmEmailChange completes the cutover and sends the rotated cookie only to the current browser.
func (h *AccountHandler) ConfirmEmailChange(ctx context.Context, req *connect.Request[iamv1.ConfirmEmailChangeRequest]) (*connect.Response[iamv1.ConfirmEmailChangeResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	id, err := parseID(req.Msg.GetRequestId(), "request_id")
	if err != nil {
		return nil, err
	}
	out, err := h.identity.ConfirmEmailChange(ctx, actor, public.EmailChangeProof{
		RequestID: id,
		NewCode:   req.Msg.GetNewEmailCode(),
		OldCode:   req.Msg.GetOldEmailCode(),
	})
	if err != nil {
		return nil, err
	}
	resp := sensitiveResponse(&iamv1.ConfirmEmailChangeResponse{})
	setCustomerSessionCookie(ctx, h.options, resp.Header(), out.Token, out.ExpiresAt)
	return resp, nil
}

// AbortPendingEmailChange cancels the caller's own pending email change without revoking active sessions.
func (h *AccountHandler) AbortPendingEmailChange(ctx context.Context, _ *connect.Request[iamv1.AbortPendingEmailChangeRequest]) (*connect.Response[iamv1.AbortPendingEmailChangeResponse], error) {
	actor, err := factorActor(ctx)
	if err != nil {
		return nil, err
	}
	if err := h.identity.AbortPendingEmailChange(ctx, actor); err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.AbortPendingEmailChangeResponse{}), nil
}

// CancelEmailChange redeems a private capability mailed to the previous primary address.
func (h *AccountHandler) CancelEmailChange(ctx context.Context, req *connect.Request[iamv1.CancelEmailChangeRequest]) (*connect.Response[iamv1.CancelEmailChangeResponse], error) {
	if err := h.identity.CancelEmailChange(ctx, req.Msg.GetCancelToken(), httpkit.RequestMetaFromContext(ctx).ClientIP); err != nil {
		return nil, err
	}
	return sensitiveResponse(&iamv1.CancelEmailChangeResponse{}), nil
}

func (h *AccountHandler) registerEmailChangeCancelPage(router *httpkit.Router) {
	if router == nil || h.identity == nil {
		return
	}
	cancelPath := h.options.emailChangeCancelPath()
	router.RegisterRawHTTP(httpkit.RawRouteSpec{
		OperationID: "iam-email-change-cancel-page",
		Method:      http.MethodGet,
		Path:        cancelPath,
	}, authctx.Public, func(w http.ResponseWriter, r *http.Request) {
		h.handleEmailChangeCancelGet(w, r, cancelPath)
	})
	router.RegisterRawHTTP(httpkit.RawRouteSpec{
		OperationID: "iam-email-change-cancel-submit",
		Method:      http.MethodPost,
		Path:        cancelPath,
	}, authctx.Public, func(w http.ResponseWriter, r *http.Request) {
		h.handleEmailChangeCancelPost(w, r)
	})
}

func (h *AccountHandler) handleEmailChangeCancelGet(w http.ResponseWriter, r *http.Request, cancelPath string) {
	w.Header().Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	w.Header().Set(httpkit.HeaderReferrerPolicy, httpkit.ReferrerPolicyNoReferrer)
	w.Header().Set(headerContentTypeOptions, contentTypeOptionsNoSniff)
	w.Header().Set(headerContentSecurityPol, emailChangeCancelCSP)

	token := strings.TrimSpace(r.URL.Query().Get(queryParamToken))
	if token == "" {
		// Fragment-bound email links (#token) never send the secret on GET previews.
		loc := h.options.FrontendBaseURL + h.options.emailChangeResultPath() + queryStatusPrefix + emailChangeStatusConfirm
		http.Redirect(w, r, loc, http.StatusSeeOther)
		return
	}
	if !public.IsEmailChangeCancelTokenShape(token) {
		httpkit.WriteError(r.Context(), w, invalid("invalid email change cancel token"))
		return
	}
	w.Header().Set(httpkit.HeaderContentType, mediaTypeHTMLUTF8)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, emailChangeCancelFormHTML, html.EscapeString(cancelPath), html.EscapeString(token))
}

func (h *AccountHandler) handleEmailChangeCancelPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set(httpkit.HeaderCacheControl, httpkit.CacheControlNoStore)
	w.Header().Set(httpkit.HeaderReferrerPolicy, httpkit.ReferrerPolicyNoReferrer)

	media, _, mediaErr := mime.ParseMediaType(r.Header.Get(httpkit.HeaderContentType))
	if mediaErr != nil {
		httpkit.WriteError(ctx, w, invalid("unsupported content type"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormPostBodyBytes)
	switch media {
	case httpkit.MediaTypeFormURLEncoded:
		h.handleEmailChangeCancelFormPost(ctx, w, r)
	case httpkit.MediaTypeJSON:
		h.handleEmailChangeCancelJSONPost(ctx, w, r)
	default:
		httpkit.WriteError(ctx, w, invalid("unsupported content type"))
	}
}

func (h *AccountHandler) handleEmailChangeCancelFormPost(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		if _, isMax := errors.AsType[*http.MaxBytesError](err); isMax {
			httpkit.WriteError(ctx, w, err)
			return
		}
		httpkit.WriteError(ctx, w, invalid("invalid form body"))
		return
	}
	status := emailChangeStatusCanceled
	if err := h.identity.CancelEmailChange(ctx, strings.TrimSpace(r.PostForm.Get(queryParamToken)), httpkit.RequestMetaFromContext(ctx).ClientIP); err != nil {
		status = emailChangeStatusInvalid
	}
	loc := h.options.FrontendBaseURL + h.options.emailChangeResultPath() + queryStatusPrefix + status
	http.Redirect(w, r, loc, http.StatusSeeOther)
}

func (h *AccountHandler) handleEmailChangeCancelJSONPost(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	token, err := parseEmailChangeCancelJSON(r.Body)
	if err != nil {
		httpkit.WriteError(ctx, w, err)
		return
	}
	if err := h.identity.CancelEmailChange(ctx, token, httpkit.RequestMetaFromContext(ctx).ClientIP); err != nil {
		httpkit.WriteError(ctx, w, err)
		return
	}
	httpkit.WriteJSON(w, http.StatusOK, map[string]string{"status": emailChangeStatusCanceled})
}

func parseEmailChangeCancelJSON(body io.Reader) (string, error) {
	var payload struct {
		Token string `json:"token"`
	}
	if err := json.UnmarshalRead(body, &payload, json.RejectUnknownMembers(true)); err != nil {
		if _, isMax := errors.AsType[*http.MaxBytesError](err); isMax {
			return "", err
		}
		return "", apperr.Wrap(err, apperr.KindInvalidInput, public.CodeInvalidInput, "invalid JSON body")
	}
	return strings.TrimSpace(payload.Token), nil
}
