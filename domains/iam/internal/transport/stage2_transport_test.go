package transport_test

import (
	"net/http"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/authctx/authctxtest"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit/rpckittest"
)

func TestPasswordStepUpManualInviteAndDisabledEmailChangeCancelRoute(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC)
	userID := public.NewUserID()
	teamID := public.NewTeamID()
	sessID := uuid.NewV4()
	sessionToken := strings.Repeat("S", public.SessionTokenLength)

	stub := &stubTransportService{
		loginResult: public.LoginResult{
			Outcome: public.LoginAuthenticated,
			User:    public.User{ID: userID, Email: "owner@example.com", DisplayName: "Owner", Status: public.UserActive, CreatedAt: now},
			Teams: []public.Membership{{
				Team:   public.Team{ID: teamID, Slug: "workspace", DisplayName: "Workspace", Status: public.TeamActive, CreatedAt: now},
				Member: public.TeamMember{TeamID: teamID, UserID: userID, Role: public.RoleOwner, JoinedAt: now},
			}},
			Session:      public.Session{ID: sessID, UserID: userID, ExpiresAt: now.Add(24 * time.Hour)},
			SessionToken: sessionToken,
		},
		mfaStatus:          public.MFAStatus{TOTPEnabled: false, PasskeyCount: 0, HasPassword: true},
		inviteDeliveryMode: public.InvitationDeliveryModeManualLink,
		manualInvitePath:   "/teams/invites/mc_inv_manual_token_123",
	}

	h := transport.New(stub.services(nil), transport.Options{
		SessionCookieName:  "__Host-memoh_sid",
		FrontendBaseURL:    "https://app.example.com",
		EmailChangeEnabled: false,
	})
	custAuth := authctxtest.Customer(userID.UUID(), teamID.UUID(), public.PermissionsForRole(public.RoleOwner)...)
	custAuth.CredentialKind = authctx.CredentialSession
	custAuth.SessionID = sessID.String()
	srv := rpckittest.NewEdgeServer(t, h.RegisterPublic,
		rpckittest.WithPlane(commonv1.Plane_PLANE_CUSTOMER),
		rpckittest.WithHeaderAuth("Authorization", map[string]authctx.AuthContext{
			"Bearer sess": custAuth,
		}),
	)

	authClient := iamv1connect.NewAuthServiceClient(srv.Client(), srv.URL())
	acctClient := iamv1connect.NewAccountServiceClient(srv.Client(), srv.URL())
	teamClient := iamv1connect.NewTeamServiceClient(srv.Client(), srv.URL())

	// 1. RegisterWithPassword sets session cookie and Cache-Control: no-store on AUTHENTICATED.
	regResp, err := authClient.RegisterWithPassword(t.Context(), connect.NewRequest(&iamv1.RegisterWithPasswordRequest{
		Email:       "owner@example.com",
		Password:    "correct horse battery staple",
		DisplayName: "Owner",
	}))
	if err != nil {
		t.Fatalf("RegisterWithPassword RPC failed: %v", err)
	}
	if regResp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED ||
		regResp.Msg.GetActiveTeamId() != teamID.String() ||
		regResp.Header().Get(httpkit.HeaderCacheControl) != httpkit.CacheControlNoStore ||
		!strings.Contains(strings.Join(regResp.Header().Values(httpkit.HeaderSetCookie), ";"), sessionToken) {
		t.Fatalf("unexpected RegisterWithPassword response: msg=%+v headers=%+v", regResp.Msg, regResp.Header())
	}

	// 2. RegisterWithPassword INVITE_REQUIRED emits no cookie.
	stub.loginResult = public.LoginResult{Outcome: public.LoginInviteRequired}
	invReqResp, err := authClient.RegisterWithPassword(t.Context(), connect.NewRequest(&iamv1.RegisterWithPasswordRequest{
		Email:    "stranger@example.com",
		Password: "correct horse battery staple",
	}))
	if err != nil || invReqResp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED ||
		len(invReqResp.Header().Values(httpkit.HeaderSetCookie)) != 0 {
		t.Fatalf("unexpected INVITE_REQUIRED response: msg=%+v cookies=%v err=%v", invReqResp.Msg, invReqResp.Header().Values(httpkit.HeaderSetCookie), err)
	}

	// 3. LoginWithPassword MFA_REQUIRED returns ticket and methods with no-store.
	stub.loginResult = public.LoginResult{
		Outcome:    public.LoginMFARequired,
		MFATicket:  "mc_mfa_ticket_123",
		MFAMethods: []string{"totp", "recovery_code"},
	}
	loginResp, err := authClient.LoginWithPassword(t.Context(), connect.NewRequest(&iamv1.LoginWithPasswordRequest{
		Email:    "owner@example.com",
		Password: "correct horse battery staple",
	}))
	if err != nil || loginResp.Msg.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_MFA_REQUIRED || loginResp.Msg.GetMfaTicket() != "mc_mfa_ticket_123" {
		t.Fatalf("unexpected LoginWithPassword MFA response: msg=%+v err=%v", loginResp.Msg, err)
	}

	// 4. GetMFAStatus exposes has_password=true; VerifyStepUp forwards Password; ChangePassword forwards fields.
	mfaReq := connect.NewRequest(&iamv1.GetMFAStatusRequest{})
	mfaReq.Header().Set("Authorization", "Bearer sess")
	mfaStatusResp, err := acctClient.GetMFAStatus(t.Context(), mfaReq)
	if err != nil || !mfaStatusResp.Msg.GetHasPassword() {
		t.Fatalf("GetMFAStatus = (%+v, %v), want has_password=true", mfaStatusResp, err)
	}

	stepReq := connect.NewRequest(&iamv1.VerifyStepUpRequest{Password: "step-up-password-value"})
	stepReq.Header().Set("Authorization", "Bearer sess")
	if _, stepErr := acctClient.VerifyStepUp(t.Context(), stepReq); stepErr != nil {
		t.Fatalf("VerifyStepUp(password) RPC failed: %v", stepErr)
	}
	if stub.lastStepUpProof.Password != "step-up-password-value" {
		t.Fatalf("VerifyStepUp did not forward password proof: %+v", stub.lastStepUpProof)
	}

	curPW := "old-password-value"
	cpReq := connect.NewRequest(&iamv1.ChangePasswordRequest{
		CurrentPassword:     &curPW,
		NewPassword:         "brand new passphrase value",
		RevokeOtherSessions: true,
	})
	cpReq.Header().Set("Authorization", "Bearer sess")
	if _, cpErr := acctClient.ChangePassword(t.Context(), cpReq); cpErr != nil {
		t.Fatalf("ChangePassword RPC failed: %v", cpErr)
	}
	if stub.lastChangePWIn.CurrentPassword != curPW || !stub.lastChangePWIn.RevokeOtherSessions {
		t.Fatalf("ChangePassword did not forward input: %+v", stub.lastChangePWIn)
	}

	// 5. CreateTeamInvitation and ResendTeamInvitation forward MANUAL_LINK + ManualInvitePath with Cache-Control: no-store.
	ciReq := connect.NewRequest(&iamv1.CreateTeamInvitationRequest{Email: "guest@example.com", Role: "MEMBER"})
	ciReq.Header().Set("Authorization", "Bearer sess")
	ciResp, err := teamClient.CreateTeamInvitation(t.Context(), ciReq)
	if err != nil || ciResp.Msg.GetDeliveryMode() != iamv1.InvitationDeliveryMode_INVITATION_DELIVERY_MODE_MANUAL_LINK ||
		ciResp.Msg.GetManualInvitePath() != stub.manualInvitePath ||
		ciResp.Header().Get(httpkit.HeaderCacheControl) != httpkit.CacheControlNoStore {
		t.Fatalf("unexpected CreateTeamInvitation response: msg=%+v headers=%+v err=%v", ciResp, ciResp.Header(), err)
	}

	riReq := connect.NewRequest(&iamv1.ResendTeamInvitationRequest{InvitationId: uuid.NewV7().String(), Locale: "en-US"})
	riReq.Header().Set("Authorization", "Bearer sess")
	riResp, err := teamClient.ResendTeamInvitation(t.Context(), riReq)
	if err != nil || riResp.Msg.GetDeliveryMode() != iamv1.InvitationDeliveryMode_INVITATION_DELIVERY_MODE_MANUAL_LINK ||
		riResp.Msg.GetManualInvitePath() != stub.manualInvitePath ||
		riResp.Header().Get(httpkit.HeaderCacheControl) != httpkit.CacheControlNoStore {
		t.Fatalf("unexpected ResendTeamInvitation response: msg=%+v headers=%+v err=%v", riResp, riResp.Header(), err)
	}

	// 6. When EmailChangeEnabled == false (no Mailer), /auth/email-change/cancel MUST NOT be mounted (404).
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req, _ := http.NewRequestWithContext(t.Context(), method, srv.URL()+public.EmailChangeCancelPath, nil)
		res, reqErr := srv.Client().Do(req)
		if reqErr != nil {
			t.Fatalf("%s email-change cancel failed: %v", method, reqErr)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s with EmailChangeEnabled=false status=%d, want 404", method, public.EmailChangeCancelPath, res.StatusCode)
		}
	}
}
