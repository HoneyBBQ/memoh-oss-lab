package transport_test

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/internal/transport"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/apperr"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

type stubIdentityProvider struct {
	name            string
	plane           iamspi.IdentityPlane
	callbackMethod  string
	crossSitePost   bool
	authorizeOrigin string
	hintsFn         func(params map[string]string) map[string]string
}

type hardeningStubService struct {
	transport.AuthIdentityService
	transport.AuthFactorService
	transport.AuthFederationService
	transport.AccountIdentityService
	transport.TeamService
	transport.AdminAuthService
	transport.StaffAuthService

	lastSecIn          ports.AdminListAuthSecurityEventsInput
	lastWaitlistIn     public.ListWaitlistInput
	transferCalls      int
	cancelCalls        int
	lastCancelToken    string
	cancelErr          error
	lastOAuthIn        public.OAuthCallbackInput
	oauthResult        public.OAuthLogin
	lastStaffProvider  string
	lastStaffIn        public.OAuthCallbackInput
	staffStartURLByPrv map[string]string
	staffLoginResult   public.StaffLogin
	lastMFATicket      string
	lastPasskeyMFATk   string
	loginResult        public.LoginResult
}

func (p stubIdentityProvider) Name() string                      { return p.name }
func (p stubIdentityProvider) Plane() iamspi.IdentityPlane       { return p.plane }
func (p stubIdentityProvider) CallbackMethod() string            { return p.callbackMethod }
func (p stubIdentityProvider) AllowsCrossSitePost() bool         { return p.crossSitePost }
func (p stubIdentityProvider) AuthoritativeEmail() bool          { return true }
func (p stubIdentityProvider) AllowsAutoLink() bool              { return true }
func (p stubIdentityProvider) AllowedAuthorizeOrigins() []string { return []string{p.authorizeOrigin} }

func (p stubIdentityProvider) ExtractCallbackHints(params map[string]string) map[string]string {
	if p.hintsFn != nil {
		return p.hintsFn(params)
	}
	return nil
}

func (p stubIdentityProvider) AuthURL(_ context.Context, _, _, _ string) (string, error) {
	return p.authorizeOrigin + "/authorize", nil
}

func (p stubIdentityProvider) Exchange(_ context.Context, _, _, _ string) (iamspi.ExternalAuthIdentity, error) {
	return iamspi.ExternalAuthIdentity{}, nil
}

func (s *hardeningStubService) ListAuthSecurityEvents(_ context.Context, in ports.AdminListAuthSecurityEventsInput) (ports.AdminListAuthSecurityEventsResult, error) {
	s.lastSecIn = in
	return ports.AdminListAuthSecurityEventsResult{}, nil
}

func (s *hardeningStubService) ListWaitlistEntries(_ context.Context, in public.ListWaitlistInput) (public.ListWaitlistResult, error) {
	s.lastWaitlistIn = in
	return public.ListWaitlistResult{NextPageToken: "wl-next"}, nil
}

func (s *hardeningStubService) TransferOwnership(_ context.Context, in public.TeamMemberInput) (public.TeamMember, error) {
	s.transferCalls++
	return public.TeamMember{TeamID: in.TeamID, UserID: in.UserID, Role: public.RoleOwner, JoinedAt: time.Now().UTC()}, nil
}

func (s *hardeningStubService) CancelEmailChange(_ context.Context, token, _ string) error {
	s.cancelCalls++
	s.lastCancelToken = token
	return s.cancelErr
}

func (s *hardeningStubService) FinishOAuth(_ context.Context, in public.OAuthCallbackInput) (public.OAuthLogin, bool, error) {
	s.lastOAuthIn = in
	return s.oauthResult, true, nil
}

func (s *hardeningStubService) StartStaffAuth(_ context.Context, providerName, _ string) (public.OAuthStart, error) {
	s.lastStaffProvider = providerName
	return public.OAuthStart{
		AuthorizeURL:   s.staffStartURLByPrv[providerName],
		BrowserBinding: "staff-binding-token-123456789012",
	}, nil
}

func (s *hardeningStubService) FinishStaffOIDC(_ context.Context, in public.OAuthCallbackInput) (public.StaffLogin, bool, error) {
	s.lastStaffIn = in
	return s.staffLoginResult, true, nil
}

func (s *hardeningStubService) VerifyMFAChallenge(_ context.Context, proof public.MFAProof, _ public.LoginClient) (public.LoginResult, error) {
	s.lastMFATicket = proof.Ticket
	if proof.Ticket == "" {
		return public.LoginResult{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid MFA challenge")
	}
	return s.loginResult, nil
}

func (s *hardeningStubService) BeginPasskeyMFAChallenge(_ context.Context, ticket, _ string) (public.WebAuthnOptions, error) {
	s.lastPasskeyMFATk = ticket
	if ticket == "" {
		return public.WebAuthnOptions{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid MFA challenge")
	}
	return public.WebAuthnOptions{ChallengeID: uuid.NewV4(), OptionsJSON: `{}`}, nil
}

func (s *hardeningStubService) FinishPasskeyMFAChallenge(_ context.Context, ticket string, _ uuid.UUID, _ string, _ public.LoginClient) (public.LoginResult, error) {
	s.lastPasskeyMFATk = ticket
	if ticket == "" {
		return public.LoginResult{}, apperr.New(apperr.KindUnauthenticated, public.CodeMFAInvalid, "invalid MFA challenge")
	}
	return s.loginResult, nil
}

func (s *hardeningStubService) services(providers *iamspi.IdentityProviderRegistry) transport.Services {
	return transport.Services{
		AuthIdentity:    s,
		AuthFactor:      s,
		AuthFederation:  s,
		AccountIdentity: s,
		Team:            s,
		AdminAuth:       s,
		StaffAuth:       s,
		Providers:       providers,
	}
}

func TestListAuthSecurityEventsTypeIDAndUUIDParsingAndWaitlistFilters(t *testing.T) {
	t.Parallel()

	stub := &hardeningStubService{}
	h := transport.New(stub.services(nil), transport.Options{})
	adminReg, adminRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF), httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)
	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(adminRouter, httpkit.DefaultEdgeConfig(), httpkit.AuthenticatorFunc(func(*http.Request) (authctx.AuthContext, error) {
		return authctx.AuthContext{Plane: authctx.PlaneStaff, ActorID: uuid.NewV7(), Permissions: []authctx.Permission{authctx.StaffReadOnly}}, nil
	}), nil))
	srv.Start()

	client := iamadminv1connect.NewAuthServiceClient(srv.Client(), srv.URL)
	userID := public.NewUserID()
	teamID := public.NewTeamID()

	// Prefixed TypeIDs succeed.
	if _, err := client.ListAuthSecurityEvents(t.Context(), connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{
		ActorId: userID.String(), ContextTeamId: teamID.String(), Actions: []string{"iam.session.authenticated"}, Outcomes: []string{"success"},
		Limit: 10, PageToken: "sec-1", Reason: "audit ticket #200",
	})); err != nil {
		t.Fatalf("TypeID ListAuthSecurityEvents failed: %v", err)
	}
	if stub.lastSecIn.ActorID == nil || *stub.lastSecIn.ActorID != userID.UUID() ||
		stub.lastSecIn.ContextTeamID == nil || *stub.lastSecIn.ContextTeamID != teamID.UUID() ||
		stub.lastSecIn.Cursor != "sec-1" || stub.lastSecIn.Reason != "audit ticket #200" {
		t.Fatalf("unexpected TypeID filter/reason: %+v", stub.lastSecIn)
	}

	// Raw UUIDs also succeed (e.g. staff actor ID or raw team UUID).
	staffUUID := uuid.NewV7()
	if _, err := client.ListAuthSecurityEvents(t.Context(), connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{
		ActorId: staffUUID.String(), ContextTeamId: teamID.UUID().String(), Limit: 5, Reason: "audit ticket #201",
	})); err != nil {
		t.Fatalf("raw UUID ListAuthSecurityEvents failed: %v", err)
	}
	if stub.lastSecIn.ActorID == nil || *stub.lastSecIn.ActorID != staffUUID || stub.lastSecIn.ContextTeamID == nil || *stub.lastSecIn.ContextTeamID != teamID.UUID() {
		t.Fatalf("unexpected raw UUID filter: %+v", stub.lastSecIn)
	}

	// Cross-prefix TypeIDs and malformed IDs fail closed.
	for _, tc := range []struct {
		name    string
		actorID string
		teamID  string
	}{
		{"team prefix as actor", teamID.String(), ""},
		{"user prefix as team", "", userID.String()},
		{"garbage actor", "not-an-id", ""},
		{"garbage team", "", "not-an-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.ListAuthSecurityEvents(t.Context(), connect.NewRequest(&iamadminv1.ListAuthSecurityEventsRequest{
				ActorId: tc.actorID, ContextTeamId: tc.teamID, Reason: "audit ticket #202",
			}))
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("expected CodeInvalidArgument for %s, got %v", tc.name, err)
			}
		})
	}

	// ListWaitlistEntries forwards statuses, query, page_token, limit, and reason verbatim.
	wlResp, err := client.ListWaitlistEntries(t.Context(), connect.NewRequest(&iamadminv1.ListWaitlistEntriesRequest{
		Statuses: []string{"WAITING"}, Query: "ada", Limit: 20, PageToken: "wl-0", Reason: "waitlist triage #203",
	}))
	if err != nil {
		t.Fatalf("ListWaitlistEntries failed: %v", err)
	}
	if wlResp.Msg.GetNextPageToken() != "wl-next" || stub.lastWaitlistIn.Reason != "waitlist triage #203" ||
		len(stub.lastWaitlistIn.Statuses) != 1 || stub.lastWaitlistIn.Statuses[0] != public.WaitlistWaiting ||
		stub.lastWaitlistIn.Query != "ada" || stub.lastWaitlistIn.Limit != 20 || stub.lastWaitlistIn.PageToken != "wl-0" {
		t.Fatalf("unexpected ListWaitlistInput/Response: in=%+v resp=%+v", stub.lastWaitlistIn, wlResp.Msg)
	}
}

func TestTransferTeamOwnershipForbidsPATAndAllowsBrowserSession(t *testing.T) {
	t.Parallel()

	stub := &hardeningStubService{}
	h := transport.New(stub.services(nil), transport.Options{})
	pubReg, pubRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER), httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)

	teamID := public.NewTeamID()
	ownerID := public.NewUserID()
	targetID := public.NewUserID()
	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(pubRouter, httpkit.DefaultEdgeConfig(), httpkit.AuthenticatorFunc(func(r *http.Request) (authctx.AuthContext, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer pat":
			return authctx.AuthContext{
				Plane: authctx.PlaneMachine, CredentialKind: authctx.CredentialPAT,
				ActorID: ownerID.UUID(), TeamID: teamID.UUID(),
				Permissions: public.PermissionsForRole(public.RoleOwner),
			}, nil
		case "Bearer browser":
			return authctx.AuthContext{
				Plane: authctx.PlaneCustomer, CredentialKind: authctx.CredentialSession,
				ActorID: ownerID.UUID(), TeamID: teamID.UUID(), SessionID: uuid.NewV7().String(),
				Permissions: public.PermissionsForRole(public.RoleOwner),
			}, nil
		default:
			return authctx.AuthContext{Plane: authctx.PlaneAnonymous}, nil
		}
	}), nil))
	srv.Start()

	client := iamv1connect.NewTeamServiceClient(srv.Client(), srv.URL)

	patReq := connect.NewRequest(&iamv1.TransferTeamOwnershipRequest{UserId: targetID.String()})
	patReq.Header().Set("Authorization", "Bearer pat")
	_, err := client.TransferTeamOwnership(t.Context(), patReq)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("PAT TransferTeamOwnership code = %v, want PermissionDenied", connect.CodeOf(err))
	}
	if stub.transferCalls != 0 {
		t.Fatalf("expected 0 service calls for PAT, got %d", stub.transferCalls)
	}

	browserReq := connect.NewRequest(&iamv1.TransferTeamOwnershipRequest{UserId: targetID.String()})
	browserReq.Header().Set("Authorization", "Bearer browser")
	resp, err := client.TransferTeamOwnership(t.Context(), browserReq)
	if err != nil || resp.Msg.GetMember().GetUserId() != targetID.String() || stub.transferCalls != 1 {
		t.Fatalf("browser TransferTeamOwnership failed: resp=%+v calls=%d err=%v", resp, stub.transferCalls, err)
	}
}

func TestEmailChangeCancelGetIsNonMutatingAndPostCancels(t *testing.T) {
	t.Parallel()

	validToken, _, _, err := crypto.GenerateStructuredToken("mc_ecc", 32)
	if err != nil {
		t.Fatal(err)
	}
	stub := &hardeningStubService{}
	h := transport.New(stub.services(nil), transport.Options{
		FrontendBaseURL: "https://app.example.com",
	})
	pubReg, pubRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER), httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)

	srv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(pubRouter, httpkit.DefaultEdgeConfig(), nil, nil))
	srv.Start()
	noRedirect := &http.Client{
		Transport:     srv.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. GET without token redirects to frontend confirmation page without mutating DB.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+public.EmailChangeCancelPath, nil)
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "https://app.example.com/settings/email-change?status=confirm" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("unexpected fragment-preview GET response: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}
	if stub.cancelCalls != 0 {
		t.Fatalf("GET without token mutated state: cancelCalls=%d", stub.cancelCalls)
	}

	// 2. GET with malformed token returns 400 without mutating DB.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+public.EmailChangeCancelPath+"?token=bad-token", nil)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || stub.cancelCalls != 0 {
		t.Fatalf("GET invalid token status=%d cancelCalls=%d, want 400 and 0", res.StatusCode, stub.cancelCalls)
	}

	// 3. GET with valid token renders HTML POST confirmation form WITHOUT mutating DB.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+public.EmailChangeCancelPath+"?token="+url.QueryEscape(validToken), nil)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	body := string(bodyBytes)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(body, `<form method="post"`) || !strings.Contains(body, validToken) {
		t.Fatalf("GET valid token unexpected response: status=%d ct=%q body=%q", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	if stub.cancelCalls != 0 {
		t.Fatalf("GET with valid token MUST NOT revoke sessions or mutate state: cancelCalls=%d", stub.cancelCalls)
	}

	// 4. POST form-urlencoded executes CancelEmailChange and redirects 303 to canceled result page.
	form := url.Values{"token": {validToken}}.Encode()
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+public.EmailChangeCancelPath, strings.NewReader(form))
	req.Header.Set("Content-Type", httpkit.MediaTypeFormURLEncoded)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "https://app.example.com/settings/email-change?status=canceled" {
		t.Fatalf("POST form unexpected response: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}
	if stub.cancelCalls != 1 || stub.lastCancelToken != validToken {
		t.Fatalf("POST form did not invoke CancelEmailChange with token: calls=%d token=%q", stub.cancelCalls, stub.lastCancelToken)
	}

	// 5. POST JSON executes CancelEmailChange and returns 200 JSON.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+public.EmailChangeCancelPath, strings.NewReader(`{"token":"`+validToken+`"}`))
	req.Header.Set("Content-Type", httpkit.MediaTypeJSON)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var jsonOut map[string]string
	if decErr := json.UnmarshalRead(res.Body, &jsonOut); decErr != nil {
		t.Fatal(decErr)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || jsonOut["status"] != "canceled" || stub.cancelCalls != 2 {
		t.Fatalf("POST JSON unexpected response: status=%d body=%+v calls=%d", res.StatusCode, jsonOut, stub.cancelCalls)
	}

	// 6. POST form with invalid/failing service redirects to ?status=invalid; POST JSON returns error status.
	stub.cancelErr = apperr.New(apperr.KindInvalidInput, public.CodeInvalidInput, "invalid email change cancel token")
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+public.EmailChangeCancelPath, strings.NewReader(url.Values{"token": {"bad"}}.Encode()))
	req.Header.Set("Content-Type", httpkit.MediaTypeFormURLEncoded)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "https://app.example.com/settings/email-change?status=invalid" {
		t.Fatalf("POST invalid form unexpected response: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+public.EmailChangeCancelPath, strings.NewReader(`{"token":"bad"}`))
	req.Header.Set("Content-Type", httpkit.MediaTypeJSON)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST invalid JSON status = %d, want 400", res.StatusCode)
	}
}

func TestDynamicSPIOAuthRoutesAndMFATicketCookieFallback(t *testing.T) {
	t.Parallel()

	mfaTicket, _, _, err := crypto.GenerateStructuredToken("mc_mfa", 32)
	if err != nil {
		t.Fatal(err)
	}
	user := public.User{ID: public.NewUserID(), Email: "mfa@example.com"}
	sessionToken := strings.Repeat("M", public.SessionTokenLength)

	providers, err := iamspi.NewIdentityProviderRegistry(
		stubIdentityProvider{
			name:            "custom_oidc",
			plane:           iamspi.IdentityPlaneCustomer,
			callbackMethod:  http.MethodGet,
			authorizeOrigin: "https://idp.example.test",
		},
		stubIdentityProvider{
			name:            "form_post_idp",
			plane:           iamspi.IdentityPlaneCustomer,
			callbackMethod:  http.MethodPost,
			crossSitePost:   true,
			authorizeOrigin: "https://form.example.test",
			hintsFn: func(params map[string]string) map[string]string {
				return map[string]string{iamspi.CallbackHintDisplayName: params["profile_name"]}
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name           string
		tls            bool
		wantCookieName string
	}{
		{"https_host_cookie", true, public.HostMFATicketCookieName},
		{"local_http_cookie", false, public.LocalMFATicketCookieName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := &hardeningStubService{
				oauthResult: public.OAuthLogin{
					LoginResult: public.LoginResult{
						Outcome:    public.LoginMFARequired,
						MFATicket:  mfaTicket,
						MFAMethods: []string{"totp", "passkey"},
					},
				},
				loginResult: public.LoginResult{
					Outcome:      public.LoginAuthenticated,
					User:         user,
					Session:      public.Session{ID: uuid.NewV7(), ExpiresAt: time.Now().UTC().Add(time.Hour)},
					SessionToken: sessionToken,
				},
			}
			h := transport.New(stub.services(providers), transport.Options{
				FrontendBaseURL: "https://app.example.com",
				MFATicketTTL:    5 * time.Minute,
			})
			pubReg, pubRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER), httpkit.NewRouter()
			h.RegisterPublic(pubReg, pubRouter)

			edgeCfg := httpkit.DefaultEdgeConfig()
			edgeCfg.AllowLocalPlainHTTP = !tc.tls
			edge := httpkit.EdgeMiddleware(pubRouter, edgeCfg, nil, nil)
			srv := httptest.NewTestServer(t, edge)
			if tc.tls {
				srv.StartTLS()
			} else {
				srv.Start()
			}

			noRedirect := &http.Client{
				Transport:     srv.Client().Transport,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}

			// 1. GET SPI provider redirects to /login/mfa?methods=totp%2Cpasskey (P1-13) with HttpOnly MFA ticket cookie.
			cbReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+transport.CustomerOAuthPath+"/custom_oidc/callback?state=st&code=cd", nil)
			cbRes, cbErr := noRedirect.Do(cbReq)
			if cbErr != nil {
				t.Fatal(cbErr)
			}
			_ = cbRes.Body.Close()

			if cbRes.StatusCode != http.StatusSeeOther {
				t.Fatalf("callback status = %d, want 303", cbRes.StatusCode)
			}
			loc, parseErr := url.Parse(cbRes.Header.Get("Location"))
			if parseErr != nil || loc.Path != "/login/mfa" || loc.Query().Get("methods") != "totp,passkey" || strings.Contains(loc.RawQuery, mfaTicket) {
				t.Fatalf("unexpected OAuth MFA redirect: %q", cbRes.Header.Get("Location"))
			}

			var mfaCookie *http.Cookie
			for _, c := range cbRes.Cookies() {
				if c.Name == tc.wantCookieName {
					mfaCookie = c
					break
				}
			}
			if mfaCookie == nil || mfaCookie.Value != mfaTicket || !mfaCookie.HttpOnly ||
				mfaCookie.Secure != tc.tls || mfaCookie.SameSite != http.SameSiteLaxMode ||
				mfaCookie.Path != "/" || mfaCookie.MaxAge != 300 {
				t.Fatalf("unexpected MFA ticket cookie: %+v", mfaCookie)
			}

			// 2. Cross-site form_post SPI provider extracts DisplayName hint polymorphically without vendor branching.
			formBody := url.Values{"state": {"st2"}, "code": {"cd2"}, "profile_name": {"Grace Hopper"}}.Encode()
			postReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+transport.CustomerOAuthPath+"/form_post_idp/callback", strings.NewReader(formBody))
			postReq.Header.Set("Content-Type", httpkit.MediaTypeFormURLEncoded)
			postReq.Header.Set("Origin", "https://form.example.test")
			postRes, postErr := noRedirect.Do(postReq)
			if postErr != nil {
				t.Fatal(postErr)
			}
			_ = postRes.Body.Close()
			if postRes.StatusCode != http.StatusSeeOther || stub.lastOAuthIn.Provider != "form_post_idp" || stub.lastOAuthIn.DisplayName != "Grace Hopper" {
				t.Fatalf("form_post SPI callback failed: status=%d input=%+v", postRes.StatusCode, stub.lastOAuthIn)
			}

			// 3. VerifyMFAChallenge reads ticket from CeremonyCookie context fallback and clears cookie on consume.
			ctx := httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: !tc.tls})
			ctx = httpkit.WithCeremonyCookies(ctx, map[string]string{tc.wantCookieName: mfaTicket})
			verifyResp, verifyErr := h.Auth.VerifyMFAChallenge(ctx, connect.NewRequest(&iamv1.VerifyMFAChallengeRequest{TotpCode: "123456"}))
			if verifyErr != nil || stub.lastMFATicket != mfaTicket {
				t.Fatalf("VerifyMFAChallenge cookie fallback failed: ticket=%q err=%v", stub.lastMFATicket, verifyErr)
			}
			cleared := (&http.Response{Header: verifyResp.Header()}).Cookies()
			var clearedMFA bool
			for _, c := range cleared {
				if c.Name == tc.wantCookieName && c.Value == "" && c.MaxAge == -1 {
					clearedMFA = true
				}
			}
			if !clearedMFA {
				t.Fatalf("VerifyMFAChallenge did not clear MFA ticket cookie on consume: %+v", cleared)
			}

			// 4. VerifyMFAChallenge also reads ticket from raw Cookie header when present.
			stub.lastMFATicket = ""
			hdrReq := connect.NewRequest(&iamv1.VerifyMFAChallengeRequest{TotpCode: "123456"})
			hdrReq.Header().Set(httpkit.HeaderCookie, tc.wantCookieName+"="+mfaTicket)
			hdrCtx := httpkit.WithRequestMeta(t.Context(), httpkit.RequestMeta{LocalPlainHTTP: !tc.tls})
			if _, hdrErr := h.Auth.VerifyMFAChallenge(hdrCtx, hdrReq); hdrErr != nil || stub.lastMFATicket != mfaTicket {
				t.Fatalf("VerifyMFAChallenge raw Cookie header fallback failed: ticket=%q err=%v", stub.lastMFATicket, hdrErr)
			}

			// 5. Explicit request body mfa_ticket continues to work for API callers.
			stub.lastMFATicket = ""
			bodyResp, bodyErr := h.Auth.VerifyMFAChallenge(hdrCtx, connect.NewRequest(&iamv1.VerifyMFAChallengeRequest{
				MfaTicket: mfaTicket, TotpCode: "123456",
			}))
			if bodyErr != nil || stub.lastMFATicket != mfaTicket {
				t.Fatalf("VerifyMFAChallenge explicit body failed: ticket=%q err=%v", stub.lastMFATicket, bodyErr)
			}
			for _, c := range (&http.Response{Header: bodyResp.Header()}).Cookies() {
				if c.Name == tc.wantCookieName {
					t.Fatalf("explicit body VerifyMFAChallenge unexpectedly emitted MFA cookie header: %+v", c)
				}
			}

			// 6. BeginPasskeyMFAChallenge & FinishPasskeyMFAChallenge also honor the cookie fallback.
			if _, bpErr := h.Auth.BeginPasskeyMFAChallenge(ctx, connect.NewRequest(&iamv1.BeginPasskeyMFAChallengeRequest{})); bpErr != nil || stub.lastPasskeyMFATk != mfaTicket {
				t.Fatalf("BeginPasskeyMFAChallenge cookie fallback failed: ticket=%q err=%v", stub.lastPasskeyMFATk, bpErr)
			}
			stub.lastPasskeyMFATk = ""
			fpResp, fpErr := h.Auth.FinishPasskeyMFAChallenge(ctx, connect.NewRequest(&iamv1.FinishPasskeyMFAChallengeRequest{
				ChallengeId: uuid.NewV4().String(), AssertionJson: `{}`,
			}))
			if fpErr != nil || stub.lastPasskeyMFATk != mfaTicket {
				t.Fatalf("FinishPasskeyMFAChallenge cookie fallback failed: ticket=%q err=%v", stub.lastPasskeyMFATk, fpErr)
			}
			var clearedPasskeyMFA bool
			for _, c := range (&http.Response{Header: fpResp.Header()}).Cookies() {
				if c.Name == tc.wantCookieName && c.Value == "" && c.MaxAge == -1 {
					clearedPasskeyMFA = true
				}
			}
			if !clearedPasskeyMFA {
				t.Fatalf("FinishPasskeyMFAChallenge did not clear MFA ticket cookie on consume")
			}
		})
	}
}

func TestDynamicSPIStaffRoutesAndFormPostMaxBodyBytes(t *testing.T) {
	t.Parallel()

	providers, err := iamspi.NewIdentityProviderRegistry(
		stubIdentityProvider{
			name:            "form_post_customer",
			plane:           iamspi.IdentityPlaneCustomer,
			callbackMethod:  http.MethodPost,
			crossSitePost:   true,
			authorizeOrigin: "https://cust-form.example.test",
		},
		stubIdentityProvider{
			name:            "oidc",
			plane:           iamspi.IdentityPlaneStaff,
			callbackMethod:  http.MethodGet,
			authorizeOrigin: "https://staff-oidc.example.test",
		},
		stubIdentityProvider{
			name:            "corp_staff_post",
			plane:           iamspi.IdentityPlaneStaff,
			callbackMethod:  http.MethodPost,
			crossSitePost:   true,
			authorizeOrigin: "https://corp-staff.example.test",
			hintsFn: func(params map[string]string) map[string]string {
				return map[string]string{iamspi.CallbackHintDisplayName: params["staff_name"]}
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	staffID := uuid.NewV7()
	stub := &hardeningStubService{
		staffStartURLByPrv: map[string]string{
			"oidc":            "https://staff-oidc.example.test/authorize?state=s1",
			"corp_staff_post": "https://corp-staff.example.test/authorize?state=s2",
		},
		staffLoginResult: public.StaffLogin{
			Staff:     public.StaffUser{ID: staffID, Email: "ops@memoh.ai", Role: public.StaffOps},
			Token:     strings.Repeat("S", public.SessionTokenLength),
			ExpiresAt: time.Now().UTC().Add(time.Hour),
		},
	}

	h := transport.New(stub.services(providers), transport.Options{
		FrontendBaseURL:      "https://app.example.com",
		AdminFrontendBaseURL: "https://admin.example.com",
	})
	pubReg, pubRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_CUSTOMER), httpkit.NewRouter()
	h.RegisterPublic(pubReg, pubRouter)
	adminReg, adminRouter := rpckit.NewRegistrar(commonv1.Plane_PLANE_STAFF), httpkit.NewRouter()
	h.RegisterAdmin(adminReg, adminRouter)

	pubSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(pubRouter, httpkit.DefaultEdgeConfig(), nil, nil))
	pubSrv.StartTLS()
	adminSrv := httptest.NewTestServer(t, httpkit.EdgeMiddleware(adminRouter, httpkit.DefaultEdgeConfig(), nil, nil))
	adminSrv.StartTLS()

	noRedirectPub := &http.Client{
		Transport:     pubSrv.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	noRedirectAdmin := &http.Client{
		Transport:     adminSrv.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Built-in "oidc" staff provider preserves /admin/auth/v1/oidc/{start,callback} and GET method.
	startOIDCReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, adminSrv.URL+transport.StaffOIDCPath+"/start", nil)
	startOIDCRes, err := noRedirectAdmin.Do(startOIDCReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = startOIDCRes.Body.Close()
	if startOIDCRes.StatusCode != http.StatusFound || stub.lastStaffProvider != "oidc" {
		t.Fatalf("GET /admin/auth/v1/oidc/start status=%d provider=%q, want 302 oidc", startOIDCRes.StatusCode, stub.lastStaffProvider)
	}
	cbOIDCReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, adminSrv.URL+transport.StaffOIDCPath+"/callback?state=st1&code=cd1", nil)
	cbOIDCRes, err := noRedirectAdmin.Do(cbOIDCReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbOIDCRes.Body.Close()
	if cbOIDCRes.StatusCode != http.StatusSeeOther || stub.lastStaffIn.Provider != "oidc" {
		t.Fatalf("GET /admin/auth/v1/oidc/callback status=%d input=%+v, want 303 oidc", cbOIDCRes.StatusCode, stub.lastStaffIn)
	}

	// 2. Custom SPI staff provider with POST + AllowsCrossSitePost mounts /admin/auth/v1/corp_staff_post/{start,callback}.
	startCustomReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, adminSrv.URL+transport.StaffAuthPathPrefix+"/corp_staff_post/start", nil)
	startCustomRes, err := noRedirectAdmin.Do(startCustomReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = startCustomRes.Body.Close()
	if startCustomRes.StatusCode != http.StatusFound || stub.lastStaffProvider != "corp_staff_post" {
		t.Fatalf("GET custom staff start status=%d provider=%q, want 302 corp_staff_post", startCustomRes.StatusCode, stub.lastStaffProvider)
	}
	staffForm := url.Values{"state": {"st2"}, "code": {"cd2"}, "staff_name": {"Ada Operator"}}.Encode()
	cbCustomReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, adminSrv.URL+transport.StaffAuthPathPrefix+"/corp_staff_post/callback", strings.NewReader(staffForm))
	cbCustomReq.Header.Set("Content-Type", httpkit.MediaTypeFormURLEncoded)
	cbCustomReq.Header.Set("Origin", "https://corp-staff.example.test")
	cbCustomRes, err := noRedirectAdmin.Do(cbCustomReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbCustomRes.Body.Close()
	if cbCustomRes.StatusCode != http.StatusSeeOther || stub.lastStaffIn.Provider != "corp_staff_post" || stub.lastStaffIn.DisplayName != "Ada Operator" {
		t.Fatalf("POST custom staff callback status=%d input=%+v", cbCustomRes.StatusCode, stub.lastStaffIn)
	}

	// 3. RedirectSpec.MaxBodyBytes natively enforces the 32 KiB cap and returns HTTP 413 on both customer and staff POST callbacks.
	oversized := "state=st&code=" + strings.Repeat("A", 33<<10)
	custBigReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, pubSrv.URL+transport.CustomerOAuthPath+"/form_post_customer/callback", strings.NewReader(oversized))
	custBigReq.Header.Set("Content-Type", httpkit.MediaTypeFormURLEncoded)
	custBigReq.Header.Set("Origin", "https://cust-form.example.test")
	custBigRes, err := noRedirectPub.Do(custBigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = custBigRes.Body.Close()
	if custBigRes.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized customer POST callback status = %d, want 413", custBigRes.StatusCode)
	}

	staffBigReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, adminSrv.URL+transport.StaffAuthPathPrefix+"/corp_staff_post/callback", strings.NewReader(oversized))
	staffBigReq.Header.Set("Content-Type", httpkit.MediaTypeFormURLEncoded)
	staffBigReq.Header.Set("Origin", "https://corp-staff.example.test")
	staffBigRes, err := noRedirectAdmin.Do(staffBigReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = staffBigRes.Body.Close()
	if staffBigRes.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized staff POST callback status = %d, want 413", staffBigRes.StatusCode)
	}
}
