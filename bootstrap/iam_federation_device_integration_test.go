package bootstrap_test

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/bootstrap/iamtest"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	iamadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/admin/v1"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/v1"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/flags"
)

const (
	customerBindingCookie = "__Secure-memoh_oauth_ctx"
	staffBindingCookie    = "__Secure-memoh_staff_oauth"
	customerSessionCookie = "__Host-memoh_sid"
	breakGlassEmail       = "fallback@example.com"
	breakGlassOps         = "ops-emergency@example.com"
	breakGlassToken       = "offline-test-token-with-sufficient-entropy"
)

type federationFixture struct {
	cfg                       iam.Config
	provider                  *testOAuthProvider
	pg                        *pgx.Conn
	adminRO                   *db.Pool
	public, admin, localAdmin *httptest.Server
	mail                      func() []string
	modes                     *flags.Store
}

type oauthCeremony struct {
	provider             *testOAuthProvider
	server               *httptest.Server
	kind, path, redirect string
	location             *url.URL
	cookie               *http.Cookie
}

type oauthResponse struct {
	StatusCode int
	Header     http.Header
	body       []byte
}

func TestIAMFederationAndDevicePostgres18(t *testing.T) {
	stack := iamtest.Start(t)
	host, port, mail := iamtest.StartSMTP(t)
	stack.API.Notifications.SMTP.Host, stack.API.Notifications.SMTP.Port = host, port
	stack.API.Env = "prod" // Test the real resolvers, not development identities.
	cfg := &stack.API.IAM
	cfg.PublicBaseURL, cfg.AdminBaseURL = "https://api.example.com", "https://admin-api.example.com"
	cfg.FrontendBaseURL, cfg.AdminFrontendBaseURL = "https://app.example.com", "https://admin.example.com"
	provider := newTestOAuthProvider(t, cfg)
	cfg.StaffAuth.BreakGlass = iam.BreakGlassConfig{Enabled: true, Accounts: []iam.BreakGlassAccountConfig{
		{Email: breakGlassEmail, DisplayName: "Emergency operator", TokenSHA256Hex: crypto.SHA256Hex(breakGlassToken)},
		{Email: breakGlassOps, DisplayName: "Ops emergency", TokenSHA256Hex: crypto.SHA256Hex("another-test-only-emergency-token")},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(t.Context(), stack.Migrator); err != nil {
			t.Fatal(err)
		}
	}
	deps := iamtest.OpenAPI(t, stack.API)
	modes := flags.NewStore(nil)
	deps.Flags = modes
	asm, err := bootstrap.Assemble(stack.API, deps)
	if err != nil {
		t.Fatal(err)
	}
	servers := bootstrap.NewHTTPServers(stack.API, asm, nil)
	publicSrv := httptest.NewTestServer(t, servers.Public.Handler)
	publicSrv.StartTLS()
	adminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	adminSrv.StartTLS()
	localAdminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	localAdminSrv.Start()
	f := federationFixture{
		cfg: *cfg, provider: provider, pg: iamtest.OpenMigrator(t, stack.Migrator), adminRO: deps.AdminROPool, mail: mail, modes: modes,
		public: publicSrv, admin: adminSrv, localAdmin: localAdminSrv,
	}
	iamtest.StartWorker(t, stack, bootstrap.AssembleWorkers)
	t.Run("google_apple_signed_login_and_MFA", f.testSocialLogin)
	t.Run("shared_admission_and_invitation", f.testOAuthAdmission)
	t.Run("github_collision_explicit_link_and_unlink", f.testGitHub)
	t.Run("staff_oidc_and_break_glass", f.testStaff)
	t.Run("device_flow_and_pat_permissions", f.testDevice)
}

func (f federationFixture) testSocialLogin(t *testing.T) {
	const email = "fed-google@example.com"
	init := f.startCustomer(t, "google", "/settings?from=login", "")
	res := init.finish(t, testOAuthClaims{Subject: "google-founder", Email: email, Verified: true, Name: "Google Founder"})
	cookie := assertOAuthLogin(t, res, f.cfg.FrontendBaseURL+"/settings?from=login", customerSessionCookie)
	founder := iamtest.NewBrowser(t, f.public)
	founder.Cookies.SetCookies(founder.Origin, []*http.Cookie{cookie})
	me, err := founder.GetMe(t.Context(), browserRequest(founder, &iamv1.GetMeRequest{}))
	uid := customerUserUUID(t, iamtest.Must(t, me, err).GetUser())
	assertBrowserSession(t, f.pg, founder, "AAL1", false)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1 AND provider='google' AND last_used_at IS NOT NULL`, uid), 1)
	teams, err := founder.ListMyTeams(t.Context(), browserRequest(founder, &iamv1.ListMyTeamsRequest{}))
	if len(iamtest.Must(t, teams, err).GetItems()) != 1 {
		t.Fatal("OAuth signup must create an initial team")
	}

	badNonce := f.startCustomer(t, "google", "/", "")
	assertRFCProblem(t, badNonce.finish(t, testOAuthClaims{Subject: "google-founder", Email: email, Verified: true, WrongNonce: true}), http.StatusForbidden, iampub.CodeOAuthInvalidIdentity)
	apple := f.startCustomer(t, "apple", "//hostile.example/", "")
	state, code := apple.grant(t, testOAuthClaims{Subject: "apple-new", Email: "fed-apple@example.com", Verified: "true"})
	before := f.provider.calls.Load()
	forged := apple.callback(t, strings.Repeat("A", 40), code, apple.cookie, "")
	assertRFCProblem(t, forged, http.StatusForbidden, iampub.CodeOAuthInvalidState)
	if findCookie(forged, customerBindingCookie) != nil {
		t.Fatal("a cross-site request without matching state must not clear a pending browser ceremony")
	}
	assertRFCProblem(t, apple.callback(t, state, code, nil, ""), http.StatusForbidden, iampub.CodeOAuthInvalidState)
	wrongCookie := &http.Cookie{
		Name:     apple.cookie.Name,
		Value:    strings.Repeat("Z", 32),
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	assertRFCProblem(t, apple.callback(t, state, code, wrongCookie, ""), http.StatusForbidden, iampub.CodeOAuthInvalidState)
	if f.provider.calls.Load() != before {
		t.Fatal("invalid Apple callbacks reached the provider")
	}
	res = apple.callback(t, state, code, apple.cookie, `{"name":{"firstName":"Apple","lastName":"Sign-in"},"email":"spoofed@example.com"}`)
	assertOAuthLogin(t, res, f.cfg.FrontendBaseURL+"/", customerSessionCookie)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_users WHERE email_normalized='fed-apple@example.com' AND display_name='Apple Sign-in'`), 1)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_users WHERE email_normalized='spoofed@example.com'`), 0)
	assertRFCProblem(t, apple.callback(t, state, code, apple.cookie, ""), http.StatusForbidden, iampub.CodeOAuthInvalidState)

	// The unsigned form cannot override a signed and unverified email claim.
	unverified := f.startCustomer(t, "apple", "/", "")
	assertRFCProblem(t, unverified.finish(t, testOAuthClaims{Subject: "apple-unverified", Email: email, Verified: "false"}), http.StatusForbidden, iampub.CodeOAuthEmailUnverified)
	enrollment, err := founder.BeginTOTPEnrollment(t.Context(), browserRequest(founder, &iamv1.BeginTOTPEnrollmentRequest{}))
	secret := iamtest.Must(t, enrollment, err).GetSecretBase32()
	confirmed, err := founder.ConfirmTOTPEnrollment(t.Context(), browserRequest(founder, &iamv1.ConfirmTOTPEnrollmentRequest{Code: generateTestTOTP(t, secret, time.Now())}))
	recoveryCodes := iamtest.Must(t, confirmed, err).GetRecoveryCodes()
	auto := f.startCustomer(t, "apple", "/account", "")
	res = auto.finish(t, testOAuthClaims{Subject: "apple-auto-link", Email: email, Verified: true})
	if res.StatusCode != http.StatusSeeOther || findCookie(res, customerSessionCookie) != nil {
		t.Fatalf("MFA gate allowed session cookie: status=%d", res.StatusCode)
	}
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil || location.Path != "/login/mfa" || location.Query().Get("mfa_ticket") != "" {
		t.Fatalf("OAuth MFA redirect must omit mfa_ticket from URL query: location=%q err=%v", res.Header.Get("Location"), err)
	}
	mfaCookie := findCookie(res, iampub.HostMFATicketCookieName)
	if mfaCookie == nil || !mfaCookie.HttpOnly || !mfaCookie.Secure || mfaCookie.Value == "" {
		t.Fatalf("OAuth MFA redirect did not issue HttpOnly %s cookie", iampub.HostMFATicketCookieName)
	}
	digest := crypto.SHA256Sum(mfaCookie.Value)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_mfa_challenges WHERE user_id=$1 AND ticket_sha256=$2 AND primary_method='OAUTH'`, uid, digest[:]), 1)
	// P0-14: auto-link must NOT bind the OAuth identity until MFA succeeds.
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1 AND provider='apple' AND provider_subject='apple-auto-link'`, uid), 0)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_sessions WHERE user_id=$1`, uid), 1)

	// Verify browser cookie fallback completes VerifyMFAChallenge with empty mfa_ticket in body via withMFATicketCookies.
	mfaBrowser := iamtest.NewBrowser(t, f.public)
	mfaBrowser.Cookies.SetCookies(mfaBrowser.Origin, []*http.Cookie{mfaCookie})
	mfaVerifyResp, err := mfaBrowser.VerifyMFAChallenge(t.Context(), browserRequest(mfaBrowser, &iamv1.VerifyMFAChallengeRequest{
		RecoveryCode: recoveryCodes[0],
	}))
	if iamtest.Must(t, mfaVerifyResp, err).GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		t.Fatalf("cookie-backed VerifyMFAChallenge did not authenticate: %+v", mfaVerifyResp.Msg)
	}
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1 AND provider='apple' AND provider_subject='apple-auto-link'`, uid), 1)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_sessions WHERE user_id=$1`, uid), 2)
}

func (f federationFixture) testOAuthAdmission(t *testing.T) {
	setMode := func(mode iampub.AdmissionMode) {
		f.modes.Replace([]flags.Rule{{Key: "iam.registration.mode", StringValue: new(string(mode))}})
	}
	t.Cleanup(func() { setMode(iampub.AdmissionOpen) })
	owner := iamtest.NewBrowser(t, f.public)
	team := iamtest.Login(t, owner, f.mail, "fed-inviter@example.com", "").GetActiveTeamId()
	const email = "fed-waitlist@example.com"
	claims := testOAuthClaims{Subject: "oauth-admission", Email: email, Verified: true}
	setMode(iampub.AdmissionWaitlist)
	wait := f.startCustomer(t, "google", "/", "")
	res := wait.finish(t, claims)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != f.cfg.FrontendBaseURL+"/waitlist?outcome=WAITLIST_REQUIRED" || findCookie(res, customerSessionCookie) != nil {
		t.Fatalf("invalid waitlist outcome: status=%d", res.StatusCode)
	}
	assertCount(t, f.adminRO.RawPool().QueryRow(t.Context(), `SELECT count(*) FROM iam_waitlist_entries WHERE email_normalized=$1 AND status='WAITING'`, email), 1)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_users WHERE email_normalized=$1`, email), 0)
	setMode(iampub.AdmissionInviteOnly)
	blocked := f.startCustomer(t, "google", "/", "")
	res = blocked.finish(t, claims)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != f.cfg.FrontendBaseURL+"/waitlist?outcome=INVITE_REQUIRED" || findCookie(res, customerSessionCookie) != nil {
		t.Fatal("invite-only mode did not deny OAuth signup")
	}
	before := len(f.mail())
	inv, err := owner.CreateTeamInvitation(t.Context(), iamtest.TeamRequest(team, &iamv1.CreateTeamInvitationRequest{Email: email, Role: string(iampub.RoleMember)}))
	iamtest.Must(t, inv, err)
	token := iamtest.WaitMail(t, f.mail, before, email, regexp.MustCompile(`/teams/invites/([[:alnum:]_]+)`))
	invited := f.startCustomer(t, "google", "/teams", token)
	cookie := assertOAuthLogin(t, invited.finish(t, claims), f.cfg.FrontendBaseURL+"/teams", customerSessionCookie)
	member := iamtest.NewBrowser(t, f.public)
	member.Cookies.SetCookies(member.Origin, []*http.Cookie{cookie})
	listed, err := member.ListMyTeams(t.Context(), browserRequest(member, &iamv1.ListMyTeamsRequest{}))
	teams := iamtest.Must(t, listed, err).GetItems()
	if len(teams) != 1 || teams[0].GetTeam().GetId() != team || teams[0].GetMember().GetRole() != string(iampub.RoleMember) {
		t.Fatal("invitation did not bypass gate into the existing team only")
	}
	assertCount(t, f.adminRO.RawPool().QueryRow(t.Context(), `SELECT count(*) FROM iam_waitlist_entries WHERE email_normalized=$1 AND status='CONVERTED'`, email), 1)
}

func (f federationFixture) testGitHub(t *testing.T) {
	const email = "fed-github@example.com"
	var beforeAlertJobs int
	if qErr := f.pg.QueryRow(t.Context(), `SELECT count(*) FROM river_job WHERE queue='notifications_critical' AND args->>'template_id'='security.alert.v1'`).Scan(&beforeAlertJobs); qErr != nil {
		t.Fatal(qErr)
	}
	owner := iamtest.NewBrowser(t, f.public)
	oldSession := iamtest.NewBrowser(t, f.public)
	uid := customerUserUUID(t, iamtest.Login(t, owner, f.mail, email, "").GetUser())
	iamtest.Login(t, oldSession, f.mail, email, "")
	claims := testOAuthClaims{Subject: "1234567890123456789", Email: email, Verified: true}
	collision := f.startCustomer(t, "github", "/", "")
	res := collision.finish(t, claims)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != f.cfg.FrontendBaseURL+"/login?error="+iampub.CodeOAuthLinkRequired || findCookie(res, customerSessionCookie) != nil {
		t.Fatal("GitHub collision did not require explicit linking")
	}
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1`, uid), 0)
	request := &iamv1.BeginOAuthLinkRequest{Provider: "github", ReturnTo: "/settings/security"}
	_, err := owner.BeginOAuthLink(t.Context(), browserRequest(owner, request))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	f.emailStepUp(t, owner, email)
	link := f.beginLink(t, owner, request)
	res = link.finish(t, claims)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != f.cfg.FrontendBaseURL+"/settings/security" || findCookie(res, customerSessionCookie) != nil {
		t.Fatalf("explicit linking failed: status=%d", res.StatusCode)
	}
	identities, err := owner.ListOAuthIdentities(t.Context(), browserRequest(owner, &iamv1.ListOAuthIdentitiesRequest{}))
	list := iamtest.Must(t, identities, err).GetItems()
	if len(list) != 1 || list[0].GetProvider() != "github" || list[0].GetProviderEmail() != email || list[0].GetLastUsedAt() != nil {
		t.Fatal("wrong linked identity metadata")
	}
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_auth_security_events WHERE actor_id=$1 AND action='iam.oauth.link'`, uid), 1)
	login := f.startCustomer(t, "github", "/", "")
	assertOAuthLogin(t, login.finish(t, claims), f.cfg.FrontendBaseURL+"/", customerSessionCookie)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1 AND provider_subject=$2 AND last_used_at IS NOT NULL`, uid, claims.Subject), 1)

	const otherEmail = "fed-github-other@example.com"
	another := iamtest.NewBrowser(t, f.public)
	iamtest.Login(t, another, f.mail, otherEmail, "")
	f.emailStepUp(t, another, otherEmail)
	link = f.beginLink(t, another, request)
	assertRFCProblem(t, link.finish(t, claims), http.StatusConflict, iampub.CodeOAuthAlreadyLinked)
	unlink := &iamv1.UnlinkOAuthIdentityRequest{Provider: "github"}
	_, err = oldSession.UnlinkOAuthIdentity(t.Context(), browserRequest(oldSession, unlink))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	if _, execErr := f.pg.Exec(t.Context(), `UPDATE iam_users SET email='', email_normalized='' WHERE id=$1`, uid); execErr != nil {
		t.Fatal(execErr)
	}
	_, err = owner.UnlinkOAuthIdentity(t.Context(), browserRequest(owner, unlink))
	iamtest.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeAntiLockout)
	if _, execErr := f.pg.Exec(t.Context(), `UPDATE iam_users SET email=$2, email_normalized=$2 WHERE id=$1`, uid, email); execErr != nil {
		t.Fatal(execErr)
	}
	removed, err := owner.UnlinkOAuthIdentity(t.Context(), browserRequest(owner, unlink))
	iamtest.Must(t, removed, err)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1`, uid), 0)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_auth_security_events WHERE actor_id=$1 AND action='iam.oauth.unlink'`, uid), 1)
	deadline := time.Now().Add(5 * time.Second)
	for {
		var criticalCount int
		if qErr := f.pg.QueryRow(
			t.Context(),
			`SELECT count(*) FROM river_job WHERE queue='notifications_critical' AND args->>'template_id'='security.alert.v1' AND coalesce(args->'envelope'->>'ct', '') <> ''`,
		).Scan(&criticalCount); qErr != nil {
			t.Fatal(qErr)
		}
		if criticalCount-beforeAlertJobs == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("notifications_critical sealed security.alert.v1 new job count = %d (total=%d, before=%d), want 2", criticalCount-beforeAlertJobs, criticalCount, beforeAlertJobs)
		}
		time.Sleep(25 * time.Millisecond)
	}
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM river_job WHERE queue='notifications_critical' AND args::text LIKE '%' || $1 || '%'`, email), 0)
	link = f.beginLink(t, owner, request)
	logout, err := owner.Logout(t.Context(), browserRequest(owner, &iamv1.LogoutRequest{}))
	iamtest.Must(t, logout, err)
	assertRFCProblem(t, link.finish(t, claims), http.StatusUnauthorized, iampub.CodeSessionNotFound)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_oauth_identities WHERE user_id=$1`, uid), 0)
}

func (f federationFixture) emailStepUp(t *testing.T, b iamtest.Browser, email string) {
	t.Helper()
	done, err := b.VerifyStepUp(t.Context(), browserRequest(b, beginEmailStepUp(t, b, f.mail, email)))
	iamtest.Must(t, done, err)
}

func (f federationFixture) startCustomer(t *testing.T, kind, returnTo, invite string) oauthCeremony {
	t.Helper()
	path := "/auth/v1/oauth/" + kind
	q := url.Values{"return_to": {returnTo}, "invite_token": {invite}}
	return startOAuthCeremony(t, f.provider, f.public, kind, path+"/start?"+q.Encode(), path+"/callback", f.cfg.PublicBaseURL, customerBindingCookie)
}

func (f federationFixture) beginLink(t *testing.T, owner iamtest.Browser, req *iamv1.BeginOAuthLinkRequest) oauthCeremony {
	t.Helper()
	reply, err := owner.BeginOAuthLink(t.Context(), browserRequest(owner, req))
	out := iamtest.Must(t, reply, err)
	authorize, err := url.Parse(out.GetAuthorizeUrl())
	if err != nil {
		t.Fatal(err)
	}
	cookie := findCookie(&http.Response{Header: reply.Header()}, customerBindingCookie)
	assertCeremonyBinding(t, cookie, "/auth/v1/oauth")
	path := "/auth/v1/oauth/" + req.GetProvider() + "/callback"
	return oauthCeremony{provider: f.provider, server: f.public, kind: req.GetProvider(), path: path, redirect: f.cfg.PublicBaseURL + path, location: authorize, cookie: cookie}
}

func startOAuthCeremony(t *testing.T, p *testOAuthProvider, srv *httptest.Server, kind, start, callback, base, cookieName string) oauthCeremony {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+start, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := oauthHTTP(t, srv, req)
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("could not start %s ceremony: %d %v", kind, res.StatusCode, err)
	}
	cookie := findCookie(res, cookieName)
	cookiePath := "/auth/v1/oauth"
	if kind == "staff" {
		cookiePath = "/admin/auth/v1/oidc"
	}
	assertCeremonyBinding(t, cookie, cookiePath)
	return oauthCeremony{provider: p, server: srv, kind: kind, path: callback, redirect: base + callback, location: loc, cookie: cookie}
}

func assertCeremonyBinding(t *testing.T, cookie *http.Cookie, path string) {
	t.Helper()
	if cookie == nil || len(cookie.Value) != 32 || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != path || cookie.MaxAge != 600 || cookie.SameSite != http.SameSiteNoneMode {
		t.Fatal("invalid HTTPS ceremony cookie")
	}
}

func (c oauthCeremony) grant(t *testing.T, claims testOAuthClaims) (string, string) {
	t.Helper()
	return c.provider.grant(t, c.kind, c.location, c.redirect, claims)
}

func (c oauthCeremony) finish(t *testing.T, claims testOAuthClaims) oauthResponse {
	t.Helper()
	state, code := c.grant(t, claims)
	return c.callback(t, state, code, c.cookie, "")
}

func (c oauthCeremony) callback(t *testing.T, state, code string, cookie *http.Cookie, user string) oauthResponse {
	t.Helper()
	values := url.Values{"state": {state}, "code": {code}}
	method, target, body := http.MethodGet, c.server.URL+c.path, strings.NewReader("")
	if c.kind == "apple" {
		if user != "" {
			values.Set("user", user)
		}
		method, body = http.MethodPost, strings.NewReader(values.Encode())
	} else {
		target += "?" + values.Encode()
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://appleid.apple.com")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return oauthHTTP(t, c.server, req)
}

func (r oauthResponse) Cookies() []*http.Cookie {
	return (&http.Response{Header: r.Header}).Cookies()
}

func oauthHTTP(t *testing.T, srv *httptest.Server, req *http.Request) oauthResponse {
	t.Helper()
	client := *srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		t.Fatal(err)
	}
	return oauthResponse{StatusCode: res.StatusCode, Header: res.Header, body: body}
}

func findCookie(res interface{ Cookies() []*http.Cookie }, name string) *http.Cookie {
	for _, cookie := range res.Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func assertRFCProblem(t *testing.T, res oauthResponse, status int, code string) {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(res.body, &body); err != nil || res.StatusCode != status || body.Code != code {
		t.Fatalf("HTTP OAuth error: got %d %q (%v), want %d %q", res.StatusCode, body.Code, err, status, code)
	}
}

func assertOAuthLogin(t *testing.T, res oauthResponse, location, name string) *http.Cookie {
	t.Helper()
	cookie := findCookie(res, name)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != location || res.Header.Get("Cache-Control") != "no-store" || cookie == nil || cookie.Value == "" ||
		!cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" {
		t.Fatalf("invalid OAuth login redirect: %d location=%q session cookie=%t", res.StatusCode, res.Header.Get("Location"), cookie != nil)
	}
	binding := customerBindingCookie
	if name == iampub.StaffCookieName {
		binding = staffBindingCookie
	}
	if expired := findCookie(res, binding); expired == nil || expired.MaxAge != -1 || expired.Value != "" {
		t.Fatal("callback did not clear its binding cookie")
	}
	return cookie
}

func (f federationFixture) testStaff(t *testing.T) {
	const path = "/admin/auth/v1/oidc"
	signIn := func(claims testOAuthClaims) oauthResponse {
		init := startOAuthCeremony(t, f.provider, f.admin, "staff", path+"/start", path+"/callback", f.cfg.AdminBaseURL, staffBindingCookie)
		return init.finish(t, claims)
	}
	const staffEmail = "workforce@example.com"
	ctx := t.Context()
	staff := iamtest.NewStaffClients(f.admin.Client(), f.admin.URL)
	claims := testOAuthClaims{Subject: "workforce-actor", Email: staffEmail, Verified: true, Name: "Workforce user", Groups: []string{"finance", "ops", "support"}}
	cookie := assertOAuthLogin(t, signIn(claims), f.cfg.AdminFrontendBaseURL, iampub.StaffCookieName)
	ordered, err := staff.GetStaffMe(ctx, cookieRequest(cookie, &iamadminv1.GetStaffMeRequest{}))
	user := iamtest.Must(t, ordered, err).GetStaff()
	if user.GetRole() != "OPS" || user.GetEmail() != staffEmail || user.GetIsBreakGlass() {
		t.Fatal("staff group priority or identity is wrong")
	}
	staffUUID := staffUserUUID(t, user)
	publicClient := iamtest.NewPublicClients(f.public.Client(), f.public.URL)
	_, err = publicClient.GetMe(ctx, cookieRequest(cookie, &iamv1.GetMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_auth_security_events WHERE action='iam.staff.oidc_login' AND actor_type='staff' AND actor_id=$1`, staffUUID), 1)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_users WHERE email_normalized=$1`, staffEmail), 0)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_staff_sessions WHERE staff_user_id=$1 AND NOT is_break_glass AND extract(epoch FROM expires_at-created_at) BETWEEN 43199 AND 43201`, staffUUID), 1)
	noRole := testOAuthClaims{Subject: "no-role", Email: "unmapped-staff@example.com", Verified: true, Groups: []string{"unmapped"}}
	assertRFCProblem(t, signIn(noRole), http.StatusForbidden, iampub.CodeStaffUnmappedGroup)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_staff_users WHERE oidc_subject='no-role'`), 0)

	claims.Groups, claims.Name = []string{"readers"}, "Refreshed name"
	second := assertOAuthLogin(t, signIn(claims), f.cfg.AdminFrontendBaseURL, iampub.StaffCookieName)
	synced, err := staff.GetStaffMe(ctx, cookieRequest(cookie, &iamadminv1.GetStaffMeRequest{}))
	updated := iamtest.Must(t, synced, err).GetStaff()
	if updated.GetId() != user.GetId() || updated.GetRole() != "READONLY" || updated.GetDisplayName() != claims.Name {
		t.Fatal("group sync did not update the same staff identity")
	}
	_, err = staff.ApproveWaitlistEntry(ctx, cookieRequest(cookie, &iamadminv1.ApproveWaitlistEntryRequest{}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	loggedOut, err := staff.StaffLogout(ctx, cookieRequest(second, &iamadminv1.StaffLogoutRequest{}))
	iamtest.Must(t, loggedOut, err)
	if expired := findCookie(&http.Response{Header: loggedOut.Header()}, iampub.StaffCookieName); expired == nil || expired.MaxAge != -1 {
		t.Fatal("staff logout did not clear session cookie")
	}
	_, err = staff.GetStaffMe(ctx, cookieRequest(second, &iamadminv1.GetStaffMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	if _, execErr := f.pg.Exec(ctx, `UPDATE iam_staff_users SET status='DISABLED' WHERE id=$1`, staffUUID); execErr != nil {
		t.Fatal(execErr)
	}
	_, err = staff.GetStaffMe(ctx, cookieRequest(cookie, &iamadminv1.GetStaffMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	assertRFCProblem(t, signIn(claims), http.StatusForbidden, iampub.CodeStaffInactive)

	customer := iamtest.NewBrowser(t, f.public)
	iamtest.Login(t, customer, f.mail, "fed-plane@example.com", "")
	customerCookie := customer.Cookies.Cookies(customer.Origin)[0]
	_, err = staff.GetStaffMe(ctx, cookieRequest(customerCookie, &iamadminv1.GetStaffMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	_, err = staff.GetStaffMe(ctx, machineRequest(customerCookie.Value, "", &iamadminv1.GetStaffMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	publicStaff := iamtest.NewStaffClients(f.public.Client(), f.public.URL)
	_, err = publicStaff.BreakGlassLogin(ctx, connect.NewRequest(&iamadminv1.BreakGlassLoginRequest{}))
	iamtest.AssertCode(t, err, connect.CodeNotFound, "http.route_not_found")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.public.URL+path+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := oauthHTTP(t, f.public, req); res.StatusCode != http.StatusNotFound {
		t.Fatal("staff OIDC was mounted on the public listener")
	}
	f.testBreakGlass(t)
}

func cookieRequest[T any](cookie *http.Cookie, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Cookie", cookie.Name+"="+cookie.Value)
	return req
}

func (f federationFixture) testBreakGlass(t *testing.T) {
	t.Helper()
	staff := iamtest.NewStaffClients(f.localAdmin.Client(), f.localAdmin.URL)
	call := func(token, reason string) (*connect.Response[iamadminv1.BreakGlassLoginResponse], error) {
		req := connect.NewRequest(&iamadminv1.BreakGlassLoginRequest{Email: breakGlassEmail, EmergencyToken: token, Reason: reason})
		req.Header().Set("Origin", f.cfg.AdminFrontendBaseURL)
		req.Header().Set("Sec-Fetch-Site", "cross-site")
		return staff.BreakGlassLogin(t.Context(), req)
	}
	const reason = "Authentik unavailable during incident response"
	_, err := call(breakGlassToken, "no")
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeInvalidInput)
	_, err = call("incorrect", reason)
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeBreakGlassInvalid)
	login, err := call(breakGlassToken, reason)
	out := iamtest.Must(t, login, err)
	user := out.GetStaff()
	if user.GetRole() != "SUPERADMIN" || !user.GetIsBreakGlass() || !out.GetExpiresAt().AsTime().After(time.Now().Add(30*time.Minute)) {
		t.Fatal("break-glass must issue a live SUPERADMIN emergency session")
	}
	staffUUID := staffUserUUID(t, user)
	res := &http.Response{Header: login.Header()}
	cookie := findCookie(res, iampub.LocalStaffCookieName)
	if cookie == nil || cookie.Value == "" || cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("invalid loopback staff cookie")
	}
	me, err := staff.GetStaffMe(t.Context(), cookieRequest(cookie, &iamadminv1.GetStaffMeRequest{}))
	if iamtest.Must(t, me, err).GetStaff().GetId() != user.GetId() {
		t.Fatal("loopback admin resolver did not accept the emergency session")
	}
	digest := crypto.SHA256Sum(cookie.Value)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_staff_sessions s JOIN iam_staff_users u ON s.staff_user_id=u.id
  WHERE u.id=$1 AND u.oidc_issuer='break-glass' AND s.is_break_glass AND s.token_sha256=$2`, staffUUID, digest[:]), 1)
	assertCount(t, f.pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_auth_security_events WHERE action='iam.staff.break_glass_login' AND actor_id=$1 AND reason=$2`, staffUUID, reason), 1)
}

func staffUserUUID(t *testing.T, staff *iamadminv1.StaffUser) string {
	t.Helper()
	id, err := iampub.ParseStaffID(staff.GetId())
	if err != nil {
		t.Fatalf("expected canonical stf_ staff id, got %q: %v", staff.GetId(), err)
	}
	return id.UUID().String()
}

func (f federationFixture) testDevice(t *testing.T) {
	owner := iamtest.NewBrowser(t, f.public)
	signed := iamtest.Login(t, owner, f.mail, "fed-device-owner@example.com", "")
	team, ownerID := signed.GetActiveTeamId(), signed.GetUser().GetId()
	ownerUUID := customerUserUUID(t, signed.GetUser())
	other := iamtest.NewBrowser(t, f.public)
	const otherEmail = "fed-device-other@example.com"
	second := iamtest.Login(t, other, f.mail, otherEmail, "")
	anotherID := second.GetUser().GetId()
	cli := iamtest.NewPublicClients(f.public.Client(), f.public.URL)
	ctx := t.Context()
	for _, bad := range []string{"iam:*", "staff:read"} {
		_, err := cli.StartDeviceAuthorization(ctx, connect.NewRequest(&iamv1.StartDeviceAuthorizationRequest{Scopes: []string{bad}}))
		iamtest.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeInvalidInput)
	}
	scopes := []string{"iam:self:read", "iam:team:read", string(iampub.PermInvitationManage)}
	starting, err := cli.StartDeviceAuthorization(ctx, connect.NewRequest(&iamv1.StartDeviceAuthorizationRequest{ClientName: "CLI test", Scopes: scopes, ScopedTeamId: team}))
	start := iamtest.Must(t, starting, err)
	if !strings.HasPrefix(start.GetDeviceCode(), "mc_dev_") || !regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`).MatchString(start.GetUserCode()) ||
		start.GetInterval() != 5 || start.GetExpiresIn() != 600 || start.GetVerificationUri() != f.cfg.FrontendBaseURL+"/device" ||
		start.GetVerificationUriComplete() != f.cfg.FrontendBaseURL+"/device?user_code="+start.GetUserCode() || starting.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("invalid RFC 8628 authorization response")
	}
	digest := crypto.SHA256Sum(start.GetDeviceCode())
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_device_authorizations WHERE device_code_sha256=$1 AND status='PENDING' AND last_polled_at IS NULL`, digest[:]), 1)
	poll := &iamv1.PollDeviceTokenRequest{DeviceCode: start.GetDeviceCode()}
	_, err = cli.PollDeviceToken(ctx, connect.NewRequest(poll))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeDeviceAuthorizationPending)
	var first, last time.Time
	if scanErr := f.pg.QueryRow(ctx, `SELECT last_polled_at FROM iam_device_authorizations WHERE device_code_sha256=$1`, digest[:]).Scan(&first); scanErr != nil {
		t.Fatal(scanErr)
	}
	_, err = cli.PollDeviceToken(ctx, connect.NewRequest(poll))
	iamtest.AssertCode(t, err, connect.CodeResourceExhausted, iampub.CodeDeviceSlowDown)
	if scanErr := f.pg.QueryRow(ctx, `SELECT last_polled_at FROM iam_device_authorizations WHERE device_code_sha256=$1`, digest[:]).Scan(&last); scanErr != nil || !last.After(first) {
		t.Fatal("throttled polling did not commit its timestamp")
	}
	inspect := &iamv1.InspectDeviceAuthorizationRequest{UserCode: strings.ToLower(strings.ReplaceAll(start.GetUserCode(), "-", ""))}
	_, err = cli.InspectDeviceAuthorization(ctx, connect.NewRequest(inspect))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	looked, err := owner.InspectDeviceAuthorization(ctx, browserRequest(owner, inspect))
	details := iamtest.Must(t, looked, err)
	if details.GetClientName() != "CLI test" || details.GetScopedTeamId() != team || !slices.Equal(scopes, details.GetRequestedScopes()) || !details.GetExpiresAt().AsTime().After(time.Now()) {
		t.Fatal("device inspection metadata mismatch")
	}
	approval := &iamv1.ApproveDeviceAuthorizationRequest{UserCode: start.GetUserCode()}
	_, err = other.ApproveDeviceAuthorization(ctx, browserRequest(other, approval))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
	approved, err := owner.ApproveDeviceAuthorization(ctx, browserRequest(owner, approval))
	iamtest.Must(t, approved, err)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_auth_security_events e JOIN iam_device_authorizations d ON e.target_id=d.id::text WHERE e.action='iam.device.approve' AND d.device_code_sha256=$1 AND d.status='APPROVED'`, digest[:]), 1)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_personal_access_tokens WHERE user_id=$1`, ownerUUID), 0)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT poll_interval_seconds FROM iam_device_authorizations WHERE device_code_sha256=$1`, digest[:]), 10)
	if _, execErr := f.pg.Exec(ctx, `UPDATE iam_device_authorizations SET last_polled_at=now()-interval '11 seconds' WHERE device_code_sha256=$1`, digest[:]); execErr != nil {
		t.Fatal(execErr)
	}
	issued := pollDeviceOnce(t, cli, poll)
	token := issued.GetAccessToken()
	if issued.GetTokenType() != "Bearer" || !strings.HasPrefix(token, "mc_pat_live_") || issued.GetPat().GetScopedTeamId() != team || issued.GetPat().GetName() != "CLI (CLI test)" ||
		!issued.GetExpiresAt().AsTime().Equal(issued.GetPat().GetExpiresAt().AsTime()) || !slices.Equal(issued.GetPat().GetScopes(), scopes) {
		t.Fatal("device poll returned an invalid PAT")
	}
	hash := crypto.SHA256Sum(token)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_personal_access_tokens WHERE user_id=$1 AND token_sha256=$2`, ownerUUID, hash[:]), 1)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_device_authorizations WHERE device_code_sha256=$1 AND status='CONSUMED' AND consumed_at IS NOT NULL`, digest[:]), 1)
	_, err = cli.PollDeviceToken(ctx, connect.NewRequest(poll))
	iamtest.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeDeviceAlreadyConsumed)
	_, err = cli.PollDeviceToken(ctx, connect.NewRequest(&iamv1.PollDeviceTokenRequest{DeviceCode: token}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeDeviceExpiredToken)
	me, err := cli.GetMe(ctx, machineRequest(token, "", &iamv1.GetMeRequest{}))
	if iamtest.Must(t, me, err).GetUser().GetId() != ownerID {
		t.Fatal("device PAT could not authenticate GetMe")
	}
	teamResp, err := cli.GetCurrentTeam(ctx, machineRequest(token, team, &iamv1.GetCurrentTeamRequest{}))
	if iamtest.Must(t, teamResp, err).GetTeam().GetId() != team {
		t.Fatal("expected scoped team access")
	}
	_, err = cli.GetCurrentTeam(ctx, machineRequest(token, second.GetActiveTeamId(), &iamv1.GetCurrentTeamRequest{}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = cli.ListTeamMembers(ctx, machineRequest(token, team, &iamv1.ListTeamMembersRequest{}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "") // Role permits it; token scopes do not.
	staff := iamtest.NewStaffClients(f.admin.Client(), f.admin.URL)
	_, err = staff.GetStaffMe(ctx, machineRequest(token, "", &iamadminv1.GetStaffMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")

	beforeInv := len(f.mail())
	invReq := &iamv1.CreateTeamInvitationRequest{Email: otherEmail, Role: string(iampub.RoleMember)}
	invited, err := cli.CreateTeamInvitation(ctx, machineRequest(token, team, invReq))
	iamtest.Must(t, invited, err)
	invToken := iamtest.WaitMail(t, f.mail, beforeInv, otherEmail, inviteTokenPattern)
	accepted, err := other.AcceptInvitation(ctx, browserRequest(other, &iamv1.AcceptInvitationRequest{InviteToken: invToken}))
	iamtest.Must(t, accepted, err)
	beforeStepUp := len(f.mail())
	stepReq, err := owner.BeginStepUp(ctx, browserRequest(owner, &iamv1.BeginStepUpRequest{}))
	stepChallenge := iamtest.Must(t, stepReq, err)
	stepCode := iamtest.WaitMail(t, f.mail, beforeStepUp, "fed-device-owner@example.com", regexp.MustCompile(`Your verification code is: ([0-9]{6})`))
	stepVerified, err := owner.VerifyStepUp(ctx, browserRequest(owner, &iamv1.VerifyStepUpRequest{ChallengeId: stepChallenge.GetChallengeId(), OtpCode: stepCode}))
	iamtest.Must(t, stepVerified, err)
	transferred, err := owner.TransferTeamOwnership(ctx, iamtest.TeamRequest(team, &iamv1.TransferTeamOwnershipRequest{UserId: anotherID}))
	iamtest.Must(t, transferred, err)
	demoted, err := other.UpdateTeamMemberRole(ctx, iamtest.TeamRequest(team, &iamv1.UpdateTeamMemberRoleRequest{UserId: ownerID, Role: string(iampub.RoleMember)}))
	iamtest.Must(t, demoted, err)
	_, err = cli.CreateTeamInvitation(ctx, machineRequest(token, team, &iamv1.CreateTeamInvitationRequest{Email: "fed-device-denied@example.com", Role: string(iampub.RoleMember)}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "") // Token scopes permit it; current role does not.
	f.testDeviceTerminal(t, cli, owner)
}

func pollDeviceOnce(t *testing.T, cli iamtest.PublicClients, poll *iamv1.PollDeviceTokenRequest) *iamv1.PollDeviceTokenResponse {
	t.Helper()
	type attempt struct {
		response *connect.Response[iamv1.PollDeviceTokenResponse]
		err      error
	}
	attempts := make(chan attempt, 2)
	for range 2 {
		go func() {
			out, err := cli.PollDeviceToken(t.Context(), connect.NewRequest(&iamv1.PollDeviceTokenRequest{DeviceCode: poll.GetDeviceCode()}))
			attempts <- attempt{out, err}
		}()
	}
	var success *iamv1.PollDeviceTokenResponse
	for range 2 {
		result := <-attempts
		if result.err != nil {
			iamtest.AssertCode(t, result.err, connect.CodeFailedPrecondition, iampub.CodeDeviceAlreadyConsumed)
			continue
		}
		if success != nil {
			t.Fatal("device authorization minted a PAT more than once")
		}
		success = result.response.Msg
	}
	if success == nil {
		t.Fatal("device authorization did not mint a PAT")
	}
	return success
}

func (f federationFixture) testDeviceTerminal(t *testing.T, cli iamtest.PublicClients, owner iamtest.Browser) {
	t.Helper()
	ctx := t.Context()
	started, err := cli.StartDeviceAuthorization(ctx, connect.NewRequest(&iamv1.StartDeviceAuthorizationRequest{}))
	denied := iamtest.Must(t, started, err)
	inspected, err := owner.InspectDeviceAuthorization(ctx, browserRequest(owner, &iamv1.InspectDeviceAuthorizationRequest{UserCode: denied.GetUserCode()}))
	if !slices.Equal(iamtest.Must(t, inspected, err).GetRequestedScopes(), []string{"iam:self:read", "iam:team:read"}) {
		t.Fatal("invalid device grant default scopes")
	}
	result, err := owner.DenyDeviceAuthorization(ctx, browserRequest(owner, &iamv1.DenyDeviceAuthorizationRequest{UserCode: denied.GetUserCode()}))
	iamtest.Must(t, result, err)
	_, err = cli.PollDeviceToken(ctx, connect.NewRequest(&iamv1.PollDeviceTokenRequest{DeviceCode: denied.GetDeviceCode()}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeDeviceAccessDenied)
	started, err = cli.StartDeviceAuthorization(ctx, connect.NewRequest(&iamv1.StartDeviceAuthorizationRequest{}))
	expired := iamtest.Must(t, started, err)
	hash := crypto.SHA256Sum(expired.GetDeviceCode())
	if _, execErr := f.pg.Exec(ctx, `UPDATE iam_device_authorizations SET expires_at=now()-interval '1 second' WHERE device_code_sha256=$1`, hash[:]); execErr != nil {
		t.Fatal(execErr)
	}
	_, err = cli.PollDeviceToken(ctx, connect.NewRequest(&iamv1.PollDeviceTokenRequest{DeviceCode: expired.GetDeviceCode()}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeDeviceExpiredToken)
}
