package harness

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1/iamadminv1connect"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1/sitev1connect"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

var otpPattern = regexp.MustCompile(`Your verification code is: ([0-9]{6})`)

// PublicClients bundles the customer-plane IAM and Site ConnectRPC clients over one HTTP client.
type PublicClients struct {
	// AuthServiceClient invokes customer authentication procedures.
	iamv1connect.AuthServiceClient
	// AccountServiceClient invokes customer account management procedures.
	iamv1connect.AccountServiceClient
	// TeamServiceClient invokes team membership and lifecycle procedures.
	iamv1connect.TeamServiceClient
	// CredentialServiceClient invokes customer credential and API key procedures.
	iamv1connect.CredentialServiceClient
	// SiteServiceClient invokes public site metadata and capability discovery procedures.
	sitev1connect.SiteServiceClient
}

// StaffClients bundles the four staff-plane IAM admin ConnectRPC clients over one HTTP client.
type StaffClients struct {
	// AccountServiceClient invokes staff account inspection and moderation procedures.
	iamadminv1connect.AccountServiceClient
	// AuthServiceClient invokes staff waitlist and security event procedures.
	iamadminv1connect.AuthServiceClient
	// StaffServiceClient invokes staff profile and governance procedures.
	iamadminv1connect.StaffServiceClient
	// TeamServiceClient invokes staff team inspection and suspension procedures.
	iamadminv1connect.TeamServiceClient
}

// Browser drives the production HTTP handler with a real TLS session and cookie jar.
type Browser struct {
	// PublicClients provides customer-plane IAM ConnectRPC clients bound to this browser session.
	PublicClients
	// Client is the underlying HTTP client configured with Cookies and test TLS trust.
	Client *http.Client
	// Cookies stores the browser session cookies for Origin.
	Cookies http.CookieJar
	// Origin is the parsed base URL of the target test server.
	Origin *url.URL
}

// NewPublicClients constructs all customer-plane IAM and Site ConnectRPC clients bound to client and baseURL.
func NewPublicClients(client connect.HTTPClient, baseURL string) PublicClients {
	return PublicClients{
		AuthServiceClient:       iamv1connect.NewAuthServiceClient(client, baseURL),
		AccountServiceClient:    iamv1connect.NewAccountServiceClient(client, baseURL),
		TeamServiceClient:       iamv1connect.NewTeamServiceClient(client, baseURL),
		CredentialServiceClient: iamv1connect.NewCredentialServiceClient(client, baseURL),
		SiteServiceClient:       sitev1connect.NewSiteServiceClient(client, baseURL),
	}
}

// NewStaffClients constructs all staff-plane IAM admin ConnectRPC clients bound to client and baseURL.
func NewStaffClients(client connect.HTTPClient, baseURL string) StaffClients {
	return StaffClients{
		AccountServiceClient: iamadminv1connect.NewAccountServiceClient(client, baseURL),
		AuthServiceClient:    iamadminv1connect.NewAuthServiceClient(client, baseURL),
		StaffServiceClient:   iamadminv1connect.NewStaffServiceClient(client, baseURL),
		TeamServiceClient:    iamadminv1connect.NewTeamServiceClient(client, baseURL),
	}
}

// NewBrowser returns an independent browser session on the given test server.
func NewBrowser(t *testing.T, srv *httptest.Server) Browser {
	t.Helper()
	origin, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *srv.Client()
	client.Jar = jar
	client.Timeout = 15 * time.Second
	return Browser{PublicClients: NewPublicClients(&client, srv.URL), Client: &client, Cookies: jar, Origin: origin}
}

// IssueStaffSession provisions a real database-backed staff identity and session via adminRW and returns "Bearer <token>".
func IssueStaffSession(t *testing.T, adminRW *db.Pool, email, role string) string {
	t.Helper()
	ctx := t.Context()
	rawToken, err := crypto.RandomBase62(iampub.SessionTokenLength)
	if err != nil {
		t.Fatalf("generate staff session token: %v", err)
	}
	digest := crypto.SHA256Sum(rawToken)
	normalized := strings.ToLower(strings.TrimSpace(email))
	var staffID uuid.UUID
	err = adminRW.RawPool().QueryRow(
		ctx,
		`INSERT INTO iam_staff_users (id, oidc_issuer, oidc_subject, email_normalized, display_name, staff_role, is_break_glass, created_at, updated_at)
		 VALUES ($1, 'urn:memoh:harness', $2, $3, $4, $5, false, now(), now())
		 ON CONFLICT (oidc_issuer, oidc_subject) DO UPDATE SET staff_role = excluded.staff_role, status = 'ACTIVE', updated_at = now()
		 RETURNING id`,
		uuid.NewV7(),
		normalized,
		normalized,
		"Test Staff ("+role+")",
		role,
	).Scan(&staffID)
	if err != nil {
		t.Fatalf("upsert test staff user %s: %v", normalized, err)
	}
	if _, err := adminRW.RawPool().Exec(
		ctx,
		`INSERT INTO iam_staff_sessions (id, staff_user_id, token_sha256, is_break_glass, ip_masked, user_agent_summary, expires_at)
		 VALUES ($1, $2, $3, false, '127.0.0.1', 'harness', now() + interval '1 hour')`,
		uuid.NewV4(),
		staffID,
		digest[:],
	); err != nil {
		t.Fatalf("insert test staff session for %s: %v", normalized, err)
	}
	return "Bearer " + rawToken
}

// IssueCustomerSessionCookie provisions a real database-backed customer session via appPool and returns "<cookieName>=<token>".
func IssueCustomerSessionCookie(t *testing.T, appPool *db.Pool, userID iampub.UserID, cookieName string) string {
	t.Helper()
	if strings.TrimSpace(cookieName) == "" {
		cookieName = iampub.HostSessionCookieName
	}
	rawToken, err := crypto.RandomBase62(iampub.SessionTokenLength)
	if err != nil {
		t.Fatalf("generate customer session token: %v", err)
	}
	digest := crypto.SHA256Sum(rawToken)
	now := time.Now().UTC()
	if _, err := appPool.RawPool().Exec(
		t.Context(),
		`INSERT INTO iam_sessions (id, user_id, token_sha256, user_agent_summary, ip_masked, created_at, last_seen_at, expires_at, aal)
		 VALUES ($1, $2, $3, 'harness', '127.0.0.1', $4, $4, $5, 'AAL1')`,
		uuid.NewV4(),
		userID.UUID(),
		digest[:],
		now,
		now.Add(time.Hour),
	); err != nil {
		t.Fatalf("insert test customer session: %v", err)
	}
	return cookieName + "=" + rawToken
}

// Challenge requests an OTP, then reads the code delivered through River and TCP SMTP.
func Challenge(t *testing.T, b Browser, snapshot func() []string, email, invite string) *iamv1.VerifyEmailOTPRequest {
	t.Helper()
	before := len(snapshot())
	resp, err := b.SendEmailOTP(t.Context(), BrowserRequest(b, &iamv1.SendEmailOTPRequest{Email: email, InviteToken: invite, Locale: "en-US"}))
	sent := Must(t, resp, err)
	if sent.GetChallengeId() == "" || !sent.GetExpiresAt().AsTime().After(time.Now()) {
		t.Fatal("SendEmailOTP did not return a live challenge")
	}
	return &iamv1.VerifyEmailOTPRequest{Email: email, InviteToken: invite, ChallengeId: sent.GetChallengeId(), Code: WaitMail(t, snapshot, before, email, otpPattern)}
}

// Login completes a new OTP challenge and requires an authenticated TLS session cookie.
func Login(t *testing.T, b Browser, snapshot func() []string, email, invite string) *iamv1.VerifyEmailOTPResponse {
	t.Helper()
	return Complete(t, b, Challenge(t, b, snapshot, email, invite))
}

// ChallengeWithMailer requests an OTP and reads the verification code captured through River by mailer.
func ChallengeWithMailer(t *testing.T, b Browser, mailer *MemoryMailer, email, invite string) *iamv1.VerifyEmailOTPRequest {
	t.Helper()
	before := mailer.Count()
	resp, err := b.SendEmailOTP(t.Context(), BrowserRequest(b, &iamv1.SendEmailOTPRequest{Email: email, InviteToken: invite, Locale: "en-US"}))
	sent := Must(t, resp, err)
	if sent.GetChallengeId() == "" || !sent.GetExpiresAt().AsTime().After(time.Now()) {
		t.Fatal("SendEmailOTP did not return a live challenge")
	}
	captured := mailer.WaitAuthOTP(t, before, email)
	return &iamv1.VerifyEmailOTPRequest{
		Email:       email,
		InviteToken: invite,
		ChallengeId: sent.GetChallengeId(),
		Code:        captured.Code,
	}
}

// LoginWithMailer completes a new OTP challenge captured by mailer and verifies the TLS session cookie.
func LoginWithMailer(t *testing.T, b Browser, mailer *MemoryMailer, email, invite string) *iamv1.VerifyEmailOTPResponse {
	t.Helper()
	return Complete(t, b, ChallengeWithMailer(t, b, mailer, email, invite))
}

// Complete verifies a challenge and checks the secure cookie was accepted by the browser.
func Complete(t *testing.T, b Browser, challenge *iamv1.VerifyEmailOTPRequest) *iamv1.VerifyEmailOTPResponse {
	t.Helper()
	resp, err := b.VerifyEmailOTP(t.Context(), BrowserRequest(b, challenge))
	login := Must(t, resp, err)
	if login.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED || login.GetUser().GetId() == "" || login.GetActiveTeamId() == "" {
		t.Fatalf("unexpected authenticated OTP result: %v", login.GetOutcome())
	}
	cookies := (&http.Response{Header: resp.Header()}).Cookies()
	if len(cookies) != 1 || len(b.Cookies.Cookies(b.Origin)) != 1 {
		t.Fatal("expected one TLS session cookie stored by the browser")
	}
	c := cookies[0]
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode || c.Value == "" {
		t.Fatal("session cookie has incorrect flags or no value")
	}
	return login
}

// WaitMail waits for a text/plain message to the given recipient and extracts a single capture.
func WaitMail(t *testing.T, snapshot func() []string, before int, email string, pattern *regexp.Regexp) string {
	t.Helper()
	var value string
	Eventually(t, "SMTP delivery to "+email, func() bool {
		for _, raw := range snapshot()[before:] {
			if match, ok := extractMailPattern(t, raw, email, pattern); ok {
				value = match
				return true
			}
		}
		return false
	})
	return value
}

func extractMailPattern(t *testing.T, raw, email string, pattern *regexp.Regexp) (string, bool) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("parse delivered SMTP message: %v", err)
	}
	to, err := msg.Header.AddressList("To")
	if err != nil {
		t.Fatalf("parse SMTP recipient: %v", err)
	}
	if len(to) != 1 || to[0].Address != email {
		return "", false
	}
	media, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || media != "multipart/alternative" {
		t.Fatalf("expected multipart SMTP mail, got %q: %v", media, err)
	}
	return scanTextPlainPart(t, msg.Body, params["boundary"], pattern)
}

func scanTextPlainPart(t *testing.T, body io.Reader, boundary string, pattern *regexp.Regexp) (string, bool) {
	t.Helper()
	r := multipart.NewReader(body, boundary)
	for {
		part, err := r.NextPart()
		if errors.Is(err, io.EOF) {
			return "", false
		}
		if err != nil {
			t.Fatalf("read SMTP MIME part: %v", err)
		}
		if !strings.HasPrefix(part.Header.Get("Content-Type"), "text/plain") {
			continue
		}
		text, err := io.ReadAll(part)
		if err != nil {
			t.Fatalf("read SMTP text body: %v", err)
		}
		if match := pattern.FindStringSubmatch(string(text)); len(match) == 2 {
			return match[1], true
		}
	}
}

// Eventually polls a real asynchronous dependency with a bounded deadline.
func Eventually(t *testing.T, description string, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(12 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(25 * time.Millisecond)
	defer poll.Stop()
	for {
		if ready() {
			return
		}
		select {
		case <-poll.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", description)
		case <-t.Context().Done():
			t.Fatalf("canceled waiting for %s", description)
		}
	}
}

// TeamRequest sets the same explicit team context used by a real browser or machine client.
func TeamRequest[T any](team string, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	if team != "" {
		req.Header().Set("X-Memoh-Team-Id", team)
	}
	return req
}

// BrowserRequest wraps msg with the browser's Origin header for CSRF-protected browser RPC calls.
func BrowserRequest[T any](b Browser, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Origin", b.Origin.String())
	return req
}

// BrowserTeamRequest wraps msg with both X-Memoh-Team-Id (when non-empty) and the browser's Origin header.
func BrowserTeamRequest[T any](b Browser, team string, msg *T) *connect.Request[T] {
	req := TeamRequest(team, msg)
	req.Header().Set("Origin", b.Origin.String())
	return req
}

// MachineRequest wraps msg with a Bearer machine credential and optional X-Memoh-Team-Id header.
func MachineRequest[T any](token, team string, msg *T) *connect.Request[T] {
	req := TeamRequest(team, msg)
	req.Header().Set("Authorization", "Bearer "+token)
	return req
}

// StaffRequest wraps msg with the given Authorization header value for staff-plane RPC calls.
func StaffRequest[T any](authHeader string, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", authHeader)
	return req
}

// CookieRequest wraps msg with a single HTTP Cookie header derived from cookie.
func CookieRequest[T any](cookie *http.Cookie, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Cookie", cookie.Name+"="+cookie.Value)
	return req
}

// AssertCount scans a single integer count or scalar value from row and fails t when it differs from want.
func AssertCount(t *testing.T, row pgx.Row, want int) {
	t.Helper()
	var count int
	if err := row.Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("row count/value = %d, want %d", count, want)
	}
}

// Must fails the test on a Connect error and otherwise unwraps the response.
func Must[T any](t *testing.T, resp *connect.Response[T], err error) *T {
	t.Helper()
	if err != nil {
		t.Fatalf("RPC %T: %v", resp, err)
	}
	return resp.Msg
}

// AssertCode checks both the Connect and, when supplied, domain error codes.
func AssertCode(t *testing.T, err error, code connect.Code, detail string) {
	t.Helper()
	if connect.CodeOf(err) != code {
		t.Fatalf("Connect code = %v, want %v: %v", connect.CodeOf(err), code, err)
	}
	if detail == "" {
		return
	}
	d, ok := rpckit.ExtractErrorDetail(err)
	if !ok || d.GetCode() != detail {
		t.Fatalf("RPC error detail = %q, want %q: %v", d.GetCode(), detail, err)
	}
}
