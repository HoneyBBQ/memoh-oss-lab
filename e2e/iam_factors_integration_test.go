package e2e_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"

	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/e2e/harness"
	"github.com/felinics/memoh/v2/kernel/crypto"
)

const testWebAuthnOrigin = "http://localhost:3000"

func TestIAMFactorsPostgres18(t *testing.T) {
	stack := harness.Start(t)
	host, port, mail := harness.StartSMTP(t)
	stack.API.Notifications.SMTP.Host, stack.API.Notifications.SMTP.Port = host, port
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(t.Context(), stack.Migrator); err != nil {
			t.Fatal(err)
		}
	}
	pg := harness.OpenMigrator(t, stack.Migrator)
	deps := harness.OpenAPI(t, stack.API)
	asm, err := bootstrap.Assemble(stack.API, deps)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTestServer(t, bootstrap.NewHTTPServers(stack.API, asm, nil).Public.Handler)
	server.StartTLS()
	harness.StartWorker(t, stack, bootstrap.AssembleWorkers)

	t.Run("passkeys_step_up_and_anti_lockout", func(t *testing.T) {
		testPasskeys(t, server, pg, mail)
	})
	t.Run("TOTP_MFA_and_one_time_recovery", func(t *testing.T) {
		testTOTP(t, server, pg, mail, stack.API.IAM.OTPPepper.ExposeSecret())
	})
	t.Run("email_step_up_is_session_and_purpose_bound", func(t *testing.T) {
		testEmailStepUp(t, server, pg, mail)
	})
}

func testPasskeys(t *testing.T, server *httptest.Server, pg *pgx.Conn, mail func() []string) {
	t.Helper()
	ctx := t.Context()
	const email = "factors-passkeys@example.com"
	owner := harness.NewBrowser(t, server)
	other := harness.NewBrowser(t, server)
	uid := customerUserUUID(t, harness.Login(t, owner, mail, email, "").GetUser())
	harness.Login(t, other, mail, email, "")
	staleEmailProof := beginEmailStepUp(t, other, mail, email)
	before := len(mail())

	synced := newTestAuthenticator(t, true)
	begin, err := owner.BeginPasskeyRegistration(ctx, browserRequest(owner, &iamv1.BeginPasskeyRegistrationRequest{}))
	creation := harness.Must(t, begin, err)
	register := &iamv1.FinishPasskeyRegistrationRequest{
		ChallengeId: creation.GetChallengeId(), Nickname: "Synced",
		CredentialCreationResponseJson: synced.registration(t, creation.GetOptionsJson(), testWebAuthnOrigin, 0),
	}
	_, err = other.FinishPasskeyRegistration(ctx, browserRequest(other, register))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodePasskeyInvalid)
	registered, err := owner.FinishPasskeyRegistration(ctx, browserRequest(owner, register))
	key := harness.Must(t, registered, err).GetPasskey()
	if !key.GetBackupEligible() || !key.GetBackupState() || key.GetNickname() != "Synced" {
		t.Fatal("registration did not persist passkey metadata")
	}
	assertBrowserSession(t, pg, owner, "AAL2", true)
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_auth_security_events WHERE action='iam.passkey.register' AND target_id=$1`, key.GetId()), 1)
	harness.WaitMail(t, mail, before, email, regexp.MustCompile(`(A new passkey was registered on your account)`))
	_, err = owner.FinishPasskeyRegistration(ctx, browserRequest(owner, register))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodePasskeyInvalid)
	_, err = other.VerifyStepUp(ctx, browserRequest(other, staleEmailProof))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	_, err = other.BeginPasskeyRegistration(ctx, browserRequest(other, &iamv1.BeginPasskeyRegistrationRequest{}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)

	device := newTestAuthenticator(t, false)
	deviceKey := registerTestPasskey(t, owner, device, 8, synced.credentialID)
	loginBrowser := harness.NewBrowser(t, server)
	// A backup-eligible authenticator can switch from a nonzero counter to zero.
	loginPasskey(t, pg, loginBrowser, synced, 3)
	loginPasskey(t, pg, loginBrowser, synced, 0)
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_passkey_credentials WHERE id=$1 AND backup_eligible AND last_used_at IS NOT NULL`, key.GetId()), 1)

	unverified := *device
	unverified.flags &^= protocol.FlagUserVerified
	badProof := discoverableProof(t, loginBrowser, &unverified, testWebAuthnOrigin, 9)
	_, err = loginBrowser.FinishPasskeyLogin(ctx, browserRequest(loginBrowser, badProof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodePasskeyInvalid)
	badOrigin := discoverableProof(t, loginBrowser, device, "https://other.example.com", 9)
	_, err = loginBrowser.FinishPasskeyLogin(ctx, browserRequest(loginBrowser, badOrigin))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodePasskeyInvalid)
	loginPasskey(t, pg, loginBrowser, device, 9)
	cloned := discoverableProof(t, loginBrowser, device, testWebAuthnOrigin, 8)
	_, err = loginBrowser.FinishPasskeyLogin(ctx, browserRequest(loginBrowser, cloned))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodePasskeyCloned)
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_passkey_credentials WHERE id=$1 AND sign_count=9`, deviceKey.GetId()), 1)

	deleteKey := &iamv1.DeletePasskeyRequest{PasskeyId: deviceKey.GetId()}
	_, err = other.DeletePasskey(ctx, browserRequest(other, deleteKey))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	step, err := other.BeginPasskeyStepUp(ctx, browserRequest(other, &iamv1.BeginPasskeyStepUpRequest{}))
	stepOptions := harness.Must(t, step, err)
	proof := &iamv1.FinishPasskeyStepUpRequest{ChallengeId: stepOptions.GetChallengeId(), AssertionJson: synced.assertion(t, stepOptions.GetOptionsJson(), testWebAuthnOrigin, 0)}
	_, err = owner.FinishPasskeyStepUp(ctx, browserRequest(owner, proof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodePasskeyInvalid)
	verified, err := other.FinishPasskeyStepUp(ctx, browserRequest(other, proof))
	harness.Must(t, verified, err)
	assertBrowserSession(t, pg, other, "AAL2", true)

	before = len(mail())
	deleted, err := other.DeletePasskey(ctx, browserRequest(other, deleteKey))
	harness.Must(t, deleted, err)
	harness.WaitMail(t, mail, before, email, regexp.MustCompile(`(A passkey was removed from your account)`))
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_auth_security_events WHERE action='iam.passkey.delete' AND target_id=$1`, deviceKey.GetId()), 1)

	// Remove the email login path without touching the only remaining key.
	if _, execErr := pg.Exec(ctx, `UPDATE iam_users SET email='', email_normalized='' WHERE id=$1`, uid); execErr != nil {
		t.Fatal(execErr)
	}
	last := &iamv1.DeletePasskeyRequest{PasskeyId: key.GetId()}
	_, err = other.DeletePasskey(ctx, browserRequest(other, last))
	harness.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeAntiLockout)
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_passkey_credentials WHERE id=$1`, key.GetId()), 1)
	if _, execErr := pg.Exec(ctx, `UPDATE iam_users SET email=$2, email_normalized=$2 WHERE id=$1`, uid, email); execErr != nil {
		t.Fatal(execErr)
	}
	// With Email OTP available, removing the last key is allowed.
	deleted, err = other.DeletePasskey(ctx, browserRequest(other, last))
	harness.Must(t, deleted, err)
	listed, err := other.ListPasskeys(ctx, browserRequest(other, &iamv1.ListPasskeysRequest{}))
	if len(harness.Must(t, listed, err).GetItems()) != 0 {
		t.Fatal("passkey deletion did not remove the credential")
	}
}

func testTOTP(t *testing.T, server *httptest.Server, pg *pgx.Conn, mail func() []string, pepper string) {
	t.Helper()
	ctx := t.Context()
	const email = "factors-totp@example.com"
	owner := harness.NewBrowser(t, server)
	uid := customerUserUUID(t, harness.Login(t, owner, mail, email, "").GetUser())
	proofBeforeBinding := beginEmailStepUp(t, owner, mail, email)
	assertBrowserSession(t, pg, owner, "AAL1", false)
	begin, err := owner.BeginTOTPEnrollment(ctx, browserRequest(owner, &iamv1.BeginTOTPEnrollmentRequest{}))
	enrollment := harness.Must(t, begin, err)
	if begin.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(enrollment.GetOtpauthUri(), "otpauth://totp/") {
		t.Fatal("TOTP enrollment did not return an uncached provisioning URI")
	}
	var ciphertext []byte
	if scanErr := pg.QueryRow(ctx, `SELECT secret_ciphertext FROM iam_totp_factors WHERE user_id=$1 AND verified_at IS NULL`, uid).Scan(&ciphertext); scanErr != nil {
		t.Fatal(scanErr)
	}
	secret := enrollment.GetSecretBase32()
	var env crypto.SealedEnvelope
	if secret == "" || bytes.Contains(ciphertext, []byte(secret)) || json.Unmarshal(ciphertext, &env) != nil || env.V != 1 || env.Kid == "" {
		t.Fatal("the secret is not encrypted in a versioned Keyring sealed envelope")
	}
	rawSealed, err := base64.StdEncoding.DecodeString(env.CT)
	if err != nil || len(rawSealed) != 12+len(secret)+16 {
		t.Fatal("the sealed envelope ciphertext does not contain nonce and authentication tag")
	}
	code := generateTestTOTP(t, secret, time.Now())
	confirmed, err := owner.ConfirmTOTPEnrollment(ctx, browserRequest(owner, &iamv1.ConfirmTOTPEnrollmentRequest{Code: code}))
	codes := harness.Must(t, confirmed, err).GetRecoveryCodes()
	assertStoredRecoveryCodes(t, pg, uid, pepper, codes)
	assertBrowserSession(t, pg, owner, "AAL2", true)
	_, err = owner.VerifyStepUp(ctx, browserRequest(owner, proofBeforeBinding))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	_, err = owner.ConfirmTOTPEnrollment(ctx, browserRequest(owner, &iamv1.ConfirmTOTPEnrollmentRequest{Code: code}))
	harness.AssertCode(t, err, connect.CodeAlreadyExists, iampub.CodeTOTPAlreadyEnabled)

	recoveryBrowser := harness.NewBrowser(t, server)
	ticket := beginMFALogin(t, recoveryBrowser, mail, email, []string{"totp", "recovery_code"})
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_sessions WHERE user_id=$1`, uid), 1)
	_, err = recoveryBrowser.VerifyMFAChallenge(ctx, browserRequest(recoveryBrowser, &iamv1.VerifyMFAChallengeRequest{MfaTicket: ticket, TotpCode: code}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeMFAInvalid)
	digest := crypto.SHA256Sum(ticket)
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_mfa_challenges WHERE ticket_sha256=$1 AND attempts=1 AND consumed_at IS NULL`, digest[:]), 1)
	formatted := strings.ToLower(strings.ReplaceAll(codes[0], "-", " "))
	recoverResp, err := recoveryBrowser.VerifyMFAChallenge(ctx, browserRequest(recoveryBrowser, &iamv1.VerifyMFAChallengeRequest{MfaTicket: ticket, RecoveryCode: formatted}))
	if harness.Must(t, recoverResp, err).GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		t.Fatal("valid recovery code did not complete login")
	}
	assertBrowserLoginCookie(t, recoverResp.Header())
	assertBrowserSession(t, pg, recoveryBrowser, "AAL2", true)
	_, err = recoveryBrowser.VerifyMFAChallenge(ctx, browserRequest(recoveryBrowser, &iamv1.VerifyMFAChallengeRequest{MfaTicket: ticket, RecoveryCode: codes[1]}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeMFAInvalid)

	totpBrowser := harness.NewBrowser(t, server)
	totpTicket := beginMFALogin(t, totpBrowser, mail, email, []string{"totp", "recovery_code"})
	_, err = totpBrowser.VerifyMFAChallenge(ctx, browserRequest(totpBrowser, &iamv1.VerifyMFAChallengeRequest{MfaTicket: totpTicket, RecoveryCode: codes[0]}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeMFAInvalid)
	status, err := owner.GetMFAStatus(ctx, browserRequest(owner, &iamv1.GetMFAStatusRequest{}))
	if state := harness.Must(t, status, err); !state.GetTotpEnabled() || state.GetRecoveryCodesRemaining() != 9 {
		t.Fatal("MFA status did not report the consumed recovery code")
	}

	// Step up with a newly valid TOTP step, then verify cross-flow replay protection.
	digestOwner := browserSessionDigest(t, owner)
	if _, execErr := pg.Exec(ctx, `UPDATE iam_sessions SET step_up_verified_at=now()-interval '6 minutes' WHERE token_sha256=$1`, digestOwner); execErr != nil {
		t.Fatal(execErr)
	}
	_, err = owner.DisableTOTP(ctx, browserRequest(owner, &iamv1.DisableTOTPRequest{}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	_, err = owner.RegenerateRecoveryCodes(ctx, browserRequest(owner, &iamv1.RegenerateRecoveryCodesRequest{}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	proofTime := time.Now()
	// Use the current step if it already advanced; otherwise use the accepted +1 skew.
	var lastStep int64
	if scanErr := pg.QueryRow(ctx, `SELECT last_used_step FROM iam_totp_factors WHERE user_id=$1`, uid).Scan(&lastStep); scanErr != nil {
		t.Fatal(scanErr)
	}
	if proofTime.Unix()/30 <= lastStep {
		proofTime = proofTime.Add(30 * time.Second)
	}
	fresh := generateTestTOTP(t, secret, proofTime)
	totpResp, err := totpBrowser.VerifyMFAChallenge(ctx, browserRequest(totpBrowser, &iamv1.VerifyMFAChallengeRequest{MfaTicket: totpTicket, TotpCode: fresh}))
	if harness.Must(t, totpResp, err).GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		t.Fatal("valid TOTP did not complete login")
	}
	assertBrowserLoginCookie(t, totpResp.Header())
	assertBrowserSession(t, pg, totpBrowser, "AAL2", true)
	_, err = owner.VerifyStepUp(ctx, browserRequest(owner, &iamv1.VerifyStepUpRequest{TotpCode: fresh}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)

	testPasskeyMFA(t, server, pg, mail, recoveryBrowser, email)
	regenerated, err := recoveryBrowser.RegenerateRecoveryCodes(ctx, browserRequest(recoveryBrowser, &iamv1.RegenerateRecoveryCodesRequest{}))
	assertStoredRecoveryCodes(t, pg, uid, pepper, harness.Must(t, regenerated, err).GetRecoveryCodes())
	disabled, err := recoveryBrowser.DisableTOTP(ctx, browserRequest(recoveryBrowser, &iamv1.DisableTOTPRequest{}))
	harness.Must(t, disabled, err)
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_totp_factors WHERE user_id=$1`, uid), 0)
	// P0-14: Passkey remains enrolled from testPasskeyMFA, so unused recovery codes are preserved until no strong factor remains.
	assertCount(t, pg.QueryRow(ctx, `SELECT count(*) FROM iam_recovery_codes WHERE user_id=$1 AND used_at IS NULL`, uid), 10)
}

func testPasskeyMFA(t *testing.T, server *httptest.Server, pg *pgx.Conn, mail func() []string, owner harness.Browser, email string) {
	t.Helper()
	ctx := t.Context()
	authenticator := newTestAuthenticator(t, true)
	registerTestPasskey(t, owner, authenticator, 0, nil)
	client := harness.NewBrowser(t, server)
	methods := []string{"totp", "passkey", "recovery_code"}
	ticket := beginMFALogin(t, client, mail, email, methods)
	otherTicket := beginMFALogin(t, client, mail, email, methods)
	begin, err := client.BeginPasskeyMFAChallenge(ctx, browserRequest(client, &iamv1.BeginPasskeyMFAChallengeRequest{MfaTicket: ticket}))
	options := harness.Must(t, begin, err)
	assertion := authenticator.assertion(t, options.GetOptionsJson(), testWebAuthnOrigin, 0)
	proof := &iamv1.FinishPasskeyMFAChallengeRequest{MfaTicket: otherTicket, ChallengeId: options.GetChallengeId(), AssertionJson: assertion}
	_, err = client.FinishPasskeyMFAChallenge(ctx, browserRequest(client, proof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeMFAInvalid)
	proof.MfaTicket = ticket
	verified, err := client.FinishPasskeyMFAChallenge(ctx, browserRequest(client, proof))
	if harness.Must(t, verified, err).GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		t.Fatal("valid passkey assertion did not complete MFA")
	}
	assertBrowserLoginCookie(t, verified.Header())
	assertBrowserSession(t, pg, client, "AAL2", true)
	_, err = client.FinishPasskeyMFAChallenge(ctx, browserRequest(client, proof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeMFAInvalid)
	// With TOTP still enabled a discoverable passkey login satisfies MFA directly.
	loginPasskey(t, pg, harness.NewBrowser(t, server), authenticator, 0)
}

func testEmailStepUp(t *testing.T, server *httptest.Server, pg *pgx.Conn, mail func() []string) {
	t.Helper()
	ctx := t.Context()
	const email = "factors-email-stepup@example.com"
	owner := harness.NewBrowser(t, server)
	other := harness.NewBrowser(t, server)
	harness.Login(t, owner, mail, email, "")
	harness.Login(t, other, mail, email, "")
	if _, err := pg.Exec(ctx, `UPDATE iam_sessions SET created_at=now()-interval '16 minutes' WHERE token_sha256=$1`, browserSessionDigest(t, owner)); err != nil {
		t.Fatal(err)
	}
	_, err := owner.BeginPasskeyRegistration(ctx, browserRequest(owner, &iamv1.BeginPasskeyRegistrationRequest{}))
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	proof := beginEmailStepUp(t, owner, mail, email)
	_, err = other.VerifyStepUp(ctx, browserRequest(other, proof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	_, err = owner.VerifyEmailOTP(ctx, browserRequest(owner, &iamv1.VerifyEmailOTPRequest{ChallengeId: proof.GetChallengeId(), Code: proof.GetOtpCode()}))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	verified, err := owner.VerifyStepUp(ctx, browserRequest(owner, proof))
	harness.Must(t, verified, err)
	assertBrowserSession(t, pg, owner, "AAL1", true)
	assertBrowserSession(t, pg, other, "AAL1", false)
	_, err = owner.VerifyStepUp(ctx, browserRequest(owner, proof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	begin, err := owner.BeginPasskeyRegistration(ctx, browserRequest(owner, &iamv1.BeginPasskeyRegistrationRequest{}))
	harness.Must(t, begin, err)
}

func beginEmailStepUp(t *testing.T, browser harness.Browser, mail func() []string, email string) *iamv1.VerifyStepUpRequest {
	t.Helper()
	before := len(mail())
	resp, err := browser.BeginStepUp(t.Context(), browserRequest(browser, &iamv1.BeginStepUpRequest{}))
	options := harness.Must(t, resp, err)
	if !slices.Equal(options.GetMethods(), []string{"email_otp"}) || options.GetChallengeId() == "" {
		t.Fatal("email OTP should be available without a strong factor")
	}
	// Use a single capture because WaitMail extracts exactly one value.
	pattern := regexp.MustCompile(`(?:Your verification code is: |验证码为：)([0-9]{6})`)
	return &iamv1.VerifyStepUpRequest{ChallengeId: options.GetChallengeId(), OtpCode: harness.WaitMail(t, mail, before, email, pattern)}
}

func beginMFALogin(t *testing.T, browser harness.Browser, mail func() []string, email string, methods []string) string {
	t.Helper()
	challenge := harness.Challenge(t, browser, mail, email, "")
	resp, err := browser.VerifyEmailOTP(t.Context(), browserRequest(browser, challenge))
	login := harness.Must(t, resp, err)
	assertGatedOTP(t, browser, login, iamv1.OtpOutcome_OTP_OUTCOME_MFA_REQUIRED)
	if len(resp.Header().Values("Set-Cookie")) != 0 || resp.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(login.GetMfaTicket(), "mc_mfa_") || !slices.Equal(login.GetMfaMethods(), methods) {
		t.Fatal("OTP returned an invalid MFA gate or issued a premature session cookie")
	}
	return login.GetMfaTicket()
}

func registerTestPasskey(t *testing.T, owner harness.Browser, a *testAuthenticator, count uint32, excluded []byte) *iamv1.Passkey {
	t.Helper()
	resp, err := owner.BeginPasskeyRegistration(t.Context(), browserRequest(owner, &iamv1.BeginPasskeyRegistrationRequest{}))
	opt := harness.Must(t, resp, err)
	if excluded != nil {
		var creation protocol.CredentialCreation
		if unmarshalErr := json.Unmarshal([]byte(opt.GetOptionsJson()), &creation); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		if !slices.ContainsFunc(creation.Response.CredentialExcludeList, func(desc protocol.CredentialDescriptor) bool { return bytes.Equal(desc.CredentialID, excluded) }) {
			t.Fatal("existing key was not excluded from registration")
		}
	}
	reg, err := owner.FinishPasskeyRegistration(t.Context(), browserRequest(owner, &iamv1.FinishPasskeyRegistrationRequest{
		ChallengeId: opt.GetChallengeId(), CredentialCreationResponseJson: a.registration(t, opt.GetOptionsJson(), testWebAuthnOrigin, count),
	}))
	return harness.Must(t, reg, err).GetPasskey()
}

func discoverableProof(t *testing.T, browser harness.Browser, a *testAuthenticator, origin string, count uint32) *iamv1.FinishPasskeyLoginRequest {
	t.Helper()
	resp, err := browser.BeginPasskeyLogin(t.Context(), browserRequest(browser, &iamv1.BeginPasskeyLoginRequest{}))
	opt := harness.Must(t, resp, err)
	return &iamv1.FinishPasskeyLoginRequest{ChallengeId: opt.GetChallengeId(), CredentialAssertionResponseJson: a.assertion(t, opt.GetOptionsJson(), origin, count)}
}

func loginPasskey(t *testing.T, pg *pgx.Conn, browser harness.Browser, a *testAuthenticator, count uint32) {
	t.Helper()
	proof := discoverableProof(t, browser, a, testWebAuthnOrigin, count)
	resp, err := browser.FinishPasskeyLogin(t.Context(), browserRequest(browser, proof))
	if login := harness.Must(t, resp, err); login.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED || login.GetActiveTeamId() == "" {
		t.Fatal("passkey did not directly authenticate the customer")
	}
	assertBrowserLoginCookie(t, resp.Header())
	assertBrowserSession(t, pg, browser, "AAL2", true)
	_, err = browser.FinishPasskeyLogin(t.Context(), browserRequest(browser, proof))
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodePasskeyInvalid)
}

func assertStoredRecoveryCodes(t *testing.T, pg *pgx.Conn, uid, pepper string, codes []string) {
	t.Helper()
	format := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(?:-[0-9A-HJKMNP-TV-Z]{4}){3}$`)
	if len(codes) != 10 {
		t.Fatal("expected ten recovery codes")
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if !format.MatchString(code) || seen[code] {
			t.Fatal("recovery code format or uniqueness is incorrect")
		}
		seen[code] = true
		digest := crypto.HMACSHA256([]byte(pepper), uid+"\x00"+strings.ReplaceAll(code, "-", ""))
		assertCount(t, pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_recovery_codes WHERE user_id=$1 AND code_hmac=$2 AND used_at IS NULL`, uid, digest), 1)
	}
	assertCount(t, pg.QueryRow(t.Context(), `SELECT count(*) FROM iam_recovery_codes WHERE user_id=$1`, uid), 10)
}

func assertBrowserLoginCookie(t *testing.T, header http.Header) {
	t.Helper()
	cookies := (&http.Response{Header: header}).Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || !iampub.IsSessionTokenShape(cookies[0].Value) || header.Get("Cache-Control") != "no-store" {
		t.Fatal("strong login did not issue an uncached secure session cookie")
	}
}

func assertBrowserSession(t *testing.T, pg *pgx.Conn, browser harness.Browser, wantAAL string, wantStepUp bool) {
	t.Helper()
	var aal string
	var stepUp *time.Time
	if err := pg.QueryRow(t.Context(), `SELECT aal, step_up_verified_at FROM iam_sessions WHERE token_sha256=$1`, browserSessionDigest(t, browser)).Scan(&aal, &stepUp); err != nil {
		t.Fatal(err)
	}
	if aal != wantAAL || (stepUp != nil) != wantStepUp || (stepUp != nil && time.Since(*stepUp) > time.Minute) {
		t.Fatalf("session assurance = %s, verification = %v; expected %s, verification %v", aal, stepUp, wantAAL, wantStepUp)
	}
}

func browserSessionDigest(t *testing.T, browser harness.Browser) []byte {
	t.Helper()
	cookies := browser.Cookies.Cookies(browser.Origin)
	if len(cookies) != 1 {
		t.Fatal("expected one live session cookie in the browser")
	}
	digest := crypto.SHA256Sum(cookies[0].Value)
	return digest[:]
}

func browserRequest[T any](browser harness.Browser, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Origin", browser.Origin.String())
	return req
}

func customerUserUUID(t *testing.T, user *iamv1.User) string {
	t.Helper()
	id, err := iampub.ParseUserID(user.GetId())
	if err != nil {
		t.Fatal(err)
	}
	return id.UUID().String()
}

func generateTestTOTP(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}
