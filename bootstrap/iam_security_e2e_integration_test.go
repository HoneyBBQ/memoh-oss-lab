package bootstrap_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/bootstrap/iamtest"
	"github.com/felinics/memoh/v2/domains/iam"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	notifpub "github.com/felinics/memoh/v2/domains/notifications/public"
	commonv1 "github.com/felinics/memoh/v2/gen/proto/memoh/common/v1"
	iamadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/admin/v1"
	iamv1 "github.com/felinics/memoh/v2/gen/proto/memoh/iam/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/iam/v1/iamv1connect"
	notificationsadminv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/notifications/admin/v1/notificationsadminv1connect"
	notificationsv1 "github.com/felinics/memoh/v2/gen/proto/memoh/notifications/v1"
	"github.com/felinics/memoh/v2/gen/proto/memoh/notifications/v1/notificationsv1connect"
	"github.com/felinics/memoh/v2/kernel/crypto"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/httpkit"
	"github.com/felinics/memoh/v2/kernel/pagination"
	"github.com/felinics/memoh/v2/kernel/rpckit"
)

const (
	secBreakGlassEmail    = "sec-breakglass@example.com"
	secBreakGlassToken    = "sec-e2e-breakglass-token-with-sufficient-entropy"
	secJuniorGovRole      = "JUNIOR_GOVERNANCE"
	secSeniorGovRole      = "SENIOR_GOVERNANCE"
	secRateLimitPerIP     = 200
	secRateLimitPerEmail  = 5
	secAuditReason        = "OSS security E2E regression test"
	secUnregisteredRPCURL = "/memoh.nonexistent.v1.FakeService/Nope"
)

type securityE2EFixture struct {
	cfg        iam.Config
	provider   *testOAuthProvider
	pg         *pgx.Conn
	adminRW    *db.Pool
	public     *httptest.Server
	admin      *httptest.Server
	mail       func() []string
	staff      iamtest.StaffClients
	adminNotif notificationsadminv1connect.NotificationServiceClient
}

func TestOSSSecurityAndIAMBlindspotsPostgres18(t *testing.T) {
	f := newSecurityE2EFixture(t)

	t.Run("webauthn_passkey_ceremony_and_clone_replay_defense", f.testPasskeyCeremonyAndCloneDefense)
	t.Run("staff_governance_rbac_dominance_last_superadmin_oidc_break_glass", f.testStaffGovernanceOIDCAndBreakGlass)
	t.Run("oauth_takeover_prevention_invite_hygiene_and_email_change", f.testOAuthInviteAndEmailChange)
	t.Run("credentials_ratelimit_csrf_crossplane_hygiene_and_notifications", f.testCredentialsCSRFHygieneAndNotifications)
}

func newSecurityE2EFixture(t *testing.T) securityE2EFixture {
	t.Helper()
	stack := iamtest.Start(t)
	host, port, mail := iamtest.StartSMTP(t)
	stack.API.Notifications.SMTP.Host, stack.API.Notifications.SMTP.Port = host, port
	stack.API.IAM.MaxTeamsPerUser = 4
	stack.API.IAM.PublicRateLimitPerIP = secRateLimitPerIP
	stack.API.IAM.PublicRateLimitPerEmail = secRateLimitPerEmail

	cfg := &stack.API.IAM
	cfg.PublicBaseURL, cfg.AdminBaseURL = "https://api.example.com", "https://admin-api.example.com"
	cfg.FrontendBaseURL, cfg.AdminFrontendBaseURL = "https://app.example.com", "https://admin.example.com"
	provider := newTestOAuthProvider(t, cfg)
	cfg.StaffAuth.CustomRoles = append(cfg.StaffAuth.CustomRoles,
		iam.StaffRoleConfig{
			Name:        secJuniorGovRole,
			Priority:    60,
			Permissions: []string{"staff:read", string(iampub.PermStaffGovernanceWrite)},
		},
		iam.StaffRoleConfig{
			Name:        secSeniorGovRole,
			Priority:    100,
			Permissions: []string{"staff:read", string(iampub.PermStaffGovernanceWrite)},
		},
	)
	cfg.StaffAuth.BreakGlass = iam.BreakGlassConfig{
		Enabled: true,
		Accounts: []iam.BreakGlassAccountConfig{
			{
				Email:          secBreakGlassEmail,
				DisplayName:    "Security E2E Break-Glass",
				TokenSHA256Hex: crypto.SHA256Hex(secBreakGlassToken),
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate IAM config: %v", err)
	}
	if !stack.PreMigrated {
		if err := bootstrap.RunMigrations(t.Context(), stack.Migrator); err != nil {
			t.Fatalf("run migrations: %v", err)
		}
	}

	deps := iamtest.OpenAPI(t, stack.API)
	asm, err := bootstrap.Assemble(stack.API, deps)
	if err != nil {
		t.Fatalf("bootstrap.Assemble: %v", err)
	}
	servers := bootstrap.NewHTTPServers(stack.API, asm, nil)
	publicSrv := httptest.NewTestServer(t, servers.Public.Handler)
	publicSrv.StartTLS()
	adminSrv := httptest.NewTestServer(t, servers.Admin.Handler)
	adminSrv.StartTLS()
	iamtest.StartWorker(t, stack, bootstrap.AssembleWorkers)

	return securityE2EFixture{
		cfg:        *cfg,
		provider:   provider,
		pg:         iamtest.OpenMigrator(t, stack.Migrator),
		adminRW:    deps.AdminRWPool,
		public:     publicSrv,
		admin:      adminSrv,
		mail:       mail,
		staff:      iamtest.NewStaffClients(adminSrv.Client(), adminSrv.URL),
		adminNotif: notificationsadminv1connect.NewNotificationServiceClient(adminSrv.Client(), adminSrv.URL),
	}
}

func (f securityE2EFixture) testPasskeyCeremonyAndCloneDefense(t *testing.T) {
	ctx := t.Context()
	const email = "sec-passkey@example.com"

	owner := iamtest.NewBrowser(t, f.public)
	signed := iamtest.Login(t, owner, f.mail, email, "")
	userID := signed.GetUser().GetId()

	// 1. Register a real software ECDSA P-256 non-backup-eligible passkey (signCount=5).
	hwAuth := newTestAuthenticator(t, false)
	beginReg, err := owner.BeginPasskeyRegistration(ctx, browserRequest(owner, &iamv1.BeginPasskeyRegistrationRequest{}))
	creation := iamtest.Must(t, beginReg, err)
	finishReg, err := owner.FinishPasskeyRegistration(ctx, browserRequest(owner, &iamv1.FinishPasskeyRegistrationRequest{
		ChallengeId:                    creation.GetChallengeId(),
		Nickname:                       "Security Key P256",
		CredentialCreationResponseJson: hwAuth.registration(t, creation.GetOptionsJson(), testWebAuthnOrigin, 5),
	}))
	key := iamtest.Must(t, finishReg, err).GetPasskey()
	if key.GetId() == "" || key.GetNickname() != "Security Key P256" || key.GetBackupEligible() {
		t.Fatalf("unexpected registered passkey metadata: %+v", key)
	}
	listed, err := owner.ListPasskeys(ctx, browserRequest(owner, &iamv1.ListPasskeysRequest{}))
	if items := iamtest.Must(t, listed, err).GetItems(); len(items) != 1 || items[0].GetId() != key.GetId() {
		t.Fatalf("ListPasskeys = %+v, want single key %s", items, key.GetId())
	}

	// 2. Passwordless Passkey login (signCount=6) and verify session via GetMe.
	passkeyBrowser := iamtest.NewBrowser(t, f.public)
	loginProof := discoverableProof(t, passkeyBrowser, hwAuth, testWebAuthnOrigin, 6)
	loginResp, err := passkeyBrowser.FinishPasskeyLogin(ctx, browserRequest(passkeyBrowser, loginProof))
	loginOut := iamtest.Must(t, loginResp, err)
	if loginOut.GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED || loginOut.GetUser().GetId() != userID {
		t.Fatalf("passwordless passkey login unexpected result: %+v", loginOut)
	}
	assertBrowserLoginCookie(t, loginResp.Header())
	assertBrowserSession(t, f.pg, passkeyBrowser, "AAL2", true)
	meResp, err := passkeyBrowser.GetMe(ctx, browserRequest(passkeyBrowser, &iamv1.GetMeRequest{}))
	if me := iamtest.Must(t, meResp, err).GetUser(); me.GetId() != userID || me.GetEmail() != email {
		t.Fatalf("GetMe after passkey login = %+v, want user %s (%s)", me, userID, email)
	}

	// 3. Passkey MFA challenge (Email OTP -> MFA_REQUIRED -> Begin/FinishPasskeyMFAChallenge with signCount=7).
	mfaBrowser := iamtest.NewBrowser(t, f.public)
	ticket := beginMFALogin(t, mfaBrowser, f.mail, email, []string{"passkey"})
	beginMFA, err := mfaBrowser.BeginPasskeyMFAChallenge(ctx, browserRequest(mfaBrowser, &iamv1.BeginPasskeyMFAChallengeRequest{
		MfaTicket: ticket,
	}))
	mfaOpts := iamtest.Must(t, beginMFA, err)
	finishMFA, err := mfaBrowser.FinishPasskeyMFAChallenge(ctx, browserRequest(mfaBrowser, &iamv1.FinishPasskeyMFAChallengeRequest{
		MfaTicket:     ticket,
		ChallengeId:   mfaOpts.GetChallengeId(),
		AssertionJson: hwAuth.assertion(t, mfaOpts.GetOptionsJson(), testWebAuthnOrigin, 7),
	}))
	if iamtest.Must(t, finishMFA, err).GetOutcome() != iamv1.OtpOutcome_OTP_OUTCOME_AUTHENTICATED {
		t.Fatal("passkey MFA challenge did not complete login")
	}
	assertBrowserLoginCookie(t, finishMFA.Header())
	assertBrowserSession(t, f.pg, mfaBrowser, "AAL2", true)
	mfaMe, err := mfaBrowser.GetMe(ctx, browserRequest(mfaBrowser, &iamv1.GetMeRequest{}))
	if iamtest.Must(t, mfaMe, err).GetUser().GetId() != userID {
		t.Fatal("GetMe after passkey MFA failed to identify user")
	}

	// 4. Passkey Step-Up (expire step_up_verified_at -> Begin/FinishPasskeyStepUp with signCount=8).
	if _, execErr := f.pg.Exec(ctx, `UPDATE iam_sessions SET step_up_verified_at = now() - interval '10 minutes' WHERE token_sha256 = $1`, browserSessionDigest(t, passkeyBrowser)); execErr != nil {
		t.Fatalf("backdate step_up_verified_at: %v", execErr)
	}
	_, err = passkeyBrowser.BeginPasskeyRegistration(ctx, browserRequest(passkeyBrowser, &iamv1.BeginPasskeyRegistrationRequest{}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStepUpRequired)
	beginStepUp, err := passkeyBrowser.BeginPasskeyStepUp(ctx, browserRequest(passkeyBrowser, &iamv1.BeginPasskeyStepUpRequest{}))
	stepUpOpts := iamtest.Must(t, beginStepUp, err)
	finishStepUp, err := passkeyBrowser.FinishPasskeyStepUp(ctx, browserRequest(passkeyBrowser, &iamv1.FinishPasskeyStepUpRequest{
		ChallengeId:   stepUpOpts.GetChallengeId(),
		AssertionJson: hwAuth.assertion(t, stepUpOpts.GetOptionsJson(), testWebAuthnOrigin, 8),
	}))
	iamtest.Must(t, finishStepUp, err)
	assertBrowserSession(t, f.pg, passkeyBrowser, "AAL2", true)
	afterStepUp, err := passkeyBrowser.GetMe(ctx, browserRequest(passkeyBrowser, &iamv1.GetMeRequest{}))
	if exp := iamtest.Must(t, afterStepUp, err).GetStepUpExpiresAt(); exp == nil || !exp.AsTime().After(time.Now()) {
		t.Fatalf("GetMe after Passkey Step-Up missing future step_up_expires_at: %v", exp)
	}

	// 5. SignCount clone/replay attack: both equal (8) and rolled-back (4) signCounts MUST be rejected with ZERO session minted!
	for _, replayCount := range []uint32{8, 4} {
		cloneBrowser := iamtest.NewBrowser(t, f.public)
		replayProof := discoverableProof(t, cloneBrowser, hwAuth, testWebAuthnOrigin, replayCount)
		replayResp, replayErr := cloneBrowser.FinishPasskeyLogin(ctx, browserRequest(cloneBrowser, replayProof))
		iamtest.AssertCode(t, replayErr, connect.CodePermissionDenied, iampub.CodePasskeyCloned)
		if replayResp != nil && len(replayResp.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("clone replay (count=%d) unexpectedly emitted Set-Cookie header", replayCount)
		}
		if len(cloneBrowser.Cookies.Cookies(cloneBrowser.Origin)) != 0 {
			t.Fatalf("clone replay (count=%d) unexpectedly stored session cookie", replayCount)
		}
		_, unauthErr := cloneBrowser.GetMe(ctx, browserRequest(cloneBrowser, &iamv1.GetMeRequest{}))
		iamtest.AssertCode(t, unauthErr, connect.CodeUnauthenticated, "")
	}
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_passkey_credentials WHERE id = $1 AND sign_count = 8`, key.GetId()), 1)
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_auth_security_events WHERE action = 'passkey_clone_detected' AND target_id = $1 AND outcome = 'failure'`, key.GetId()), 2)
}

func (f securityE2EFixture) testStaffGovernanceOIDCAndBreakGlass(t *testing.T) {
	ctx := t.Context()

	// Provision one sole active SUPERADMIN plus OPS, JUNIOR_GOVERNANCE (60), and SENIOR_GOVERNANCE (100).
	superAuth := iamtest.IssueStaffSession(t, f.adminRW, "sec-superadmin@memoh.test", iampub.StaffSuperadmin)
	opsAuth := iamtest.IssueStaffSession(t, f.adminRW, "sec-ops@memoh.test", iampub.StaffOps)
	juniorAuth := iamtest.IssueStaffSession(t, f.adminRW, "sec-junior-gov@memoh.test", secJuniorGovRole)
	seniorAuth := iamtest.IssueStaffSession(t, f.adminRW, "sec-senior-gov@memoh.test", secSeniorGovRole)

	// 1. GetStaffMe returns canonical stf_... ID, non-zero created_at/updated_at, and populated permissions[].
	superMeResp, err := f.staff.GetStaffMe(ctx, staffAuthReq(superAuth, &iamadminv1.GetStaffMeRequest{Reason: secAuditReason}))
	superMe := iamtest.Must(t, superMeResp, err)
	assertCanonicalStaffProfile(t, superMe, iampub.StaffSuperadmin, string(iampub.PermStaffGovernanceWrite))
	superStaffID := superMe.GetStaff().GetId()

	opsMeResp, err := f.staff.GetStaffMe(ctx, staffAuthReq(opsAuth, &iamadminv1.GetStaffMeRequest{Reason: secAuditReason}))
	opsMe := iamtest.Must(t, opsMeResp, err)
	assertCanonicalStaffProfile(t, opsMe, iampub.StaffOps, string(iampub.PermStaffWrite))
	if slices.Contains(opsMe.GetPermissions(), string(iampub.PermStaffGovernanceWrite)) {
		t.Fatalf("OPS must not receive %s permission: %v", iampub.PermStaffGovernanceWrite, opsMe.GetPermissions())
	}
	opsStaffID := opsMe.GetStaff().GetId()

	// 2. OPS is denied (CodePermissionDenied) on all 4 staff governance mutations.
	_, err = f.staff.CreateStaffUser(ctx, staffAuthReq(opsAuth, &iamadminv1.CreateStaffUserRequest{
		Email: "ops-denied@memoh.test", DisplayName: "Denied", Role: iampub.StaffReadOnly, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = f.staff.UpdateStaffUserStatus(ctx, staffAuthReq(opsAuth, &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: superStaffID, Status: iampub.StaffStatusDisabled, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = f.staff.UpdateStaffUserRole(ctx, staffAuthReq(opsAuth, &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: opsStaffID, Role: iampub.StaffSuperadmin, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = f.staff.RevokeStaffSessions(ctx, staffAuthReq(opsAuth, &iamadminv1.RevokeStaffSessionsRequest{
		StaffUserId: superStaffID, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")

	// 3. Role dominance: JUNIOR_GOVERNANCE (priority 60 < SUPERADMIN 100) cannot mutate or assign SUPERADMIN.
	_, err = f.staff.UpdateStaffUserStatus(ctx, staffAuthReq(juniorAuth, &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: superStaffID, Status: iampub.StaffStatusDisabled, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStaffRoleDominance)
	_, err = f.staff.UpdateStaffUserRole(ctx, staffAuthReq(juniorAuth, &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: superStaffID, Role: iampub.StaffOps, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStaffRoleDominance)
	_, err = f.staff.UpdateStaffUserRole(ctx, staffAuthReq(juniorAuth, &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: opsStaffID, Role: iampub.StaffSuperadmin, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStaffRoleDominance)
	_, err = f.staff.CreateStaffUser(ctx, staffAuthReq(juniorAuth, &iamadminv1.CreateStaffUserRequest{
		Email: "junior-escalate@memoh.test", DisplayName: "Escalate", Role: iampub.StaffSuperadmin, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStaffRoleDominance)
	_, err = f.staff.RevokeStaffSessions(ctx, staffAuthReq(juniorAuth, &iamadminv1.RevokeStaffSessionsRequest{
		StaffUserId: superStaffID, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeStaffRoleDominance)

	// 4. Self-disable & self-demotion blocked with CodeFailedPrecondition.
	_, err = f.staff.UpdateStaffUserStatus(ctx, staffAuthReq(superAuth, &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: superStaffID, Status: iampub.StaffStatusDisabled, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeStaffSelfMutationForbidden)
	_, err = f.staff.UpdateStaffUserRole(ctx, staffAuthReq(superAuth, &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: superStaffID, Role: iampub.StaffOps, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeStaffSelfMutationForbidden)

	// 5. Last-active-SUPERADMIN guard: SENIOR_GOVERNANCE (rank 100) cannot disable or demote the sole active SUPERADMIN.
	_, err = f.staff.UpdateStaffUserStatus(ctx, staffAuthReq(seniorAuth, &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: superStaffID, Status: iampub.StaffStatusDisabled, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeLastSuperadminProtected)
	_, err = f.staff.UpdateStaffUserRole(ctx, staffAuthReq(seniorAuth, &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: superStaffID, Role: iampub.StaffOps, Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeLastSuperadminProtected)

	// 6. SUPERADMIN succeeds on CreateStaffUser, UpdateStaffUserRole, RevokeStaffSessions, and UpdateStaffUserStatus.
	createdResp, err := f.staff.CreateStaffUser(ctx, staffAuthReq(superAuth, &iamadminv1.CreateStaffUserRequest{
		Email: "sec-created-staff@memoh.test", DisplayName: "Created Staff", Role: iampub.StaffReadOnly, Reason: secAuditReason,
	}))
	createdStaff := iamtest.Must(t, createdResp, err).GetStaff()
	_ = staffUserUUID(t, createdStaff)
	if createdStaff.GetRole() != iampub.StaffReadOnly || createdStaff.GetStatus() != iampub.StaffStatusActive ||
		createdStaff.GetCreatedAt().AsTime().IsZero() || createdStaff.GetUpdatedAt().AsTime().IsZero() {
		t.Fatalf("unexpected created staff user: %+v", createdStaff)
	}

	promotedResp, err := f.staff.UpdateStaffUserRole(ctx, staffAuthReq(superAuth, &iamadminv1.UpdateStaffUserRoleRequest{
		StaffUserId: createdStaff.GetId(), Role: iampub.StaffOps, Reason: secAuditReason,
	}))
	if got := iamtest.Must(t, promotedResp, err).GetStaff(); got.GetRole() != iampub.StaffOps {
		t.Fatalf("UpdateStaffUserRole role = %q, want OPS", got.GetRole())
	}

	revokedResp, err := f.staff.RevokeStaffSessions(ctx, staffAuthReq(superAuth, &iamadminv1.RevokeStaffSessionsRequest{
		StaffUserId: opsStaffID, Reason: secAuditReason,
	}))
	if count := iamtest.Must(t, revokedResp, err).GetRevokedSessions(); count < 1 {
		t.Fatalf("RevokeStaffSessions revoked = %d, want >= 1", count)
	}
	// Revoked staff session MUST immediately fail with CodeUnauthenticated.
	_, err = f.staff.GetStaffMe(ctx, staffAuthReq(opsAuth, &iamadminv1.GetStaffMeRequest{Reason: secAuditReason}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")

	disabledResp, err := f.staff.UpdateStaffUserStatus(ctx, staffAuthReq(superAuth, &iamadminv1.UpdateStaffUserStatusRequest{
		StaffUserId: createdStaff.GetId(), Status: iampub.StaffStatusDisabled, Reason: secAuditReason,
	}))
	if got := iamtest.Must(t, disabledResp, err).GetStaff(); got.GetStatus() != iampub.StaffStatusDisabled {
		t.Fatalf("UpdateStaffUserStatus status = %q, want DISABLED", got.GetStatus())
	}

	// 7. Live Staff OIDC PKCE/State/Nonce login against local mock OIDC server.
	const staffOIDCPath = "/admin/auth/v1/oidc"
	startStaffOIDC := func() oauthCeremony {
		return startOAuthCeremony(t, f.provider, f.admin, "staff", staffOIDCPath+"/start", staffOIDCPath+"/callback", f.cfg.AdminBaseURL, staffBindingCookie)
	}
	badNonceRes := startStaffOIDC().finish(t, testOAuthClaims{
		Subject: "sec-oidc-staff", Email: "sec-oidc-staff@memoh.test", Verified: true, Name: "OIDC Staff", Groups: []string{"ops"}, WrongNonce: true,
	})
	assertRFCProblem(t, badNonceRes, http.StatusForbidden, iampub.CodeOAuthInvalidIdentity)

	oidcRes := startStaffOIDC().finish(t, testOAuthClaims{
		Subject: "sec-oidc-staff", Email: "sec-oidc-staff@memoh.test", Verified: true, Name: "OIDC Staff", Groups: []string{"ops", "support"},
	})
	oidcCookie := assertOAuthLogin(t, oidcRes, f.cfg.AdminFrontendBaseURL, iampub.StaffCookieName)
	oidcMeResp, err := f.staff.GetStaffMe(ctx, cookieRequest(oidcCookie, &iamadminv1.GetStaffMeRequest{Reason: secAuditReason}))
	assertCanonicalStaffProfile(t, iamtest.Must(t, oidcMeResp, err), iampub.StaffOps, string(iampub.PermStaffWrite))

	// 8. Break-Glass emergency login (invalid token rejected; valid token mints SUPERADMIN session).
	bgCall := func(token string) (*connect.Response[iamadminv1.BreakGlassLoginResponse], error) {
		req := connect.NewRequest(&iamadminv1.BreakGlassLoginRequest{
			Email:          secBreakGlassEmail,
			EmergencyToken: token,
			Reason:         "Emergency incident recovery during OIDC outage",
		})
		req.Header().Set("Origin", f.cfg.AdminFrontendBaseURL)
		return f.staff.BreakGlassLogin(ctx, req)
	}
	_, err = bgCall("wrong-break-glass-token")
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeBreakGlassInvalid)

	bgResp, err := bgCall(secBreakGlassToken)
	bgOut := iamtest.Must(t, bgResp, err)
	if !bgOut.GetStaff().GetIsBreakGlass() || bgOut.GetStaff().GetRole() != iampub.StaffSuperadmin {
		t.Fatalf("unexpected BreakGlassLogin staff payload: %+v", bgOut.GetStaff())
	}
	bgCookie := findCookie(&http.Response{Header: bgResp.Header()}, iampub.StaffCookieName)
	if bgCookie == nil || bgCookie.Value == "" || !bgCookie.Secure || !bgCookie.HttpOnly {
		t.Fatalf("BreakGlassLogin over TLS did not set secure HttpOnly %s cookie", iampub.StaffCookieName)
	}
	bgMeResp, err := f.staff.GetStaffMe(ctx, cookieRequest(bgCookie, &iamadminv1.GetStaffMeRequest{Reason: secAuditReason}))
	assertCanonicalStaffProfile(t, iamtest.Must(t, bgMeResp, err), iampub.StaffSuperadmin, string(iampub.PermStaffGovernanceWrite))
}

func (f securityE2EFixture) testOAuthInviteAndEmailChange(t *testing.T) {
	ctx := t.Context()
	const victimEmail = "sec-victim@example.com"
	const victimName = "Victim Owner"

	owner := iamtest.NewBrowser(t, f.public)
	ch := iamtest.Challenge(t, owner, f.mail, victimEmail, "")
	ch.UserDisplayName = victimName
	signed := iamtest.Complete(t, owner, ch)
	victimUUID := customerUserUUID(t, signed.GetUser())
	teamID := signed.GetActiveTeamId()

	// 1. Unverified-email OAuth identity CANNOT silently link/take over existing account; tampered state rejected.
	startGoogle := func() oauthCeremony {
		return startOAuthCeremony(t, f.provider, f.public, "google", "/auth/v1/oauth/google/start?return_to=%2F", "/auth/v1/oauth/google/callback", f.cfg.PublicBaseURL, customerBindingCookie)
	}
	unverifiedGoogle := startGoogle().finish(t, testOAuthClaims{
		Subject: "attacker-google-unverified", Email: victimEmail, Verified: false, Name: "Attacker",
	})
	assertRFCProblem(t, unverifiedGoogle, http.StatusForbidden, iampub.CodeOAuthEmailUnverified)
	if findCookie(unverifiedGoogle, customerSessionCookie) != nil {
		t.Fatal("unverified Google OAuth minted a session cookie")
	}
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_oauth_identities WHERE user_id = $1`, victimUUID), 0)

	startGitHub := func() oauthCeremony {
		return startOAuthCeremony(t, f.provider, f.public, "github", "/auth/v1/oauth/github/start?return_to=%2F", "/auth/v1/oauth/github/callback", f.cfg.PublicBaseURL, customerBindingCookie)
	}
	unverifiedGitHub := startGitHub().finish(t, testOAuthClaims{
		Subject: "7777666655", Email: victimEmail, Verified: false, Name: "Attacker GH",
	})
	assertRFCProblem(t, unverifiedGitHub, http.StatusForbidden, iampub.CodeOAuthEmailUnverified)
	if findCookie(unverifiedGitHub, customerSessionCookie) != nil {
		t.Fatal("unverified GitHub OAuth minted a session cookie")
	}

	tamperedCeremony := startGoogle()
	_, code := tamperedCeremony.grant(t, testOAuthClaims{
		Subject: "attacker-tampered-state", Email: victimEmail, Verified: true,
	})
	callsBefore := f.provider.calls.Load()
	tamperedRes := tamperedCeremony.callback(t, strings.Repeat("X", 32), code, tamperedCeremony.cookie, "")
	assertRFCProblem(t, tamperedRes, http.StatusForbidden, iampub.CodeOAuthInvalidState)
	if f.provider.calls.Load() != callsBefore || findCookie(tamperedRes, customerSessionCookie) != nil {
		t.Fatal("tampered OAuth state reached token exchange or minted a session")
	}

	// 2. AbortPendingEmailChange cancels caller's pending email change WITHOUT revoking active browser session.
	stepProof := beginEmailStepUp(t, owner, f.mail, victimEmail)
	stepResp, err := owner.VerifyStepUp(ctx, browserRequest(owner, stepProof))
	iamtest.Must(t, stepResp, err)
	beginChangeResp, err := owner.BeginEmailChange(ctx, browserRequest(owner, &iamv1.BeginEmailChangeRequest{
		NewEmail: "sec-victim-next@example.net",
	}))
	changeID := iamtest.Must(t, beginChangeResp, err).GetRequestId()
	pendingBefore, err := owner.GetPendingEmailChange(ctx, browserRequest(owner, &iamv1.GetPendingEmailChangeRequest{}))
	if p := iamtest.Must(t, pendingBefore, err).GetPending(); p == nil || p.GetRequestId() != changeID {
		t.Fatalf("GetPendingEmailChange before abort = %+v, want request_id %s", p, changeID)
	}
	abortResp, err := owner.AbortPendingEmailChange(ctx, browserRequest(owner, &iamv1.AbortPendingEmailChangeRequest{}))
	iamtest.Must(t, abortResp, err)
	pendingAfter, err := owner.GetPendingEmailChange(ctx, browserRequest(owner, &iamv1.GetPendingEmailChangeRequest{}))
	if p := iamtest.Must(t, pendingAfter, err).GetPending(); p != nil {
		t.Fatalf("expected nil pending email change after abort, got %+v", p)
	}
	assertCount(t, f.pg.QueryRow(ctx, `SELECT count(*) FROM iam_email_change_requests WHERE id = $1 AND status = 'CANCELED'`, changeID), 1)
	meAfterAbort, err := owner.GetMe(ctx, browserRequest(owner, &iamv1.GetMeRequest{}))
	if iamtest.Must(t, meAfterAbort, err).GetUser().GetEmail() != victimEmail {
		t.Fatal("AbortPendingEmailChange unexpectedly invalidated active session or altered email")
	}

	// 3. Duplicate PENDING invitation -> CodeAlreadyExists; ResendTeamInvitation rotates token & invalidates old token.
	const inviteeEmail = "sec-invitee@example.com"
	const inviteeName = "Invited Teammate"
	beforeFirst := len(f.mail())
	invResp, err := owner.CreateTeamInvitation(ctx, browserTeamRequest(owner, teamID, &iamv1.CreateTeamInvitationRequest{
		Email: inviteeEmail, Role: string(iampub.RoleMember), Locale: "en-US",
	}))
	invID := iamtest.Must(t, invResp, err).GetInvitation().GetId()
	oldToken := iamtest.WaitMail(t, f.mail, beforeFirst, inviteeEmail, inviteTokenPattern)

	_, err = owner.CreateTeamInvitation(ctx, browserTeamRequest(owner, teamID, &iamv1.CreateTeamInvitationRequest{
		Email: strings.ToUpper(inviteeEmail), Role: string(iampub.RoleAdmin), Locale: "en-US",
	}))
	iamtest.AssertCode(t, err, connect.CodeAlreadyExists, iampub.CodeInvitationAlreadyPending)

	beforeResend := len(f.mail())
	resendResp, err := owner.ResendTeamInvitation(ctx, browserTeamRequest(owner, teamID, &iamv1.ResendTeamInvitationRequest{
		InvitationId: invID, Locale: "en-US",
	}))
	iamtest.Must(t, resendResp, err)
	newToken := iamtest.WaitMail(t, f.mail, beforeResend, inviteeEmail, inviteTokenPattern)
	if newToken == "" || newToken == oldToken {
		t.Fatalf("ResendTeamInvitation did not rotate invitation token (old=%q new=%q)", oldToken, newToken)
	}

	_, err = owner.InspectInvitation(ctx, browserRequest(owner, &iamv1.InspectInvitationRequest{Token: oldToken}))
	iamtest.AssertCode(t, err, connect.CodeNotFound, iampub.CodeInviteNotFound)
	inspectNew, err := owner.InspectInvitation(ctx, browserRequest(owner, &iamv1.InspectInvitationRequest{Token: newToken}))
	if st := iamtest.Must(t, inspectNew, err).GetStatus(); st != string(iampub.InvitationPending) {
		t.Fatalf("InspectInvitation(newToken) status = %q, want PENDING", st)
	}

	invitee := iamtest.NewBrowser(t, f.public)
	invCh := iamtest.Challenge(t, invitee, f.mail, inviteeEmail, "")
	invCh.UserDisplayName = inviteeName
	iamtest.Complete(t, invitee, invCh)
	_, err = invitee.AcceptInvitation(ctx, browserRequest(invitee, &iamv1.AcceptInvitationRequest{InviteToken: oldToken}))
	iamtest.AssertCode(t, err, connect.CodeNotFound, iampub.CodeInviteNotFound)
	acceptedResp, err := invitee.AcceptInvitation(ctx, browserRequest(invitee, &iamv1.AcceptInvitationRequest{InviteToken: newToken}))
	iamtest.Must(t, acceptedResp, err)

	// 4. TeamMember hydration & GetCurrentTeam (my_role + permissions[]).
	membersResp, err := owner.ListTeamMembers(ctx, browserTeamRequest(owner, teamID, &iamv1.ListTeamMembersRequest{Limit: 20}))
	members := iamtest.Must(t, membersResp, err).GetItems()
	if len(members) != 2 {
		t.Fatalf("ListTeamMembers count = %d, want 2", len(members))
	}
	hydratedByEmail := make(map[string]*iamv1.TeamMember, len(members))
	for _, m := range members {
		hydratedByEmail[m.GetEmail()] = m
	}
	for wantEmail, wantName := range map[string]string{victimEmail: victimName, inviteeEmail: inviteeName} {
		m, ok := hydratedByEmail[wantEmail]
		if !ok || m.GetDisplayName() != wantName || m.GetUserStatus() != string(iampub.UserActive) {
			t.Fatalf("TeamMember hydration mismatch for %s: got %+v", wantEmail, m)
		}
	}

	ownerTeamResp, err := owner.GetCurrentTeam(ctx, browserTeamRequest(owner, teamID, &iamv1.GetCurrentTeamRequest{}))
	ownerTeam := iamtest.Must(t, ownerTeamResp, err)
	if !strings.HasPrefix(ownerTeam.GetTeam().GetId(), "tm_") || ownerTeam.GetMyRole() != string(iampub.RoleOwner) ||
		!slices.Contains(ownerTeam.GetPermissions(), string(iampub.PermTeamRead)) ||
		!slices.Contains(ownerTeam.GetPermissions(), string(iampub.PermInvitationManage)) ||
		!slices.Contains(ownerTeam.GetPermissions(), string(iampub.PermTeamDelete)) {
		t.Fatalf("unexpected OWNER GetCurrentTeam response: team=%s role=%q perms=%v", ownerTeam.GetTeam().GetId(), ownerTeam.GetMyRole(), ownerTeam.GetPermissions())
	}

	memberTeamResp, err := invitee.GetCurrentTeam(ctx, browserTeamRequest(invitee, teamID, &iamv1.GetCurrentTeamRequest{}))
	memberTeam := iamtest.Must(t, memberTeamResp, err)
	if memberTeam.GetMyRole() != string(iampub.RoleMember) ||
		!slices.Contains(memberTeam.GetPermissions(), string(iampub.PermTeamRead)) ||
		slices.Contains(memberTeam.GetPermissions(), string(iampub.PermInvitationManage)) {
		t.Fatalf("unexpected MEMBER GetCurrentTeam response: role=%q perms=%v", memberTeam.GetMyRole(), memberTeam.GetPermissions())
	}
}

func (f securityE2EFixture) testCredentialsCSRFHygieneAndNotifications(t *testing.T) {
	ctx := t.Context()
	staffAuth := iamtest.IssueStaffSession(t, f.adminRW, "sec-hygiene-ops@memoh.test", iampub.StaffOps)

	userA := iamtest.NewBrowser(t, f.public)
	signedA := iamtest.Login(t, userA, f.mail, "sec-pat-a@example.com", "")
	userAID, teamA := signedA.GetUser().GetId(), signedA.GetActiveTeamId()

	userB := iamtest.NewBrowser(t, f.public)
	signedB := iamtest.Login(t, userB, f.mail, "sec-pat-b@example.com", "")
	teamB := signedB.GetActiveTeamId()

	// 1. Narrow-scope PAT (iam:team:read only) & cross-team / cross-plane denial.
	readPATResp, err := userA.CreatePersonalAccessToken(ctx, browserRequest(userA, &iamv1.CreatePersonalAccessTokenRequest{
		Name: "narrow-team-read", ScopedTeamId: teamA, Scopes: []string{string(iampub.PermTeamRead)}, Environment: iampub.EnvLive,
	}))
	readPAT := iamtest.Must(t, readPATResp, err).GetRawToken()
	selfPATResp, err := userA.CreatePersonalAccessToken(ctx, browserRequest(userA, &iamv1.CreatePersonalAccessTokenRequest{
		Name: "self-and-team-read", ScopedTeamId: teamA, Scopes: []string{string(iampub.PermSelfRead), string(iampub.PermTeamRead)}, Environment: iampub.EnvLive,
	}))
	selfPAT := iamtest.Must(t, selfPATResp, err).GetRawToken()

	machine := iamtest.NewPublicClients(f.public.Client(), f.public.URL)
	gotTeamA, err := machine.GetCurrentTeam(ctx, machineRequest(readPAT, teamA, &iamv1.GetCurrentTeamRequest{}))
	if iamtest.Must(t, gotTeamA, err).GetTeam().GetId() != teamA {
		t.Fatal("narrow-scope PAT failed to read its own scoped team")
	}
	_, err = machine.UpdateTeam(ctx, machineRequest(readPAT, teamA, &iamv1.UpdateTeamRequest{DisplayName: new("Should Fail")}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = machine.CreateTeamInvitation(ctx, machineRequest(readPAT, teamA, &iamv1.CreateTeamInvitationRequest{Email: "pat-denied@example.com", Role: string(iampub.RoleMember)}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = machine.GetCurrentTeam(ctx, machineRequest(readPAT, teamB, &iamv1.GetCurrentTeamRequest{}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")
	_, err = f.staff.GetStaffMe(ctx, machineRequest(readPAT, "", &iamadminv1.GetStaffMeRequest{Reason: secAuditReason}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")

	// 2. Suspending team or user IMMEDIATELY invalidates existing PATs.
	suspTeamResp, err := f.staff.SuspendTeam(ctx, staffAuthReq(staffAuth, &iamadminv1.SuspendTeamRequest{
		TeamId: teamA, Reason: secAuditReason,
	}))
	if iamtest.Must(t, suspTeamResp, err).GetTeam().GetStatus() != string(iampub.TeamSuspended) {
		t.Fatal("SuspendTeam did not transition team to SUSPENDED")
	}
	_, err = machine.GetCurrentTeam(ctx, machineRequest(readPAT, teamA, &iamv1.GetCurrentTeamRequest{}))
	iamtest.AssertCode(t, err, connect.CodePermissionDenied, "")

	unsuspTeamResp, err := f.staff.UnsuspendTeam(ctx, staffAuthReq(staffAuth, &iamadminv1.UnsuspendTeamRequest{
		TeamId: teamA, Reason: secAuditReason,
	}))
	if iamtest.Must(t, unsuspTeamResp, err).GetTeam().GetStatus() != string(iampub.TeamActive) {
		t.Fatal("UnsuspendTeam did not reactivate team")
	}
	restoredTeamResp, err := machine.GetCurrentTeam(ctx, machineRequest(readPAT, teamA, &iamv1.GetCurrentTeamRequest{}))
	iamtest.Must(t, restoredTeamResp, err)

	suspUserResp, err := f.staff.SuspendUser(ctx, staffAuthReq(staffAuth, &iamadminv1.SuspendUserRequest{
		UserId: userAID, Reason: secAuditReason,
	}))
	if iamtest.Must(t, suspUserResp, err).GetUser().GetStatus() != string(iampub.UserSuspended) {
		t.Fatal("SuspendUser did not transition user to SUSPENDED")
	}
	_, err = machine.GetCurrentTeam(ctx, machineRequest(readPAT, teamA, &iamv1.GetCurrentTeamRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	_, err = machine.GetMe(ctx, machineRequest(selfPAT, "", &iamv1.GetMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")
	_, err = userA.GetMe(ctx, browserRequest(userA, &iamv1.GetMeRequest{}))
	iamtest.AssertCode(t, err, connect.CodeUnauthenticated, "")

	// 3. Brute-force rate-limit (CodeResourceExhausted / iam.rate_limited) on SendEmailOTP & VerifyEmailOTP.
	f.assertOTPRateLimits(t)

	// 4. CSRF checks: Origin: https://evil.example, Origin: null, Sec-Fetch-Site: cross-site -> HTTP 403.
	f.assertCSRFRejected(t, userB)

	// 5. Route-before-authn: invalid Bearer to unregistered path -> HTTP 404 (NOT 401) on public & admin listeners.
	assertUnregisteredPathReturns404(t, f.public, secUnregisteredRPCURL)
	assertUnregisteredPathReturns404(t, f.admin, secUnregisteredRPCURL)

	// 6. Global \x00 wire hygiene -> CodeInvalidArgument (rpc.invalid_string), ZERO 500s.
	_, err = f.staff.ListUsers(ctx, staffAuthReq(staffAuth, &iamadminv1.ListUsersRequest{
		Query: "bad\x00query", Reason: secAuditReason,
	}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, rpckit.CodeInvalidString)
	_, err = userB.UpdateMyProfile(ctx, browserRequest(userB, &iamv1.UpdateMyProfileRequest{
		DisplayName: new("alice\x00evil"),
	}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, rpckit.CodeInvalidString)
	_, err = userB.CreateTeam(ctx, browserRequest(userB, &iamv1.CreateTeamRequest{
		Slug: "nul-wire-check", DisplayName: "team\x00evil",
	}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, rpckit.CodeInvalidString)

	// 7. Negative limit -> CodeInvalidArgument (pagination.invalid_limit).
	_, err = userB.ListTeamMembers(ctx, browserTeamRequest(userB, teamB, &iamv1.ListTeamMembersRequest{Limit: -1}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, pagination.CodeInvalidLimit)

	// 8. Notifications hardening: fabricated channel key, ListAnnouncements lifecycleState, per-user DismissAnnouncement.
	f.assertNotificationsHardening(t, staffAuth, userB)
}

func (f securityE2EFixture) assertOTPRateLimits(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	probe := iamtest.NewBrowser(t, f.public)

	const sendTarget = "sec-rl-send@example.com"
	for i := range secRateLimitPerEmail {
		resp, err := probe.SendEmailOTP(ctx, browserRequest(probe, &iamv1.SendEmailOTPRequest{Email: sendTarget, Locale: "en-US"}))
		if err != nil {
			t.Fatalf("SendEmailOTP attempt %d unexpectedly failed: %v", i+1, err)
		}
		if resp.Msg.GetChallengeId() == "" {
			t.Fatalf("SendEmailOTP attempt %d returned empty challenge_id", i+1)
		}
	}
	_, err := probe.SendEmailOTP(ctx, browserRequest(probe, &iamv1.SendEmailOTPRequest{Email: sendTarget, Locale: "en-US"}))
	iamtest.AssertCode(t, err, connect.CodeResourceExhausted, iampub.CodeRateLimited)

	const verifyTarget = "sec-rl-verify@example.com"
	sentResp, err := probe.SendEmailOTP(ctx, browserRequest(probe, &iamv1.SendEmailOTPRequest{Email: verifyTarget, Locale: "en-US"}))
	challengeID := iamtest.Must(t, sentResp, err).GetChallengeId()
	for range secRateLimitPerEmail {
		_, verifyErr := probe.VerifyEmailOTP(ctx, browserRequest(probe, &iamv1.VerifyEmailOTPRequest{
			Email: verifyTarget, ChallengeId: challengeID, Code: "000000",
		}))
		iamtest.AssertCode(t, verifyErr, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	}
	_, err = probe.VerifyEmailOTP(ctx, browserRequest(probe, &iamv1.VerifyEmailOTPRequest{
		Email: verifyTarget, ChallengeId: challengeID, Code: "000000",
	}))
	iamtest.AssertCode(t, err, connect.CodeResourceExhausted, iampub.CodeRateLimited)
}

func (f securityE2EFixture) assertCSRFRejected(t *testing.T, browser iamtest.Browser) {
	t.Helper()
	cookies := browser.Cookies.Cookies(browser.Origin)
	if len(cookies) == 0 {
		t.Fatal("expected active browser session cookie for CSRF test")
	}
	cases := []struct {
		name         string
		origin       string
		secFetchSite string
	}{
		{name: "evil_origin", origin: "https://evil.example"},
		{name: "null_origin", origin: "null"},
		{name: "cross_site_fetch", secFetchSite: "cross-site"},
	}
	for _, tc := range cases {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodPost,
			f.public.URL+iamv1connect.AccountServiceUpdateMyProfileProcedure,
			bytes.NewBufferString(`{"displayName":"csrf-attack"}`),
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Connect-Protocol-Version", "1")
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.secFetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		res, err := f.public.Client().Do(req)
		if err != nil {
			t.Fatalf("CSRF probe %s: %v", tc.name, err)
		}
		body, _ := io.ReadAll(io.LimitReader(res.Body, 16<<10))
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("CSRF probe %s status = %d, want 403 (body=%s)", tc.name, res.StatusCode, string(body))
		}
		assertConnectJSONErrorDetail(t, tc.name, body, "permission_denied", httpkit.CodeCSRFRejected)
	}
}

func (f securityE2EFixture) assertNotificationsHardening(t *testing.T, staffAuth string, userB iamtest.Browser) {
	t.Helper()
	ctx := t.Context()

	userC := iamtest.NewBrowser(t, f.public)
	iamtest.Login(t, userC, f.mail, "sec-notif-c@example.com", "")

	notifB := newBrowserNotifClient(f.public, userB)
	notifC := newBrowserNotifClient(f.public, userC)

	// Fabricated channel key MUST be rejected with CodeInvalidArgument.
	_, err := notifB.UpdatePreferences(ctx, browserRequest(userB, &notificationsv1.UpdatePreferencesRequest{
		Patches: []*notificationsv1.PreferencePatch{
			{
				Category: string(notifpub.CategoryTeam),
				Channels: map[string]bool{"evil_key": true},
			},
		},
	}))
	iamtest.AssertCode(t, err, connect.CodeInvalidArgument, notifpub.CodeInvalidInput)

	// Create one ACTIVE banner and one DISABLED banner; verify ListAnnouncements(lifecycleState) filtering.
	now := time.Now().UTC()
	activeResp, err := f.adminNotif.CreateAnnouncement(ctx, staffAuthReq(staffAuth, &notificationsadminv1.CreateAnnouncementRequest{
		Severity: string(notifpub.SeverityInfo),
		Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
			"en-US": {Title: "Active Security Banner", Body: "Visible to users until dismissed."},
		},
		ActionPath: "/status",
		StartsAt:   timestamppb.New(now.Add(-5 * time.Minute)),
		EndsAt:     timestamppb.New(now.Add(2 * time.Hour)),
		Reason:     secAuditReason,
	}))
	activeID := iamtest.Must(t, activeResp, err).GetAnnouncement().GetId()

	toDisableResp, err := f.adminNotif.CreateAnnouncement(ctx, staffAuthReq(staffAuth, &notificationsadminv1.CreateAnnouncementRequest{
		Severity: string(notifpub.SeverityWarning),
		Locales: map[string]*notificationsv1.LocalizedAnnouncementText{
			"en-US": {Title: "Disabled Security Banner", Body: "Must be excluded from ACTIVE filter."},
		},
		ActionPath: "/status",
		StartsAt:   timestamppb.New(now.Add(-5 * time.Minute)),
		EndsAt:     timestamppb.New(now.Add(2 * time.Hour)),
		Reason:     secAuditReason,
	}))
	disabledID := iamtest.Must(t, toDisableResp, err).GetAnnouncement().GetId()
	disabledResp, err := f.adminNotif.DisableAnnouncement(ctx, staffAuthReq(staffAuth, &notificationsadminv1.DisableAnnouncementRequest{
		AnnouncementId: disabledID,
		Reason:         secAuditReason,
	}))
	iamtest.Must(t, disabledResp, err)

	listActiveResp, err := f.adminNotif.ListAnnouncements(ctx, staffAuthReq(staffAuth, &notificationsadminv1.ListAnnouncementsRequest{
		LifecycleState: "ACTIVE",
		Reason:         secAuditReason,
	}))
	activeIDs := announcementIDs(iamtest.Must(t, listActiveResp, err).GetItems())
	if !slices.Contains(activeIDs, activeID) || slices.Contains(activeIDs, disabledID) {
		t.Fatalf("ListAnnouncements(ACTIVE) = %v, want contains %s and excludes %s", activeIDs, activeID, disabledID)
	}

	listDisabledResp, err := f.adminNotif.ListAnnouncements(ctx, staffAuthReq(staffAuth, &notificationsadminv1.ListAnnouncementsRequest{
		LifecycleState: "DISABLED",
		Reason:         secAuditReason,
	}))
	disabledIDs := announcementIDs(iamtest.Must(t, listDisabledResp, err).GetItems())
	if !slices.Contains(disabledIDs, disabledID) || slices.Contains(disabledIDs, activeID) {
		t.Fatalf("ListAnnouncements(DISABLED) = %v, want contains %s and excludes %s", disabledIDs, disabledID, activeID)
	}

	// DismissAnnouncement hides banner for User B while keeping it visible for User C.
	beforeB, err := notifB.ListActiveAnnouncements(ctx, browserRequest(userB, &notificationsv1.ListActiveAnnouncementsRequest{}))
	if ids := announcementIDs(iamtest.Must(t, beforeB, err).GetItems()); !slices.Contains(ids, activeID) || slices.Contains(ids, disabledID) {
		t.Fatalf("User B initial ListActiveAnnouncements = %v, want contains %s and excludes %s", ids, activeID, disabledID)
	}
	dismissResp, err := notifB.DismissAnnouncement(ctx, browserRequest(userB, &notificationsv1.DismissAnnouncementRequest{
		AnnouncementId: activeID,
	}))
	iamtest.Must(t, dismissResp, err)

	afterB, err := notifB.ListActiveAnnouncements(ctx, browserRequest(userB, &notificationsv1.ListActiveAnnouncementsRequest{}))
	if ids := announcementIDs(iamtest.Must(t, afterB, err).GetItems()); slices.Contains(ids, activeID) {
		t.Fatalf("User B still saw dismissed announcement %s: %v", activeID, ids)
	}
	afterC, err := notifC.ListActiveAnnouncements(ctx, browserRequest(userC, &notificationsv1.ListActiveAnnouncementsRequest{}))
	if ids := announcementIDs(iamtest.Must(t, afterC, err).GetItems()); !slices.Contains(ids, activeID) {
		t.Fatalf("User C unexpectedly lost visibility of %s after User B dismissed it: %v", activeID, ids)
	}
}

func staffAuthReq[T any](authHeader string, msg *T) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", authHeader)
	return req
}

func browserTeamRequest[T any](browser iamtest.Browser, teamID string, msg *T) *connect.Request[T] {
	req := iamtest.TeamRequest(teamID, msg)
	req.Header().Set("Origin", browser.Origin.String())
	return req
}

func assertCanonicalStaffProfile(t *testing.T, resp *iamadminv1.GetStaffMeResponse, wantRole, wantPerm string) {
	t.Helper()
	st := resp.GetStaff()
	if !strings.HasPrefix(st.GetId(), "stf_") {
		t.Fatalf("GetStaffMe staff.id = %q, want stf_ prefix", st.GetId())
	}
	_ = staffUserUUID(t, st)
	if st.GetRole() != wantRole {
		t.Fatalf("GetStaffMe staff.role = %q, want %q", st.GetRole(), wantRole)
	}
	if st.GetCreatedAt() == nil || st.GetCreatedAt().AsTime().IsZero() ||
		st.GetUpdatedAt() == nil || st.GetUpdatedAt().AsTime().IsZero() {
		t.Fatalf("GetStaffMe missing non-zero timestamps: created=%v updated=%v", st.GetCreatedAt(), st.GetUpdatedAt())
	}
	if len(resp.GetPermissions()) == 0 || !slices.Contains(resp.GetPermissions(), wantPerm) {
		t.Fatalf("GetStaffMe permissions = %v, want non-empty containing %q", resp.GetPermissions(), wantPerm)
	}
}

func assertUnregisteredPathReturns404(t *testing.T, srv *httptest.Server, path string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+path, bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("Authorization", "Bearer bad")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("route-before-authn POST %s with invalid Bearer: HTTP %d, want 404 (body=%s)", path, res.StatusCode, string(body))
	}
	var wireErr struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &wireErr)
	if wireErr.Code == "unauthenticated" {
		t.Fatalf("route-before-authn POST %s leaked unauthenticated error: %s", path, string(body))
	}
}

func newBrowserNotifClient(srv *httptest.Server, browser iamtest.Browser) notificationsv1connect.NotificationServiceClient {
	client := *srv.Client()
	client.Jar = browser.Cookies
	client.Timeout = 15 * time.Second
	return notificationsv1connect.NewNotificationServiceClient(&client, srv.URL)
}

func assertConnectJSONErrorDetail(t *testing.T, label string, body []byte, wantConnectCode, wantDetailCode string) {
	t.Helper()
	var wire struct {
		Code    string `json:"code"`
		Details []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"details"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("%s decode connect JSON error: %v (body=%s)", label, err, string(body))
	}
	if wire.Code != wantConnectCode {
		t.Fatalf("%s connect JSON code = %q, want %q (body=%s)", label, wire.Code, wantConnectCode, string(body))
	}
	for _, d := range wire.Details {
		raw, err := base64.RawStdEncoding.DecodeString(d.Value)
		if err != nil {
			continue
		}
		var detail commonv1.ErrorDetail
		if proto.Unmarshal(raw, &detail) == nil && detail.GetCode() == wantDetailCode {
			return
		}
	}
	t.Fatalf("%s connect JSON details missing %q (body=%s)", label, wantDetailCode, string(body))
}

func announcementIDs(items []*notificationsv1.Announcement) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.GetId())
	}
	return out
}
