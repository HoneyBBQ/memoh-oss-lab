package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	iamadminv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/admin/v1"
	iamv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1"
	"github.com/felinics/memoh/v2/api/gen/go/memoh/iam/v1/iamv1connect"
	sitev1 "github.com/felinics/memoh/v2/api/gen/go/memoh/site/v1"
	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/e2e/harness"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/db"
)

var inviteTokenPattern = regexp.MustCompile(`/teams/invites/([[:alnum:]_]+)`)

func TestIAMPostgres18RedisRiverIntegration(t *testing.T) {
	app := harness.StartOSSApp(
		t,
		harness.WithMemoryMailer(),
		harness.WithWorker(),
		harness.WithConfigMutator(func(cfg *bootstrap.APIConfig) {
			cfg.IAM.OTPMaxAttempts = 3
			cfg.IAM.MaxTeamsPerUser = 4
			cfg.IAM.CredentialEnvironment = iampub.EnvTest
		}),
	)
	if !slices.Contains(app.Assembly.IAM.CustomerAuthMethods(), "email_otp") {
		t.Fatalf("expected CustomerAuthMethods() to include email_otp when MemoryMailer is wired, got %v", app.Assembly.IAM.CustomerAuthMethods())
	}
	migrator := app.OpenMigrator(t)

	t.Run("admission_waitlist_approval_and_invite_bypass", func(t *testing.T) {
		assertIAMAdmissions(t, app.Public, app.Staff, app.Mailer, app.Deps.AdminROPool, app.Deps.AdminRWPool)
	})
	t.Run("otp_expiry_attempts_and_replay", func(t *testing.T) {
		assertOTPFailures(t, app.Public, app.Mailer, migrator, int(app.Stack.API.IAM.OTPMaxAttempts))
	})
	t.Run("session_RLS_and_unrestricted_OSS_teams", func(t *testing.T) {
		assertIAMSessionAndRLS(t, app.Public, app.Mailer, app.Deps.Pool, migrator)
	})
	t.Run("concurrent_team_limit_advisory_lock", func(t *testing.T) {
		assertConcurrentTeamCreationLimit(t, app.Public, app.Mailer, app.Stack.API.IAM.MaxTeamsPerUser)
	})
	t.Run("team_key_and_PAT_authority", func(t *testing.T) {
		assertIAMMachineCredentials(t, app.Public, app.Mailer)
	})
}

func assertIAMAdmissions(t *testing.T, srv *httptest.Server, staff harness.StaffClients, mailer *harness.MemoryMailer, adminRO, adminRW *db.Pool) {
	t.Helper()
	ctx := t.Context()
	owner := harness.NewBrowser(t, srv)
	auth := harness.IssueStaffSession(t, adminRW, "ops-admissions@memoh.test", "OPS")
	const email = "waitlisted@example.com"
	setMode := func(mode iamadminv1.AdmissionMode) {
		t.Helper()
		resp, setErr := staff.UpdateAdmissionSettings(harness.StaffContext(ctx, auth), &iamadminv1.UpdateAdmissionSettingsRequest{
			AdmissionMode: mode,
			Reason:        "Integration test admission mode switch",
		})
		settings := harness.Must(t, resp, setErr).GetSettings()
		if settings.GetEffectiveMode() != mode || !settings.GetOverridden() {
			t.Fatalf("UpdateAdmissionSettings(%v) = %+v", mode, settings)
		}
	}
	t.Cleanup(func() {
		_, _ = staff.UpdateAdmissionSettings(harness.StaffContext(context.WithoutCancel(t.Context()), auth), &iamadminv1.UpdateAdmissionSettingsRequest{
			ClearOverride: true,
			Reason:        "Restore default admission mode after integration test",
		})
	})
	setMode(iamadminv1.AdmissionMode_ADMISSION_MODE_WAITLIST)
	metaResp, metaErr := owner.GetSiteMeta(ctx, &sitev1.GetSiteMetaRequest{})
	metaCaps := harness.Must(t, metaResp, metaErr).GetCapabilities()
	if !metaCaps.GetWaitlistEnabled() || metaCaps.GetAdmissionMode() != sitev1.AdmissionMode_ADMISSION_MODE_WAITLIST || !slices.Contains(metaCaps.GetFeatures(), "iam.waitlist") {
		t.Fatalf("GetSiteMeta did not reflect dynamic WAITLIST admission: %+v", metaCaps)
	}
	first := harness.ChallengeWithMailer(t, owner, mailer, email, "")
	resp, err := owner.VerifyEmailOTP(ctx, first)
	assertGatedOTP(t, owner, harness.Must(t, resp, err), iamv1.OtpOutcome_OTP_OUTCOME_WAITLIST_REQUIRED)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_users`), 0)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_teams`), 0)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM sys_domain_events WHERE event_type = $1`, iampub.EventUserCreatedV1), 0)
	_, err = owner.GetMe(ctx, &iamv1.GetMeRequest{})
	harness.AssertCode(t, err, connect.CodeUnauthenticated, "")

	listed, err := staff.ListWaitlistEntries(harness.StaffContext(ctx, auth), &iamadminv1.ListWaitlistEntriesRequest{Statuses: []string{string(iampub.WaitlistWaiting)}})
	entries := harness.Must(t, listed, err).GetItems()
	if len(entries) != 1 || entries[0].GetEmail() != email {
		t.Fatal("verified signup did not create the expected WAITING entry")
	}
	approved, err := staff.ApproveWaitlistEntry(harness.StaffContext(ctx, auth), &iamadminv1.ApproveWaitlistEntryRequest{EntryId: entries[0].GetId(), Reason: "Integration test approval"})
	if harness.Must(t, approved, err).GetEntry().GetStatus() != string(iampub.WaitlistApproved) {
		t.Fatal("waitlist entry was not approved")
	}
	_, err = owner.VerifyEmailOTP(ctx, first)
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	enrolled := harness.LoginWithMailer(t, owner, mailer, email, "")
	ownerTeam := enrolled.GetActiveTeamId()
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_waitlist_entries WHERE email_normalized = $1 AND status = 'CONVERTED'`, email), 1)

	// A challenge issued while open must still obey the policy at verification time.
	const blocked = "not-invited@example.com"
	outsider := harness.NewBrowser(t, srv)
	setMode(iamadminv1.AdmissionMode_ADMISSION_MODE_OPEN)
	metaOpenResp, metaOpenErr := owner.GetSiteMeta(ctx, &sitev1.GetSiteMetaRequest{})
	metaOpenCaps := harness.Must(t, metaOpenResp, metaOpenErr).GetCapabilities()
	if metaOpenCaps.GetWaitlistEnabled() || metaOpenCaps.GetAdmissionMode() != sitev1.AdmissionMode_ADMISSION_MODE_OPEN || slices.Contains(metaOpenCaps.GetFeatures(), "iam.waitlist") {
		t.Fatalf("GetSiteMeta did not clear dynamic WAITLIST feature when switched to OPEN: %+v", metaOpenCaps)
	}
	pending := harness.ChallengeWithMailer(t, outsider, mailer, blocked, "")
	setMode(iamadminv1.AdmissionMode_ADMISSION_MODE_INVITE_ONLY)
	denied, err := outsider.VerifyEmailOTP(ctx, pending)
	assertGatedOTP(t, outsider, harness.Must(t, denied, err), iamv1.OtpOutcome_OTP_OUTCOME_INVITE_REQUIRED)
	_, err = outsider.SubmitWaitlist(ctx, &iamv1.SubmitWaitlistRequest{Email: blocked})
	harness.AssertCode(t, err, connect.CodeFailedPrecondition, iampub.CodeWaitlistDisabled)
	// New uninvited OTP commands in INVITE_ONLY are opaque and deliver no usable challenge.
	sent, err := outsider.SendEmailOTP(ctx, &iamv1.SendEmailOTPRequest{Email: blocked})
	suppressed := harness.Must(t, sent, err)
	_, err = outsider.VerifyEmailOTP(ctx, &iamv1.VerifyEmailOTPRequest{Email: blocked, ChallengeId: suppressed.GetChallengeId(), Code: pending.GetCode()})
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_users`), 1)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_waitlist_entries`), 1)

	const invitedEmail = "invited@example.com"
	before := mailer.Count()
	invite, err := owner.CreateTeamInvitation(harness.TeamContext(ctx, ownerTeam), &iamv1.CreateTeamInvitationRequest{Email: invitedEmail, Role: string(iampub.RoleMember)})
	invitationID := harness.Must(t, invite, err).GetInvitation().GetId()
	token := extractInviteToken(t, mailer.WaitTeamInvitation(t, before, invitedEmail).ActionPath)
	joined := harness.LoginWithMailer(t, harness.NewBrowser(t, srv), mailer, invitedEmail, token)
	if len(joined.GetTeams()) != 1 || joined.GetActiveTeamId() != ownerTeam || joined.GetTeams()[0].GetMember().GetRole() != string(iampub.RoleMember) {
		t.Fatal("invite bypass did not place the new user in only the invited team as MEMBER")
	}
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_users`), 2)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_teams`), 1)
	harness.AssertCount(t, adminRO.RawPool().QueryRow(ctx, `SELECT count(*) FROM iam_team_invitations WHERE id = $1 AND status = 'ACCEPTED'`, invitationID), 1)
	// Tightening admission is not a lock-out for existing users.
	existing := harness.LoginWithMailer(t, harness.NewBrowser(t, srv), mailer, email, "")
	if existing.GetUser().GetId() != enrolled.GetUser().GetId() || existing.GetActiveTeamId() != ownerTeam {
		t.Fatal("existing account changed after admission mode switch")
	}
}

func assertGatedOTP(t *testing.T, b harness.Browser, got *iamv1.VerifyEmailOTPResponse, outcome iamv1.OtpOutcome) {
	t.Helper()
	if got.GetOutcome() != outcome || got.GetUser() != nil || len(got.GetTeams()) != 0 || got.GetActiveTeamId() != "" || len(b.Cookies.Cookies(b.Origin)) != 0 {
		t.Fatalf("expected gated outcome %v without account/team/session, got %v", outcome, got.GetOutcome())
	}
}

func assertOTPFailures(t *testing.T, srv *httptest.Server, mailer *harness.MemoryMailer, owner *pgx.Conn, maxAttempts int) {
	t.Helper()
	ctx := t.Context()
	browser := harness.NewBrowser(t, srv)
	expired := harness.ChallengeWithMailer(t, browser, mailer, "expired@example.com", "")
	// Backdate the challenge while preserving the constraint that it expires after creation.
	tag, err := owner.Exec(ctx, `UPDATE iam_otp_challenges SET expires_at = clock_timestamp() - interval '1 second', created_at = clock_timestamp() - interval '2 seconds' WHERE id = $1`, expired.GetChallengeId())
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("set the fixture challenge's expiry: %v (%d rows)", err, tag.RowsAffected())
	}
	_, err = browser.VerifyEmailOTP(ctx, expired)
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)

	locked := harness.ChallengeWithMailer(t, browser, mailer, "locked@example.com", "")
	wrong := proto.CloneOf(locked)
	if wrong.GetCode() == "000000" {
		wrong.Code = "111111"
	} else {
		wrong.Code = "000000"
	}
	for range maxAttempts {
		_, verifyErr := browser.VerifyEmailOTP(ctx, wrong)
		harness.AssertCode(t, verifyErr, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	}
	_, err = browser.VerifyEmailOTP(ctx, locked)
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	harness.AssertCount(t, owner.QueryRow(ctx, `SELECT attempts FROM iam_otp_challenges WHERE id = $1`, locked.GetChallengeId()), maxAttempts)
	harness.AssertCount(t, owner.QueryRow(ctx, `SELECT count(*) FROM iam_users WHERE email IN ($1, $2)`, expired.GetEmail(), locked.GetEmail()), 0)

	used := harness.ChallengeWithMailer(t, browser, mailer, "replay@example.com", "")
	_ = harness.Complete(t, browser, used)
	replay := harness.NewBrowser(t, srv)
	_, err = replay.VerifyEmailOTP(ctx, used)
	harness.AssertCode(t, err, connect.CodeUnauthenticated, iampub.CodeOTPInvalid)
	if len(replay.Cookies.Cookies(replay.Origin)) != 0 {
		t.Fatal("replayed OTP minted a session")
	}
}

func assertIAMSessionAndRLS(t *testing.T, srv *httptest.Server, mailer *harness.MemoryMailer, pool *db.Pool, owner *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	browser := harness.NewBrowser(t, srv)
	alice := harness.LoginWithMailer(t, browser, mailer, "alice@example.com", "")
	bob := harness.LoginWithMailer(t, harness.NewBrowser(t, srv), mailer, "bob@example.com", "")
	team := alice.GetActiveTeamId()
	me, err := browser.GetMe(ctx, &iamv1.GetMeRequest{})
	if got := harness.Must(t, me, err).GetUser(); got.GetId() != alice.GetUser().GetId() || got.GetEmail() != "alice@example.com" {
		t.Fatal("GetMe returned a different customer")
	}
	list, err := browser.ListMyTeams(ctx, &iamv1.ListMyTeamsRequest{})
	items := harness.Must(t, list, err).GetItems()
	if len(items) != 1 || items[0].GetTeam().GetId() != team || items[0].GetMember().GetRole() != string(iampub.RoleOwner) {
		t.Fatal("ListMyTeams must return only Alice's initial OWNER membership")
	}
	current, err := browser.GetCurrentTeam(harness.TeamContext(ctx, team), &iamv1.GetCurrentTeamRequest{})
	if harness.Must(t, current, err).GetTeam().GetId() != team {
		t.Fatal("GetCurrentTeam returned the wrong team")
	}
	for _, requested := range []string{"", bob.GetActiveTeamId()} {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+iamv1connect.TeamServiceGetCurrentTeamProcedure, bytes.NewBufferString(`{}`))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Connect-Protocol-Version", "1")
		if requested != "" {
			req.Header.Set("X-Memoh-Team-Id", requested)
		}
		for _, cookie := range browser.Cookies.Cookies(browser.Origin) {
			req.AddCookie(cookie)
		}
		denied, doErr := srv.Client().Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		_ = denied.Body.Close()
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("team context %q: HTTP %d, want 403", requested, denied.StatusCode)
		}
	}
	const scopedCount = `SELECT count(*) FROM iam_teams WHERE id = $1`
	id, err := iampub.ParseTeamID(team)
	if err != nil {
		t.Fatal(err)
	}
	other, err := iampub.ParseTeamID(bob.GetActiveTeamId())
	if err != nil {
		t.Fatal(err)
	}
	harness.AssertCount(t, pool.RawPool().QueryRow(ctx, scopedCount, id.UUID()), 0)
	harness.AssertCount(t, owner.QueryRow(ctx, scopedCount, id.UUID()), 0) // Even the schema owner is subject to FORCE RLS.
	for _, scope := range []uuid.UUID{id.UUID(), other.UUID()} {
		tx, txErr := pool.RawPool().Begin(ctx)
		if txErr != nil {
			t.Fatal(txErr)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(ctx)) })
		if _, execErr := tx.Exec(ctx, `SELECT set_config('app.team_id', $1, true)`, scope.String()); execErr != nil {
			t.Fatal(execErr)
		}
		want := 0
		if scope == id.UUID() {
			want = 1
		}
		harness.AssertCount(t, tx.QueryRow(ctx, scopedCount, id.UUID()), want)
		if rbErr := tx.Rollback(ctx); rbErr != nil {
			t.Fatal(rbErr)
		}
	}
	expected := map[string]bool{team: true}
	for _, slug := range []string{"alice-second", "alice-third", "alice-fourth"} {
		got, createErr := browser.CreateTeam(ctx, &iamv1.CreateTeamRequest{Slug: slug, DisplayName: slug})
		fresh := harness.Must(t, got, createErr).GetMembership()
		if fresh.GetTeam().GetSlug() != slug || fresh.GetMember().GetRole() != string(iampub.RoleOwner) || expected[fresh.GetTeam().GetId()] {
			t.Fatal("OSS team creation did not return a new owned team")
		}
		expected[fresh.GetTeam().GetId()] = true
	}
	if _, limitErr := browser.CreateTeam(ctx, &iamv1.CreateTeamRequest{Slug: "alice-fifth", DisplayName: "alice-fifth"}); limitErr == nil {
		t.Fatal("expected fifth team to be rejected by MaxTeamsPerUser")
	} else {
		harness.AssertCode(t, limitErr, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
	}
	list, err = browser.ListMyTeams(ctx, &iamv1.ListMyTeamsRequest{})
	items = harness.Must(t, list, err).GetItems()
	if len(items) != len(expected) {
		t.Fatalf("OSS ListMyTeams count = %d, want %d", len(items), len(expected))
	}
	for _, item := range items {
		if !expected[item.GetTeam().GetId()] || item.GetMember().GetRole() != string(iampub.RoleOwner) {
			t.Fatal("OSS ListMyTeams returned an unexpected team")
		}
		delete(expected, item.GetTeam().GetId())
	}
	logout, err := browser.Logout(ctx, &iamv1.LogoutRequest{})
	_ = harness.Must(t, logout, err)
	if len(browser.Cookies.Cookies(browser.Origin)) != 0 {
		t.Fatal("Logout did not clear session cookie")
	}
}

func assertConcurrentTeamCreationLimit(t *testing.T, srv *httptest.Server, mailer *harness.MemoryMailer, maxTeams int) {
	t.Helper()
	ctx := t.Context()
	browser := harness.NewBrowser(t, srv)
	_ = harness.LoginWithMailer(t, browser, mailer, "race-owner@example.com", "")

	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Go(func() {
			slug := fmt.Sprintf("race-team-%d", i)
			_, err := browser.CreateTeam(ctx, &iamv1.CreateTeamRequest{
				Slug: slug, DisplayName: slug,
			})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)

	var succeeded, limited int
	for err := range errs {
		if err == nil {
			succeeded++
			continue
		}
		harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
		limited++
	}
	wantSucceeded := maxTeams - 1
	if succeeded != wantSucceeded || limited != workers-wantSucceeded {
		t.Fatalf("concurrent CreateTeam: succeeded=%d (want %d), limited=%d (want %d)", succeeded, wantSucceeded, limited, workers-wantSucceeded)
	}
	list, err := browser.ListMyTeams(ctx, &iamv1.ListMyTeamsRequest{})
	items := harness.Must(t, list, err).GetItems()
	if len(items) != maxTeams {
		t.Fatalf("expected exactly %d owned teams after concurrent race, got %d", maxTeams, len(items))
	}
}

func assertIAMMachineCredentials(t *testing.T, srv *httptest.Server, mailer *harness.MemoryMailer) {
	t.Helper()
	ctx := t.Context()
	owner := harness.NewBrowser(t, srv)
	manager := harness.NewBrowser(t, srv)
	team := harness.LoginWithMailer(t, owner, mailer, "key-owner@example.com", "").GetActiveTeamId()
	const managerEmail = "pat-admin@example.com"
	managerID := harness.LoginWithMailer(t, manager, mailer, managerEmail, "").GetUser().GetId()
	inviteAndAccept(t, owner, manager, team, managerEmail, string(iampub.RoleAdmin), mailer)

	rawKey, err := owner.CreateTeamAPIKey(harness.TeamContext(ctx, team), &iamv1.CreateTeamAPIKeyRequest{Name: "test key", Scopes: []string{string(iampub.PermTeamRead), string(iampub.PermInvitationManage)}, Environment: "test"})
	key := harness.Must(t, rawKey, err)
	rawPAT, err := manager.CreatePersonalAccessToken(ctx, &iamv1.CreatePersonalAccessTokenRequest{Name: "test PAT", ScopedTeamId: team, Scopes: []string{string(iampub.PermTeamRead), string(iampub.PermInvitationManage)}, Environment: "test"})
	pat := harness.Must(t, rawPAT, err)
	machine := harness.NewPublicClients(srv.Client(), srv.URL)
	read := func(token, team string) error {
		got, callErr := machine.GetCurrentTeam(harness.MachineContext(ctx, token, team), &iamv1.GetCurrentTeamRequest{})
		if callErr == nil && got.GetTeam().GetId() != team {
			t.Fatal("authenticated credential returned the wrong team")
		}
		return callErr
	}
	for _, cred := range []struct {
		token string
		kind  authctx.CredentialKind
	}{{key.GetRawKey(), authctx.CredentialTeamAPIKey}, {pat.GetRawToken(), authctx.CredentialPAT}} {
		if iampub.MachineCredentialKind(cred.token) != cred.kind {
			t.Fatal("issuer did not return a valid structured credential")
		}
		bad := corruptCredentialCRC(cred.token)
		if iampub.MachineCredentialKind(bad) != "" {
			t.Fatal("corrupted checksum still valid")
		}
		harness.AssertCode(t, read(bad, team), connect.CodeUnauthenticated, "auth.invalid_token")
		if readErr := read(cred.token, team); readErr != nil {
			t.Fatalf("fresh %s authentication failed: %v", cred.kind, readErr)
		}
	}
	// The manager can list members with a session, but the PAT was not given that scope.
	memberList, err := manager.ListTeamMembers(harness.TeamContext(ctx, team), &iamv1.ListTeamMembersRequest{})
	_ = harness.Must(t, memberList, err)
	_, err = machine.ListTeamMembers(harness.MachineContext(ctx, pat.GetRawToken(), team), &iamv1.ListTeamMembersRequest{})
	harness.AssertCode(t, err, connect.CodePermissionDenied, "")
	inviteReq := &iamv1.CreateTeamInvitationRequest{Email: "pat-invited@example.com", Role: string(iampub.RoleMember)}
	_, err = machine.CreateTeamInvitation(harness.MachineContext(ctx, key.GetRawKey(), team), inviteReq)
	harness.AssertCode(t, err, connect.CodePermissionDenied, iampub.CodeTeamForbidden)
	ownerInvite := &iamv1.CreateTeamInvitationRequest{Email: "pat-invited-owner@example.com", Role: string(iampub.RoleOwner)}
	_, err = machine.CreateTeamInvitation(harness.MachineContext(ctx, pat.GetRawToken(), team), ownerInvite)
	harness.AssertCode(t, err, connect.CodeInvalidArgument, iampub.CodeInvalidInput)
	invited, err := machine.CreateTeamInvitation(harness.MachineContext(ctx, pat.GetRawToken(), team), inviteReq)
	if harness.Must(t, invited, err).GetInvitation().GetEmail() != "pat-invited@example.com" {
		t.Fatal("PAT with both invitation manage scope and ADMIN role did not create invitation")
	}

	const grace = 8 * time.Second
	rotatedKey, err := owner.RotateTeamAPIKey(harness.TeamContext(ctx, team), &iamv1.RotateTeamAPIKeyRequest{KeyId: key.GetKey().GetId(), GraceSeconds: new(int32(grace / time.Second))})
	keyNext := harness.Must(t, rotatedKey, err)
	rotatedPAT, err := manager.RotatePersonalAccessToken(ctx, &iamv1.RotatePersonalAccessTokenRequest{TokenId: pat.GetToken().GetId(), GraceSeconds: new(int32(grace / time.Second))})
	patNext := harness.Must(t, rotatedPAT, err)
	expires := time.Now().Add(grace)
	for _, token := range []string{key.GetRawKey(), keyNext.GetRawKey(), pat.GetRawToken(), patNext.GetRawToken()} {
		if readErr := read(token, team); readErr != nil {
			t.Fatalf("credential failed within rotation overlap: %v", readErr)
		}
	}
	demoted, err := owner.UpdateTeamMemberRole(harness.TeamContext(ctx, team), &iamv1.UpdateTeamMemberRoleRequest{UserId: managerID, Role: string(iampub.RoleMember)})
	if harness.Must(t, demoted, err).GetMember().GetRole() != string(iampub.RoleMember) {
		t.Fatal("manager was not demoted to MEMBER")
	}
	for _, token := range []string{pat.GetRawToken(), patNext.GetRawToken()} {
		_, err = machine.CreateTeamInvitation(harness.MachineContext(ctx, token, team), &iamv1.CreateTeamInvitationRequest{Email: "demoted-invite@example.com", Role: string(iampub.RoleMember)})
		harness.AssertCode(t, err, connect.CodePermissionDenied, "auth.forbidden")
		if readErr := read(token, team); readErr != nil {
			t.Fatalf("demotion should retain PAT team read: %v", readErr)
		}
	}
	memberPAT, err := manager.CreatePersonalAccessToken(ctx, &iamv1.CreatePersonalAccessTokenRequest{
		Name: "member PAT", ScopedTeamId: team, Scopes: []string{string(iampub.PermTeamRead)}, Environment: "test",
	})
	_, err = machine.CreateTeamInvitation(harness.MachineContext(ctx, harness.Must(t, memberPAT, err).GetRawToken(), team), &iamv1.CreateTeamInvitationRequest{Email: "member-pat-invite@example.com", Role: string(iampub.RoleMember)})
	harness.AssertCode(t, err, connect.CodePermissionDenied, "auth.forbidden")

	harness.Eventually(t, "both credential rotation deadlines", func() bool { return !time.Now().Before(expires) })
	harness.AssertCode(t, read(key.GetRawKey(), team), connect.CodeUnauthenticated, "auth.invalid_token")
	harness.AssertCode(t, read(pat.GetRawToken(), team), connect.CodeUnauthenticated, "auth.invalid_token")
	for _, token := range []string{keyNext.GetRawKey(), patNext.GetRawToken()} {
		if readErr := read(token, team); readErr != nil {
			t.Fatalf("successor unexpectedly expired with predecessor: %v", readErr)
		}
	}
	revokedKey, err := owner.RevokeTeamAPIKey(harness.TeamContext(ctx, team), &iamv1.RevokeTeamAPIKeyRequest{KeyId: keyNext.GetKey().GetId()})
	_ = harness.Must(t, revokedKey, err)
	harness.AssertCode(t, read(keyNext.GetRawKey(), team), connect.CodeUnauthenticated, "auth.invalid_token")
	revokedPAT, err := manager.RevokePersonalAccessToken(ctx, &iamv1.RevokePersonalAccessTokenRequest{TokenId: patNext.GetToken().GetId()})
	_ = harness.Must(t, revokedPAT, err)
	harness.AssertCode(t, read(patNext.GetRawToken(), team), connect.CodeUnauthenticated, "auth.invalid_token")
}

func inviteAndAccept(t *testing.T, inviter, invitee harness.Browser, teamID, inviteeEmail, role string, mailer *harness.MemoryMailer) {
	t.Helper()
	ctx := t.Context()
	before := mailer.Count()
	invResp, err := inviter.CreateTeamInvitation(harness.BrowserTeamContext(ctx, inviter, teamID), &iamv1.CreateTeamInvitationRequest{Email: inviteeEmail, Role: role})
	_ = harness.Must(t, invResp, err)
	token := extractInviteToken(t, mailer.WaitTeamInvitation(t, before, inviteeEmail).ActionPath)
	accResp, err := invitee.AcceptInvitation(harness.BrowserContext(ctx, invitee), &iamv1.AcceptInvitationRequest{InviteToken: token})
	_ = harness.Must(t, accResp, err)
}

func extractInviteToken(t *testing.T, actionPath string) string {
	t.Helper()
	match := inviteTokenPattern.FindStringSubmatch(actionPath)
	if len(match) != 2 {
		t.Fatalf("invitation action path %q did not match %s", actionPath, inviteTokenPattern)
	}
	return match[1]
}

func corruptCredentialCRC(token string) string {
	last := "0"
	if token[len(token)-1] == '0' {
		last = "1"
	}
	return token[:len(token)-1] + last
}
